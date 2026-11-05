# -*- coding: utf-8 -*-
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import grok_register_ttk as app


def test_rotation_policy_defaults_and_bounds():
    old = dict(app.config)
    try:
        app.config["accounts_per_ip"] = "2"
        assert app.get_ip_rotation_policy() == 2

        # 0=不限每 IP 账号数
        app.config["accounts_per_ip"] = "0"
        assert app.get_ip_rotation_policy() == 0

        app.config["accounts_per_ip"] = "999"
        assert app.get_ip_rotation_policy() == 20

        app.config["accounts_per_ip"] = "-3"
        assert app.get_ip_rotation_policy() == 0
    finally:
        app.config.clear()
        app.config.update(old)


def test_failure_threshold_bounds():
    old = dict(app.config)
    try:
        app.config["ip_failure_rotate_threshold"] = "3"
        assert app.get_ip_rotation_mode() == 3

        app.config["ip_failure_rotate_threshold"] = "0"
        assert app.get_ip_rotation_mode() == 1

        app.config["ip_failure_rotate_threshold"] = "999"
        assert app.get_ip_rotation_mode() == 20
    finally:
        app.config.clear()
        app.config.update(old)


def test_account_boundary_rotation_reason():
    common = dict(
        used_on_ip=1,
        accounts_per_ip=2,
        ip_usage=0,
        ip_usage_limit=0,
        consecutive_failures=2,
        failure_threshold=3,
    )
    # accounts_per_ip>0：配额满优先返回；连续失败阈值始终生效
    assert "配额" in app.ip_rotation_reason_after_slot(
        used_on_ip=2, accounts_per_ip=2,
        ip_usage=0, ip_usage_limit=0,
        consecutive_failures=0, failure_threshold=3,
    )
    assert app.ip_rotation_reason_after_slot(
        **common,
    ) == ""
    assert app.ip_rotation_reason_after_slot(
        used_on_ip=1, accounts_per_ip=2,
        ip_usage=0, ip_usage_limit=0,
        consecutive_failures=3, failure_threshold=3,
    ) == "连续失败 3/3"
    # accounts_per_ip=0：不判配额，只判连续失败
    assert app.ip_rotation_reason_after_slot(
        used_on_ip=999, accounts_per_ip=0,
        ip_usage=0, ip_usage_limit=0,
        consecutive_failures=1, failure_threshold=3,
    ) == ""
    assert app.ip_rotation_reason_after_slot(
        used_on_ip=999, accounts_per_ip=0,
        ip_usage=0, ip_usage_limit=0,
        consecutive_failures=3, failure_threshold=3,
    ) == "连续失败 3/3"


def test_ip_usage_limit_rotation_reason():
    # ip_usage_limit>0 且累计达到上限 → 必须换 IP（与配额/失败阈值无关）
    reason = app.ip_rotation_reason_after_slot(
        used_on_ip=0, accounts_per_ip=0,
        ip_usage=50, ip_usage_limit=50,
        consecutive_failures=0, failure_threshold=3,
    )
    assert reason == "IP累计使用 50/50"
    assert app.ip_rotation_reason_after_slot(
        used_on_ip=0, accounts_per_ip=0,
        ip_usage=49, ip_usage_limit=50,
        consecutive_failures=0, failure_threshold=3,
    ) == ""
    # 0=不限
    assert app.ip_rotation_reason_after_slot(
        used_on_ip=0, accounts_per_ip=0,
        ip_usage=999, ip_usage_limit=0,
        consecutive_failures=0, failure_threshold=3,
    ) == ""
    # 配额优先于累计使用
    assert "配额" in app.ip_rotation_reason_after_slot(
        used_on_ip=2, accounts_per_ip=2,
        ip_usage=99, ip_usage_limit=50,
        consecutive_failures=0, failure_threshold=3,
    )


def test_get_ip_usage_limit_bounds():
    old = dict(app.config)
    try:
        app.config["ip_usage_limit"] = "50"
        assert app.get_ip_usage_limit() == 50
        app.config["ip_usage_limit"] = "0"
        assert app.get_ip_usage_limit() == 0
        app.config["ip_usage_limit"] = "999999"
        assert app.get_ip_usage_limit() == 100000
        app.config["ip_usage_limit"] = "-5"
        assert app.get_ip_usage_limit() == 0
    finally:
        app.config.clear()
        app.config.update(old)


def test_page_load_timeout_classified_as_failure():
    assert app.classify_failure(
        Exception("打开注册页失败: Page.goto: Timeout 60000ms exceeded.\nCall log:\n  - navigating to ...")
    ) == app.FAIL_PAGE_LOAD
    assert app.classify_failure(
        Exception("Page.goto: Timeout 30000ms exceeded")
    ) == app.FAIL_PAGE_LOAD
    # 普通失败不误判
    assert app.classify_failure(Exception("验证码阶段失败")) == app.FAIL_CODE
    assert app.classify_failure(Exception("sso_timeout：等待超时")) == app.FAIL_SSO


def test_site_level_exit_blocks_classified():
    region = Exception(
        "打开注册页后页面空白: url=https://accounts.x.ai/sign-up?redirect=grok-com; "
        "inputs=none; buttons=none; text=This service is not available in your region."
    )
    abusive = Exception(
        "打开注册页后页面空白: url=https://accounts.x.ai/sign-up?redirect=grok-com; "
        "inputs=none; buttons=none; text=Blocked due to abusive traffic patterns"
    )
    assert app.classify_failure(region) == app.FAIL_REGION
    assert app.classify_failure(abusive) == app.FAIL_ABUSIVE
    assert app.is_region_block(str(region)) is True
    assert app.is_abusive_block(str(abusive)) is True
    # 限流文案不能被判成区域封禁
    throttle = Exception("Email sign-up isn't available（邮箱注册被限流，稍后重试）")
    assert app.is_region_block(str(throttle)) is False
    assert app.classify_failure(throttle) == app.FAIL_OTHER


def test_verified_rotation_retries_until_ip_changes():
    originals = {
        name: getattr(app, name)
        for name in (
            "proxy_count_for_worker",
            "pick_proxy_for_worker",
            "set_thread_proxy",
            "stop_browser",
            "start_browser",
            "get_exit_ip",
        )
    }
    seen = iter(["1.1.1.1", "2.2.2.2"])
    logs = []
    previous_pick = app.ip_ready_pool.pick_usable
    try:
        app.ip_ready_pool.pick_usable = lambda *a, **k: None  # 池空，走回退试错
        app.proxy_count_for_worker = lambda worker_id: 3
        app.pick_proxy_for_worker = (
            lambda worker_id, rotate_idx: f"http://user:pass@proxy:{10000 + rotate_idx}"
        )
        app.set_thread_proxy = lambda proxy: None
        app.stop_browser = lambda: None
        app.start_browser = lambda log_callback=None: (None, None)
        app.get_exit_ip = lambda: next(seen)

        idx, ip, _ = app.rotate_browser_to_new_exit(
            0,
            0,
            "1.1.1.1",
            app.time.monotonic(),
            log_callback=logs.append,
            cancel_callback=lambda: False,
        )
        assert idx == 2
        assert ip == "2.2.2.2"
        assert all("pass" not in line for line in logs)
    finally:
        app.ip_ready_pool.pick_usable = previous_pick
        for name, value in originals.items():
            setattr(app, name, value)


def test_worker_proxy_assignments_do_not_collide_during_rotation():
    original_load = app.load_proxy_pool
    original_mark = app._mark_managed_proxy_used
    original_details = app._managed_worker_proxy_details
    try:
        app.load_proxy_pool = lambda: ["proxy-a", "proxy-b", "proxy-c"]
        app._mark_managed_proxy_used = lambda _proxy: None
        # 隔离真实面板代理池：测试用固定列表走 leases 轮换
        app._managed_worker_proxy_details = lambda: []
        with app._proxy_lease_lock:
            app._proxy_leases.clear()
        assert app.pick_proxy_for_worker(0, 0) == "proxy-a"
        assert app.pick_proxy_for_worker(1, 0) == "proxy-b"
        assert app.pick_proxy_for_worker(0, 1) == "proxy-c"
    finally:
        app.release_proxy_for_worker(0)
        app.release_proxy_for_worker(1)
        app.release_proxy_lease()
        app.load_proxy_pool = original_load
        app._mark_managed_proxy_used = original_mark
        app._managed_worker_proxy_details = original_details


def test_trusted_candidates_filtered_by_current_pool_endpoints():
    """历史可信身份属于旧端点时不得参与取口（P0：端点隔离）。"""
    candidates = [
        {"ip": "203.0.113.1", "best_identity": "http://u:p@140.245.36.206:2261"},
        {"ip": "203.0.113.2", "best_identity": "http://u:p@140.245.36.206:22568"},
    ]
    endpoints = {"140.245.36.206:22568"}
    filtered = app._filter_trusted_by_pool(candidates, endpoints)
    assert [e["ip"] for e in filtered] == ["203.0.113.2"]
    # 池为空（未用面板池）不做过滤，保留 config 代理直跑路径
    assert app._filter_trusted_by_pool(candidates, set()) == candidates
    assert app._filter_trusted_by_pool([], endpoints) == []


def test_trusted_priority_active_requires_matching_endpoints():
    originals = {
        name: getattr(app, name)
        for name in (
            "trusted_priority_min",
            "trusted_pick_candidates",
            "_managed_endpoint_set",
        )
    }
    try:
        app.trusted_priority_min = lambda: 1
        app.trusted_pick_candidates = lambda: [
            {"ip": "203.0.113.9", "best_identity": "http://u:p@old.example:2261"}
        ]
        app._managed_endpoint_set = lambda: {"new.example:22568"}
        assert app.trusted_priority_active() is False
        app._managed_endpoint_set = lambda: {"old.example:2261"}
        assert app.trusted_priority_active() is True
    finally:
        for name, value in originals.items():
            setattr(app, name, value)


def test_ip_quota_is_shared_and_exclusive_across_workers():
    quota = app.ConcurrentIpQuota(2)
    assert quota.claim(0, "1.1.1.1") == (True, 0, "")
    claimed, used, reason = quota.claim(1, "1.1.1.1")
    assert claimed is False
    assert used == 0
    assert "W1" in reason

    assert quota.complete(0, "1.1.1.1") == 1
    quota.release(0)
    assert quota.claim(1, "1.1.1.1") == (True, 1, "")
    assert quota.complete(1, "1.1.1.1") == 2
    quota.release(1)

    claimed, used, reason = quota.claim(0, "1.1.1.1")
    assert claimed is False
    assert used == 2
    assert "配额" in reason


def test_ip_quota_limit_zero_means_unlimited():
    quota = app.ConcurrentIpQuota(0)
    # 同一 worker 同一 IP：不限制账号数，永远放行
    for _ in range(5):
        claimed, used, reason = quota.claim(0, "1.1.1.1")
        assert claimed is True
        assert reason == ""
        assert used == quota.used("1.1.1.1")
        assert quota.complete(0, "1.1.1.1") >= 1
    # 其他 worker 占用时仍拒绝（同一出口不并发复用）
    claimed, _, reason = quota.claim(1, "1.1.1.1")
    assert claimed is False
    assert "W1" in reason
    # 释放后其他 worker 可认领（即使计数已超过任何限制）
    quota.release(0)
    assert quota.claim(1, "1.1.1.1")[0] is True
    assert quota.claim(1, "1.1.1.1")[0] is True


def test_precheck_proxy_exit_blacklist_and_limit():
    """启动前预检：黑名单/累计上限跳过，探测失败/正常放行。"""
    originals = {
        "resolve": app._bs._resolve_proxy_exit_ip,
        "blocked": app._bs.is_blocked_exit_ip,
        "usage": app.get_ip_usage,
        "limit": app.get_ip_usage_limit,
    }
    try:
        # 正常出口：放行并带回 IP
        app._bs._resolve_proxy_exit_ip = lambda proxy: "203.0.113.10"
        app._bs.is_blocked_exit_ip = lambda ip: (False, {})
        app.get_ip_usage = lambda ip: 3
        app.get_ip_usage_limit = lambda ip: 20
        usable, ip, reason = app.precheck_proxy_exit("http://proxy:8080")
        assert usable is True and ip == "203.0.113.10" and reason == ""

        # 命中黑名单：跳过
        app._bs.is_blocked_exit_ip = lambda ip: (True, "AS7922 blocked")
        usable, ip, reason = app.precheck_proxy_exit("http://proxy:8080")
        assert usable is False
        assert "黑名单" in reason

        # 累计使用达到上限：跳过
        app._bs.is_blocked_exit_ip = lambda ip: (False, {})
        app.get_ip_usage = lambda ip: 20
        app.get_ip_usage_limit = lambda ip: 20
        usable, ip, reason = app.precheck_proxy_exit("http://proxy:8080")
        assert usable is False
        assert "已到上限" in reason

        # 探测失败（拿不到 IP）：放行，不误杀
        app._bs._resolve_proxy_exit_ip = lambda proxy: ""
        usable, ip, reason = app.precheck_proxy_exit("http://proxy:8080")
        assert usable is True and ip == "" and reason == ""

        # 探测抛异常：放行
        def boom(_proxy):
            raise RuntimeError("network down")

        app._bs._resolve_proxy_exit_ip = boom
        usable, ip, reason = app.precheck_proxy_exit("http://proxy:8080")
        assert usable is True

        # 空代理：放行
        assert app.precheck_proxy_exit("") == (True, "", "")
    finally:
        for name, value in originals.items():
            if name == "resolve":
                app._bs._resolve_proxy_exit_ip = value
            elif name == "blocked":
                app._bs.is_blocked_exit_ip = value
            elif name == "usage":
                app.get_ip_usage = value
            else:
                app.get_ip_usage_limit = value


def test_rotate_skips_precheck_failed_exit_without_starting_browser():
    """rotate 换口时预检失败 → 不启动浏览器，继续换下一个出口。"""
    originals = {
        name: getattr(app, name)
        for name in (
            "proxy_count_for_worker",
            "pick_proxy_for_worker",
            "set_thread_proxy",
            "stop_browser",
            "start_browser",
            "get_exit_ip",
            "precheck_proxy_exit",
        )
    }
    started = []
    previous_pick = app.ip_ready_pool.pick_usable
    try:
        app.ip_ready_pool.pick_usable = lambda *a, **k: None  # 池空，走回退试错
        app.proxy_count_for_worker = lambda worker_id: 3
        app.pick_proxy_for_worker = (
            lambda worker_id, rotate_idx: f"http://proxy:{10000 + rotate_idx}"
        )
        app.set_thread_proxy = lambda proxy: None
        app.stop_browser = lambda: None
        # 只有预检通过的出口才会真正启动浏览器并取到出口 IP
        app.get_exit_ip = lambda: "9.9.9.3"

        def fake_precheck(proxy):
            idx = int(proxy.rsplit(":", 1)[1]) - 10000
            # 第 1、2 个出口预检失败，第 3 个通过
            if idx in (1, 2):
                return False, f"9.9.9.{idx}", "累计使用 20/20 已到上限"
            return True, "9.9.9.3", ""

        def fake_start(log_callback=None):
            started.append(True)
            return (None, None)

        app.precheck_proxy_exit = fake_precheck
        app.start_browser = fake_start

        idx, ip, _ = app.rotate_browser_to_new_exit(
            0, 0, "1.1.1.1", app.time.monotonic(),
            log_callback=lambda m: None, cancel_callback=lambda: False,
        )
        # 前两个出口预检失败未启动浏览器，第三个通过并启动
        assert idx == 3
        assert ip == "9.9.9.3"
        assert started == [True], "应只对通过的出口启动一次浏览器"
    finally:
        app.ip_ready_pool.pick_usable = previous_pick
        for name, value in originals.items():
            setattr(app, name, value)


def test_blank_page_fails_and_soft_blacklists_without_same_slot_retry():
    """空页（页面空白/无表单）直接失败，首次临时冷却、累计≥2次永久拉黑。"""
    src = (ROOT / "grok_register_ttk.py").read_text(encoding="utf-8")
    # 空页单独分支先于重试判定：直接判失败并冷却，不换口重试
    assert "if blank_ui:" in src
    assert "record_blank_page(active_ip)" in src
    assert "空页判定失败" in src
    # 空页分支内不含 retry_same_slot（空页不换口重试）；重试分支含 pipe_dead
    blank_branch = src.split("if blank_ui:", 1)[1].split("elif (blank_ui", 1)[0]
    assert "retry_same_slot = True" not in blank_branch
    assert "pipe_dead" in src
    assert "Playwright管道断开" in src
    # 预检与 claim 路径都检查软拉黑冷却
    assert "is_soft_blacklisted" in src


def test_soft_blacklisted_ip_fails_precheck():
    """软拉黑后的出口在预检中被跳过（累计使用 99999 或冷却中）。"""
    import ip_usage_store

    old = dict(app.config)
    originals = {
        "resolve": app._bs._resolve_proxy_exit_ip,
        "blocked": app._bs.is_blocked_exit_ip,
    }
    with tempfile.TemporaryDirectory() as tmp:
        previous = ip_usage_store._USAGE_FILE
        ip_usage_store._USAGE_FILE = Path(tmp) / "ip_usage.json"
        try:
            app.config["ip_usage_limit"] = "30"
            app._bs._resolve_proxy_exit_ip = lambda proxy: "203.0.113.99"
            app._bs.is_blocked_exit_ip = lambda ip: (False, "")
            ip_usage_store.soft_blacklist_ip("203.0.113.99")
            usable, ip, reason = app.precheck_proxy_exit("http://proxy:8080")
            assert usable is False
            assert ip == "203.0.113.99"
            assert "软拉黑" in reason or "已到上限" in reason
            # 临时冷却同样被预检跳过
            app._bs._resolve_proxy_exit_ip = lambda proxy: "203.0.113.100"
            ip_usage_store.record_blank_page("203.0.113.100")
            usable, ip, reason = app.precheck_proxy_exit("http://proxy:8080")
            assert usable is False
            assert "冷却" in reason
            # 冷却到期后恢复可用
            ip_usage_store.clear_soft_blacklist("203.0.113.100")
            usable, ip, reason = app.precheck_proxy_exit("http://proxy:8080")
            assert usable is True
        finally:
            ip_usage_store._USAGE_FILE = previous
        app.config.clear()
        app.config.update(old)
        app._bs._resolve_proxy_exit_ip = originals["resolve"]
        app._bs.is_blocked_exit_ip = originals["blocked"]


if __name__ == "__main__":
    test_rotation_policy_defaults_and_bounds()
    test_failure_threshold_bounds()
    test_account_boundary_rotation_reason()
    test_ip_usage_limit_rotation_reason()
    test_get_ip_usage_limit_bounds()
    test_page_load_timeout_classified_as_failure()
    test_site_level_exit_blocks_classified()
    test_verified_rotation_retries_until_ip_changes()
    test_worker_proxy_assignments_do_not_collide_during_rotation()
    test_ip_quota_is_shared_and_exclusive_across_workers()
    test_ip_quota_limit_zero_means_unlimited()
    test_precheck_proxy_exit_blacklist_and_limit()
    test_rotate_skips_precheck_failed_exit_without_starting_browser()
    test_blank_page_fails_and_soft_blacklists_without_same_slot_retry()
    test_soft_blacklisted_ip_fails_precheck()
    print("OK ip_rotation_policy")
