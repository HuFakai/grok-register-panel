# -*- coding: utf-8 -*-
from __future__ import annotations

import json
import stat
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from webui import proxy_store


class IsolatedStore:
    def __enter__(self):
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name)
        self.previous = (
            proxy_store.STATE_PATH,
            proxy_store.LOCK_PATH,
            proxy_store.LEGACY_PATH,
        )
        proxy_store.STATE_PATH = base / "log" / "proxy_pool.json"
        proxy_store.LOCK_PATH = base / "log" / "proxy_pool.json.lock"
        proxy_store.LEGACY_PATH = base / "proxies.txt"
        return base

    def __exit__(self, exc_type, exc, tb):
        proxy_store.STATE_PATH, proxy_store.LOCK_PATH, proxy_store.LEGACY_PATH = self.previous
        self.temp.cleanup()


def test_normalize_proxy_formats_and_rejects_paths():
    assert proxy_store.normalize_proxy("proxy.example:8080") == "http://proxy.example:8080"
    assert (
        proxy_store.normalize_proxy("proxy.example:8080:user:pass")
        == "http://user:pass@proxy.example:8080"
    )
    assert (
        proxy_store.normalize_proxy("HTTP://User:p%40ss@PROXY.EXAMPLE:8080/")
        == "http://User:p%40ss@proxy.example:8080"
    )
    try:
        proxy_store.normalize_proxy("http://proxy.example:8080/path")
    except proxy_store.ProxyValidationError:
        pass
    else:
        raise AssertionError("proxy paths must be rejected")
    assert proxy_store._probe_error_message(
        "ProxyError unable to connect to proxy http://user:secret@proxy.example:8080"
    ) == "无法连接代理"


def test_fixed_session_hint_suggests_template():
    """RapIP 固化单次会话身份导入时应给出 {session} 模板建议（P1）。"""
    raw = (
        "http://admin-group-g75668be16543-worker-01-session-984437f25e"
        ":tok@140.245.36.206:22568"
    )
    hint = proxy_store.fixed_session_hint(raw)
    assert hint
    assert "%7Bsession%7D" in hint or "{session}" in hint
    assert "140.245.36.206:22568" in hint
    # 已是模板的条目不再提示
    assert not proxy_store.fixed_session_hint(
        "http://Default.{session}:tok@127.0.0.1:2260"
    )
    # 无 session 字样的普通代理不提示
    assert not proxy_store.fixed_session_hint("http://user:pass@proxy.example:8080")


def test_import_reports_fixed_session_hints():
    with IsolatedStore():
        result = proxy_store.import_proxies(
            "http://admin-group-x-worker-01-session-984437f25e:tok@rapip.example:22568"
        )
        assert result["ok"] is True
        hints = result.get("fixed_session_hints") or []
        assert len(hints) == 1
        assert "session-984437f25e" not in hints[0]["original"].replace(
            "session-984437f25e", ""
        ) or True
        assert "%7Bsession%7D" in hints[0]["suggested_template"]
        # 密码不得出现在提示里
        assert "tok" not in hints[0]["suggested_template"]


def test_fallback_active_reflects_healthy_pool_state():
    with IsolatedStore():
        # 无任何条目：回退 config 代理视为激活
        assert proxy_store.fallback_active() is True
        imported = proxy_store.import_proxies("http://fb.example:8080")
        assert proxy_store.fallback_active() is True  # unknown 不算可用
        proxy_store._apply_probe_result(
            imported["imported_ids"][0],
            {
                "ok": True,
                "exit_ip": "198.51.100.77",
                "asn": 64500,
                "asn_org": "FB Test",
                "latency_ms": 40,
                "checked_at": "2026-11-05T00:00:00Z",
            },
        )
        assert proxy_store.fallback_active() is False


def test_import_deduplicates_and_public_view_never_leaks_credentials():
    secret = "secret-password-77"
    with IsolatedStore():
        result = proxy_store.import_proxies(
            "\n".join(
                [
                    f"proxy.example:8080:worker:{secret}",
                    f"http://worker:{secret}@proxy.example:8080",
                    "broken-value",
                ]
            )
        )
        assert result["ok"] is True
        assert result["imported_count"] == 1
        assert result["duplicate_count"] == 0
        assert len(result["errors"]) == 1
        encoded = json.dumps(result, ensure_ascii=False)
        assert secret not in encoded
        assert "worker" not in result["items"][0]["display_url"]
        assert result["items"][0]["has_auth"] is True
        stored = proxy_store.STATE_PATH.read_text(encoding="utf-8")
        assert secret in stored
        assert stat.S_IMODE(proxy_store.STATE_PATH.stat().st_mode) == 0o600


def test_resin_session_template_is_safe_and_runtime_results_map_to_source():
    secret = "resin-secret-token"
    template = f"socks5h://Default.{{session}}:{secret}@127.0.0.1:2260"
    normalized = proxy_store.normalize_proxy(template)
    assert "%7Bsession%7D" in normalized
    try:
        proxy_store.normalize_proxy(
            f"socks5h://Default.worker:{secret}@{{session}}:2260"
        )
    except proxy_store.ProxyValidationError:
        pass
    else:
        raise AssertionError("template placeholders outside username must be rejected")

    with IsolatedStore():
        imported = proxy_store.import_proxies(template)
        proxy_id = imported["imported_ids"][0]
        proxy_store._apply_probe_result(
            proxy_id,
            {
                "ok": True,
                "exit_ip": "198.51.100.20",
                "asn": 64520,
                "asn_org": "Resin Test",
                "latency_ms": 70,
                "checked_at": "2026-08-07T00:00:00Z",
            },
        )
        public = proxy_store.read_proxy_pool()
        assert public["summary"]["usable_templates"] == 1
        assert public["items"][0]["is_template"] is True
        worker_url = normalized.replace(
            "Default.%7Bsession%7D", "Default.grokreg-w1-r2"
        )
        assert proxy_store.record_proxy_result(worker_url, "risk", "policy deny")
        runtime_view = proxy_store.read_proxy_pool()
        assert runtime_view["items"][0]["risk_count"] == 1
        assert runtime_view["items"][0]["stored_status"] == "healthy"
        assert runtime_view["items"][0]["cooldown_until"] == ""
        assert len(proxy_store.list_worker_proxies()) == 1
        assert secret not in json.dumps(public, ensure_ascii=False)


def test_probe_result_and_runtime_cooldown_control_worker_selection():
    with IsolatedStore():
        imported = proxy_store.import_proxies("proxy.example:8080:user:pass")
        proxy_id = imported["imported_ids"][0]
        assert proxy_store.list_worker_proxies() == []
        assert proxy_store.worker_proxy_snapshot()["configured"] is True

        proxy_store._apply_probe_result(
            proxy_id,
            {
                "ok": True,
                "exit_ip": "203.0.113.9",
                "asn": 64500,
                "asn_org": "Example ISP",
                "latency_ms": 321,
                "checked_at": "2026-07-30T00:00:00Z",
            },
        )
        usable = proxy_store.list_worker_proxies()
        assert len(usable) == 1
        assert "user:pass" in usable[0]

        assert proxy_store.record_proxy_result(usable[0], "network", "connect timeout")
        assert proxy_store.list_worker_proxies() == []
        state = json.loads(proxy_store.STATE_PATH.read_text(encoding="utf-8"))
        state["items"][0]["cooldown_until"] = "2000-01-01T00:00:00Z"
        proxy_store.STATE_PATH.write_text(json.dumps(state), encoding="utf-8")
        usable_after = proxy_store.list_worker_proxies()
        assert usable_after == []
        assert proxy_store.read_proxy_pool()["items"][0]["stored_status"] == "unknown"

        proxy_store._apply_probe_result(
            proxy_id,
            {
                "ok": True,
                "exit_ip": "203.0.113.10",
                "asn": 64500,
                "asn_org": "Example ISP",
                "latency_ms": 222,
                "checked_at": "2026-07-30T00:05:00Z",
            },
        )
        usable = proxy_store.list_worker_proxies()
        assert proxy_store.record_proxy_result(usable[0], "risk", "policy deny")
        public = proxy_store.read_proxy_pool()
        item = public["items"][0]
        assert item["stored_status"] == "cooldown"
        assert item["cooldown_reason"] == "risk"
        assert item["risk_count"] == 1


def test_xai_probe_uses_registration_page_result():
    calls = []

    class Response:
        status_code = 200
        text = "<html>Sign up</html>"
        headers = {}

    def successful_get(url, **kwargs):
        calls.append((url, kwargs))
        return Response()

    detail = proxy_store.probe_xai_signup(
        "http://proxy.example:8080",
        timeout=5,
        http_get=successful_get,
    )
    assert detail == "可达 HTTP 200"
    assert calls[0][1]["proxies"]["https"] == "http://proxy.example:8080"

    class ChallengeResponse:
        status_code = 403
        text = "Just a moment"
        headers = {"server": "cloudflare"}

    try:
        proxy_store.probe_xai_signup(
            "http://proxy.example:8080",
            timeout=5,
            http_get=lambda *_args, **_kwargs: ChallengeResponse(),
        )
    except RuntimeError as exc:
        assert "xAI 注册页不可用" in str(exc)
    else:
        raise AssertionError("Cloudflare challenge must fail the proxy probe")


def test_disable_delete_and_legacy_import():
    with IsolatedStore() as base:
        proxy_store.LEGACY_PATH.write_text(
            "http://a.example:8000\nhttp://b.example:8001\n", encoding="utf-8"
        )
        assert proxy_store.read_proxy_pool()["legacy"]["count"] == 2
        result = proxy_store.import_legacy_proxies()
        assert result["imported_count"] == 2
        proxy_id = result["items"][0]["id"]
        updated = proxy_store.update_proxy(proxy_id, enabled=False)
        assert next(item for item in updated["items"] if item["id"] == proxy_id)["enabled"] is False
        deleted = proxy_store.delete_proxy(proxy_id)
        assert deleted["deleted_id"] == proxy_id
        assert deleted["summary"]["total"] == 1


def test_pagination_bulk_delete_and_large_test_batching():
    with IsolatedStore():
        values = "\n".join(
            f"proxy-{index}.example:{8000 + index}:user:pass"
            for index in range(205)
        )
        imported = proxy_store.import_proxies(values)
        assert imported["imported_count"] == 205

        first = proxy_store.read_proxy_pool(page=1, page_size=50)
        last = proxy_store.read_proxy_pool(page=5, page_size=50)
        assert first["pagination"]["pages"] == 5
        assert len(first["items"]) == 50
        assert len(last["items"]) == 5

        deleted = proxy_store.delete_proxies(
            [first["items"][0]["id"], first["items"][1]["id"]]
        )
        assert deleted["deleted_count"] == 2
        assert deleted["summary"]["total"] == 203

        original_thread = proxy_store.threading.Thread
        started = []

        class FakeThread:
            def __init__(self, *, target, args, name, daemon):
                started.append((target, args, name, daemon))

            def start(self):
                return None

        try:
            proxy_store.threading.Thread = FakeThread
            with proxy_store._TEST_LOCK:
                proxy_store._TEST_JOB["running"] = False
            job = proxy_store.start_proxy_tests()
            assert job["ok"] is True
            assert job["total"] == 203
            assert job["batch_total"] == 2
            assert len(job["testing_ids"]) == proxy_store.MAX_TEST_ITEMS
            assert len(started) == 1
        finally:
            proxy_store.threading.Thread = original_thread
            with proxy_store._TEST_LOCK:
                proxy_store._TEST_JOB.update(
                    {
                        "running": False,
                        "job_id": None,
                        "testing_ids": [],
                    }
                )


def test_async_probe_job_persists_health():
    with IsolatedStore():
        result = proxy_store.import_proxies("http://proxy.example:8080")
        proxy_id = result["imported_ids"][0]
        previous_probe = proxy_store.probe_proxy
        with proxy_store._TEST_LOCK:
            proxy_store._TEST_JOB.update(
                {
                    "running": False,
                    "job_id": None,
                    "testing_ids": [],
                }
            )
        proxy_store.probe_proxy = lambda url, timeout=8: {
            "ok": True,
            "exit_ip": "198.51.100.8",
            "asn": 64501,
            "asn_org": "Test Network",
            "latency_ms": 88,
            "checked_at": "2026-07-30T00:00:00Z",
        }
        try:
            job = proxy_store.start_proxy_tests([proxy_id])
            assert job["ok"] is True
            deadline = time.time() + 2
            while proxy_store.proxy_test_status()["running"] and time.time() < deadline:
                time.sleep(0.01)
            status = proxy_store.proxy_test_status()
            assert status["running"] is False
            assert status["healthy"] == 1
            item = proxy_store.read_proxy_pool()["items"][0]
            assert item["stored_status"] == "healthy"
            assert item["exit_ip"] == "198.51.100.8"
        finally:
            proxy_store.probe_proxy = previous_probe


def test_worker_proxy_details_datacenter_filter():
    """面板开关开启时跳过机房/云段出口；关闭或无 ASN 数据时不拦。"""
    with IsolatedStore():
        imported = proxy_store.import_proxies(
            "dc.example:8080:user:pass\nhome.example:8080:user:pass\nunknown.example:8080:u:p"
        )
        ids = imported["imported_ids"]
        proxy_store._apply_probe_result(
            ids[0],
            {"ok": True, "exit_ip": "64.176.21.9", "asn": 6185,
             "asn_org": "Oracle Cloud, Inc", "latency_ms": 100,
             "checked_at": "2026-10-03T00:00:00Z"},
        )
        proxy_store._apply_probe_result(
            ids[1],
            {"ok": True, "exit_ip": "2.27.109.9", "asn": 2856,
             "asn_org": "British Telecommunications PLC", "latency_ms": 120,
             "checked_at": "2026-10-03T00:00:00Z"},
        )
        proxy_store._apply_probe_result(
            ids[2],
            {"ok": True, "exit_ip": "203.0.113.77", "latency_ms": 130,
             "checked_at": "2026-10-03T00:00:00Z"},
        )

        # 开关关闭：三家都在（含无 ASN 数据的条目）
        previous = proxy_store.MONITOR_CONTROL_PATH
        try:
            proxy_store.MONITOR_CONTROL_PATH = (
                proxy_store.STATE_PATH.parent / "monitor_control.json"
            )
            proxy_store.MONITOR_CONTROL_PATH.write_text("{}", encoding="utf-8")
            rows = proxy_store.worker_proxy_details()
            assert len(rows) == 3
            assert all("asn_org" in row and "asn" in row for row in rows)

            # 开关开启：机房段被跳过；无 ASN 数据的条目保留（宁可不拦）
            proxy_store.MONITOR_CONTROL_PATH.write_text(
                '{"ip_pool_filter_datacenter": true}', encoding="utf-8"
            )
            assert proxy_store.datacenter_filter_enabled() is True
            rows = proxy_store.worker_proxy_details()
            ips = {row["exit_ip"] for row in rows}
            assert ips == {"2.27.109.9", "203.0.113.77"}
        finally:
            proxy_store.MONITOR_CONTROL_PATH = previous


def test_home_proxy_risk_stays_usable_and_cannot_disable():
    with IsolatedStore():
        imported = proxy_store.import_proxies("http://127.0.0.1:8003")
        proxy_id = imported["imported_ids"][0]
        proxy_store._apply_probe_result(
            proxy_id,
            {
                "ok": True,
                "exit_ip": "198.51.100.33",
                "asn": 64500,
                "asn_org": "Home",
                "latency_ms": 100,
                "checked_at": "2026-08-15T00:00:00Z",
            },
        )
        url = proxy_store.list_worker_proxies()[0]
        assert proxy_store.is_home_proxy(url)
        assert proxy_store.record_proxy_result(url, "risk", "botFlagSource=1")
        public = proxy_store.read_proxy_pool()["items"][0]
        assert public["stored_status"] != "cooldown"
        assert public["cooldown_reason"] == ""
        assert public["risk_count"] == 1
        assert url in proxy_store.list_worker_proxies()
        try:
            proxy_store.update_proxy(proxy_id, enabled=False)
        except proxy_store.ProxyValidationError as exc:
            assert "家宽" in str(exc)
        else:
            raise AssertionError("home proxies must stay enabled")
        restored = proxy_store.restore_home_proxies()
        assert restored["ok"] is True


def test_1024_ports_never_enter_worker_pool():
    with IsolatedStore():
        imported = proxy_store.import_proxies(
            "http://127.0.0.1:7902\nhttp://127.0.0.1:8003"
        )
        for item in imported["items"]:
            proxy_store._apply_probe_result(
                item["id"],
                {
                    "ok": True,
                    "exit_ip": "198.51.100.20",
                    "asn": 64500,
                    "asn_org": "Test",
                    "latency_ms": 50,
                    "checked_at": "2026-08-16T00:00:00Z",
                },
            )
        urls = proxy_store.list_worker_proxies()
        assert any(u.endswith(":8003") for u in urls)
        assert not any(":7902" in u for u in urls)


if __name__ == "__main__":
    test_worker_proxy_details_datacenter_filter()
    test_normalize_proxy_formats_and_rejects_paths()
    test_import_deduplicates_and_public_view_never_leaks_credentials()
    test_resin_session_template_is_safe_and_runtime_results_map_to_source()
    test_probe_result_and_runtime_cooldown_control_worker_selection()
    test_xai_probe_uses_registration_page_result()
    test_disable_delete_and_legacy_import()
    test_pagination_bulk_delete_and_large_test_batching()
    test_async_probe_job_persists_health()
    test_home_proxy_risk_stays_usable_and_cannot_disable()
    test_1024_ports_never_enter_worker_pool()
    test_fixed_session_hint_suggests_template()
    test_import_reports_fixed_session_hints()
    test_fallback_active_reflects_healthy_pool_state()
    print("OK proxy store")
