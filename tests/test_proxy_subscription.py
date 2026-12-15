# -*- coding: utf-8 -*-
from __future__ import annotations

import base64
import sys
import tempfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from webui import proxy_store
from webui.security_utils import redact_proxy
from proxy_protocol_runtime import ProtocolRuntimeManager, ProxyRuntimeError
from proxy_protocols import parse_proxy_line


VLESS_URI = (
    "vless://b39c814a-8fcf-49d7-8146-e09588507851@gw.aisenno.com:2087"
    "?encryption=none&flow=xtls-rprx-vision&security=reality"
    "&sni=www.oracle.com&fp=chrome&pbk=vfuAa05KS-W-fha8zurPmcf4snXSahuS0bnweq_5iQQ"
    "&sid=638ad8b281396bc3&type=tcp&headerType=none#%F0%9F%87%BA%F0%9F%87%B8%20US%2045.59.236.90"
)
SECRET_SUB_URL = "https://isp.example.com/api/export/subscription.txt?token=SECRET_TOKEN_123"


class IsolatedSubscriptionStore:
    def __enter__(self):
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name)
        self.previous = (
            proxy_store.STATE_PATH,
            proxy_store.LOCK_PATH,
            proxy_store.LEGACY_PATH,
            proxy_store.SUBSCRIPTION_STATE_PATH,
            proxy_store.SUBSCRIPTION_LOCK_PATH,
        )
        proxy_store.STATE_PATH = base / "log" / "proxy_pool.json"
        proxy_store.LOCK_PATH = base / "log" / "proxy_pool.json.lock"
        proxy_store.LEGACY_PATH = base / "proxies.txt"
        proxy_store.SUBSCRIPTION_STATE_PATH = base / "log" / "proxy_subscription.json"
        proxy_store.SUBSCRIPTION_LOCK_PATH = base / "log" / "proxy_subscription.json.lock"
        return base

    def __exit__(self, exc_type, exc, tb):
        (
            proxy_store.STATE_PATH,
            proxy_store.LOCK_PATH,
            proxy_store.LEGACY_PATH,
            proxy_store.SUBSCRIPTION_STATE_PATH,
            proxy_store.SUBSCRIPTION_LOCK_PATH,
        ) = self.previous
        self.temp.cleanup()


def test_advanced_protocol_normalize_and_redact():
    normalized = proxy_store.normalize_proxy(VLESS_URI)
    assert normalized.startswith("vless://b39c814a")
    descriptor = parse_proxy_line(normalized)
    assert descriptor.protocol == "vless"
    assert descriptor.server == "gw.aisenno.com"
    assert descriptor.port == 2087
    assert descriptor.name == "🇺🇸 US 45.59.236.90"
    redacted = redact_proxy(normalized)
    assert "b39c814a" not in redacted
    assert "vfuAa05KS" not in redacted
    assert "gw.aisenno.com:2087" in redacted
    try:
        proxy_store.normalize_proxy("vless://not-a-valid-node")
    except proxy_store.ProxyValidationError:
        pass
    else:
        raise AssertionError("malformed VLESS node must be rejected")


def test_import_base64_subscription_text():
    raw = base64.b64encode(VLESS_URI.encode("utf-8")).decode("ascii")
    with IsolatedSubscriptionStore():
        result = proxy_store.import_proxies(raw, source="panel")
        assert result["ok"] is True
        assert result["imported_count"] == 1
        item = result["items"][0]
        assert item["protocol"] == "vless"
        assert item["name"] == "🇺🇸 US 45.59.236.90"
        assert result["summary"]["advanced"] == 1


def test_import_and_refresh_subscription_redacts_token():
    with IsolatedSubscriptionStore() as base:
        fetched = [VLESS_URI]
        with mock.patch.object(
            proxy_store, "fetch_subscription_text", side_effect=lambda url: fetched[0]
        ):
            result = proxy_store.import_subscription(SECRET_SUB_URL)
        assert result["ok"] is True
        assert result["imported_count"] == 1
        assert result["protocol_counts"] == {"vless": 1}
        sub = result["subscription"]
        assert sub["configured"] is True
        assert "SECRET_TOKEN_123" not in sub["url"]
        assert sub["total_nodes"] == 1
        state_text = (base / "log" / "proxy_subscription.json").read_text(encoding="utf-8")
        assert "SECRET_TOKEN_123" in state_text

        # 再次刷新：第二次抓取到相同节点不重复导入，状态更新
        with mock.patch.object(
            proxy_store,
            "fetch_subscription_text",
            side_effect=lambda url: (_ for _ in ()).throw(
                proxy_store.ProxyValidationError("订阅返回 HTTP 502")
            ),
        ):
            failed = proxy_store.refresh_subscription()
        assert failed["ok"] is False
        assert "502" in failed["error"]
        info = proxy_store.subscription_info()
        assert "SECRET_TOKEN_123" not in info["url"]
        assert "502" in info["last_error"]


def test_advanced_runtime_disabled_raises():
    manager = ProtocolRuntimeManager(config={"proxy_protocol_backend": "native-only"})
    try:
        manager.resolve(VLESS_URI)
    except ProxyRuntimeError as exc:
        assert "native-only" in str(exc)
    else:
        raise AssertionError("native-only backend must reject advanced protocols")
    assert manager.resolve("http://1.2.3.4:8080") == "http://1.2.3.4:8080"


def test_monitor_subscription_api_and_ui_structure():
    mon = (ROOT / "webui" / "monitor.py").read_text(encoding="utf-8")
    html = mon.split('HTML = r"""', 1)[1].split('"""', 1)[0]
    assert "/api/proxies/subscription" in mon
    assert "/api/proxies/subscription/refresh" in mon
    assert "import_subscription" in mon
    assert "refresh_subscription" in mon
    assert 'id="proxy-subscription-url"' in html
    assert 'id="proxy-subscription-import"' in html
    assert 'id="proxy-subscription-refresh"' in html
    assert 'id="proxy-subscription-status"' in html
    assert "function importProxySubscription(" in mon
    assert "function refreshProxySubscription(" in mon
    assert "function renderProxySubscription(" in mon
    assert "—" not in html
    assert "–" not in html
