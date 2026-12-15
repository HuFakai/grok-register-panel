"""Persistent external proxy pool with redacted public views and cooldowns."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote, unquote, urljoin, urlsplit

try:
    from secure_files import atomic_write_json, exclusive_file_lock
    from proxy_protocols import (
        ADVANCED_SCHEMES,
        ProxyProtocolError,
        parse_proxy_line,
        parse_subscription_source,
    )
    from proxy_protocol_runtime import effective_proxy_url
    from proxy_templates import (
        expand_proxy_template,
        has_proxy_template,
        proxy_template_matches,
        validate_proxy_template_parts,
    )
    from webui.security_utils import redact_log_line, redact_proxy
except ImportError:  # running from webui/
    import sys

    ROOT = Path(__file__).resolve().parent.parent
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from secure_files import atomic_write_json, exclusive_file_lock
    from proxy_protocols import (
        ADVANCED_SCHEMES,
        ProxyProtocolError,
        parse_proxy_line,
        parse_subscription_source,
    )
    from proxy_protocol_runtime import effective_proxy_url
    from proxy_templates import (
        expand_proxy_template,
        has_proxy_template,
        proxy_template_matches,
        validate_proxy_template_parts,
    )
    from security_utils import redact_log_line, redact_proxy  # type: ignore


ROOT = Path(__file__).resolve().parent.parent

SESSION_HINT_RE = re.compile(r"(?:^|-)session-[0-9a-zA-Z]+(?=$|-)")


def fixed_session_hint(url: object) -> str:
    """检测固化 RapIP/Resin 单次会话身份，返回模板化建议或空串。

    这类用户名（如 admin-group-x-worker-01-session-984437f25e）是固化单次
    身份：同 session 粘性出口、改 session 申请新 IP，但 worker 无法自动
    换口。导入时给出 {session} 模板改写建议，让换口逻辑能自动铸造新身份。
    """
    username = ""
    try:
        username = unquote(urlsplit(str(url or "")).username or "")
    except ValueError:
        return ""
    if not username or has_proxy_template(username):
        return ""
    if not SESSION_HINT_RE.search(username):
        return ""
    suggested = SESSION_HINT_RE.sub("-{session}-", username, count=1)
    suggested = suggested.replace("--", "-").strip("-")
    try:
        parsed = urlsplit(str(url or ""))
        host = parsed.hostname or ""
        port = parsed.port
        password = quote(unquote(parsed.password or ""), safe="")
        if password:
            netloc = f"{quote(suggested, safe='')}:{password}@{host}:{port}"
        else:
            netloc = f"{quote(suggested, safe='')}@{host}:{port}"
        return f"{parsed.scheme}://{netloc}"
    except ValueError:
        return ""
STATE_PATH = Path(
    os.environ.get("PROXY_POOL_STATE_FILE", str(ROOT / "log" / "proxy_pool.json"))
)
LOCK_PATH = STATE_PATH.with_suffix(STATE_PATH.suffix + ".lock")
LEGACY_PATH = Path(os.environ.get("PROXY_POOL_LEGACY_FILE", str(ROOT / "proxies.txt")))
SUBSCRIPTION_STATE_PATH = Path(
    os.environ.get(
        "PROXY_SUBSCRIPTION_STATE_FILE",
        str(ROOT / "log" / "proxy_subscription.json"),
    )
)
SUBSCRIPTION_LOCK_PATH = SUBSCRIPTION_STATE_PATH.with_suffix(
    SUBSCRIPTION_STATE_PATH.suffix + ".lock"
)
SUBSCRIPTION_MAX_BYTES = 2 << 20

ALLOWED_SCHEMES = {"http", "https", "socks5", "socks5h"} | set(ADVANCED_SCHEMES)
ALLOWED_STATUSES = {"unknown", "healthy", "unhealthy", "cooldown"}
MAX_IMPORT_ITEMS = 500
MAX_TEST_ITEMS = 200
DEFAULT_TEST_TIMEOUT = 8.0
NETWORK_COOLDOWN_SECONDS = max(
    10, int(os.environ.get("PROXY_NETWORK_COOLDOWN_SECONDS", "90"))
)
RISK_COOLDOWN_SECONDS = max(
    60, int(os.environ.get("PROXY_RISK_COOLDOWN_SECONDS", "1800"))
)
# 家宽口：风控不冷却、不禁用；换口改走 40 分钟内没出现过的 IP
HOME_PROXY_PORTS = set(
    int(p)
    for p in str(os.environ.get("PROXY_HOME_PORTS", "") or "").split(",")
    if str(p).strip().isdigit()
) or set(range(8001, 8012))
IP_FRESH_SECONDS = max(
    60, int(os.environ.get("PROXY_IP_FRESH_SECONDS", str(40 * 60)))
)
# 1024 家宽（mihomo 7901-7920）不参与注册选口，只用 Kookeey 8001-8011
BLOCKED_WORKER_PORTS = set(
    int(p)
    for p in str(os.environ.get("PROXY_BLOCKED_PORTS", "") or "").split(",")
    if str(p).strip().isdigit()
) or set(range(7901, 7921))

_TEST_LOCK = threading.RLock()
_TEST_JOB = {
    "running": False,
    "job_id": None,
    "total": 0,
    "completed": 0,
    "healthy": 0,
    "failed": 0,
    "started_at": None,
    "finished_at": None,
    "testing_ids": [],
    "batch_index": 0,
    "batch_total": 0,
    "batch_size": MAX_TEST_ITEMS,
}


class ProxyValidationError(ValueError):
    pass


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _future_utc(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _url_port(url: object) -> int | None:
    try:
        return urlsplit(str(url or "")).port
    except Exception:
        return None


def is_home_proxy(url: object) -> bool:
    try:
        parsed = urlsplit(str(url or ""))
        host = (parsed.hostname or "").lower()
        port = parsed.port
    except Exception:
        return False
    if port not in HOME_PROXY_PORTS:
        return False
    return host in {"127.0.0.1", "localhost", "::1"}


# 数据中心/云厂商 ASN 组织名关键词（小写匹配 asn_org）；
# xAI 封控收紧时空页多集中在机房段，住宅出口成功率更高。
DATACENTER_ORG_KEYWORDS = (
    "oracle",
    "amazon",
    "aws",
    "google",
    "microsoft",
    "azure",
    "hetzner",
    "digitalocean",
    "digital ocean",
    "vultr",
    "choopa",
    "linode",
    "akamai",
    "ovh",
    "contabo",
    "alibaba",
    "tencent",
    "huawei",
    "datacamp",
    "hostinger",
    "godaddy",
    "hostwinds",
    "kamatera",
    "upcloud",
    "leaseweb",
    "ionos",
    "scaleway",
    "equinix",
    "m247",
    "psychz",
    "colocation",
    "data center",
    "datacenter",
    "hosting",
)


def is_datacenter_org(asn_org: object) -> bool:
    """按出口 ASN 组织名判断是否机房/云段；组织名未知时返回 False（宁可不拦）。"""
    text = str(asn_org or "").strip().lower()
    if not text:
        return False
    return any(keyword in text for keyword in DATACENTER_ORG_KEYWORDS)


MONITOR_CONTROL_PATH = ROOT / "log" / "monitor_control.json"


def datacenter_filter_enabled() -> bool:
    """读面板开关（monitor_control.json 的 ip_pool_filter_datacenter）。

    独立小读取，避免 proxy_store ↔ monitor 循环导入；任何异常视为关闭。
    """
    try:
        raw = json.loads(
            MONITOR_CONTROL_PATH.read_text(encoding="utf-8") or "{}"
        )
        return bool(raw.get("ip_pool_filter_datacenter"))
    except Exception:
        return False


def _item_usable_for_workers(item: dict) -> bool:
    if not item.get("enabled"):
        return False
    port = _url_port(item.get("url"))
    if port in BLOCKED_WORKER_PORTS:
        return False
    status = str(item.get("status") or "")
    if is_home_proxy(item.get("url")):
        # Kookeey 家宽不因风控冷却踢出；探测失败的 unhealthy 仍排除
        return status in {"healthy", "unknown", "cooldown"}
    return status == "healthy"


def fallback_active(state: dict | None = None) -> bool:
    """当前 worker 取口是否会回退 config 代理（面板池健康项为空时）。

    供 /api/status 暴露，避免「以为在跑池内新代理、实际静默回退旧代理」。
    """
    if state is None:
        with exclusive_file_lock(LOCK_PATH):
            state, _ = _read_unlocked()
            items = [dict(item) for item in state.get("items") or []]
    else:
        items = [dict(item) for item in state.get("items") or []]
    return not any(_item_usable_for_workers(item) for item in items)


def _ip_age_seconds(item: dict, now: datetime | None = None) -> float:
    now = now or datetime.now(timezone.utc)
    ip = str(item.get("exit_ip") or "").strip()
    if not ip:
        return 10**9
    used = _parse_utc(item.get("last_used_at"))
    if used is None:
        return 10**9
    return max(0.0, (now - used).total_seconds())


def note_proxy_exit(url: object, exit_ip: object) -> bool:
    """记下这次实际出口 IP，供 40 分钟去重。"""
    try:
        normalized = normalize_proxy(url)
    except ProxyValidationError:
        return False
    ip = str(exit_ip or "").strip()
    if not ip:
        return False
    changed = False
    with exclusive_file_lock(LOCK_PATH):
        state, _ = _read_unlocked()
        for item in state["items"]:
            if item["url"] != normalized:
                continue
            item["exit_ip"] = _clean_text(ip, 64)
            item["last_used_at"] = _utc_now()
            changed = True
            break
        if changed:
            _write_unlocked(state)
    return changed


def worker_proxy_details() -> list[dict]:
    """Worker 可选出口：url + 最近出口 IP + 上次使用时间。

    面板开启「数据中心出口过滤」时跳过机房/云段（asn_org 命中关键词）；
    出口没有 ASN 数据时保留（宁可不拦不误杀）。
    """
    filter_dc = datacenter_filter_enabled()
    with exclusive_file_lock(LOCK_PATH):
        state, _ = _read_unlocked()
        changed = _release_expired_cooldowns(state)
        rows = []
        for item in state["items"]:
            if not _item_usable_for_workers(item):
                continue
            asn_org = str(item.get("asn_org") or "")
            if filter_dc and is_datacenter_org(asn_org):
                continue
            rows.append(
                {
                    "url": item["url"],
                    "exit_ip": str(item.get("exit_ip") or ""),
                    "last_used_at": str(item.get("last_used_at") or ""),
                    "status": item.get("status") or "",
                    "home": is_home_proxy(item["url"]),
                    "asn": item.get("asn"),
                    "asn_org": asn_org,
                }
            )
        if changed:
            _write_unlocked(state)
    return rows


def restore_home_proxies() -> dict:
    """启用全部家宽口并清掉风控冷却。"""
    restored = 0
    with exclusive_file_lock(LOCK_PATH):
        state, _ = _read_unlocked()
        for item in state["items"]:
            if not is_home_proxy(item.get("url")):
                continue
            changed_item = False
            if item.get("enabled") is not True:
                item["enabled"] = True
                changed_item = True
            if item.get("cooldown_reason") == "risk" or item.get("status") == "cooldown":
                item["status"] = "healthy" if item.get("exit_ip") else "unknown"
                item["cooldown_until"] = ""
                item["cooldown_reason"] = ""
                changed_item = True
            if changed_item:
                restored += 1
        if restored:
            _write_unlocked(state)
    return {"ok": True, "restored": restored}


def _parse_utc(value: object) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _clean_text(value: object, limit: int = 180) -> str:
    text = redact_log_line(str(value or ""))
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()[:limit]


def _probe_error_message(exc: object) -> str:
    raw = _clean_text(exc, 240)
    low = raw.lower()
    if "407" in low or "proxy authentication required" in low:
        return "代理鉴权失败"
    if "missing dependencies for socks" in low or "no module named 'socks'" in low:
        return "缺少 SOCKS 依赖 PySocks"
    if "name or service not known" in low or "temporary failure in name resolution" in low or "getaddrinfo failed" in low:
        return "无法解析代理主机"
    if "timeout" in low or "timed out" in low:
        return "代理连接超时"
    if "ssl" in low or "tls" in low or "certificate" in low:
        return "代理 TLS 握手失败"
    if "proxyerror" in low or "unable to connect to proxy" in low or "connection refused" in low:
        return "无法连接代理"
    match = re.search(r"(?:status|http)\s*(?:code)?\s*[:=]?\s*(\d{3})", low)
    if match:
        return f"探测服务返回 HTTP {match.group(1)}"
    return raw[:120] or "代理探测失败"


def _safe_int(value: object, default: int = 0) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return default


def normalize_proxy(value: object) -> str:
    """Return a canonical proxy URL without ever logging the input value."""
    raw = str(value or "").strip()
    if not raw:
        raise ProxyValidationError("代理地址为空")
    if any(char.isspace() for char in raw):
        raise ProxyValidationError("代理地址不能包含空白字符")

    if "://" in raw:
        try:
            scheme = (urlsplit(raw).scheme or "").lower()
        except ValueError as exc:
            raise ProxyValidationError("无法解析代理地址") from exc
        if scheme in ADVANCED_SCHEMES:
            try:
                descriptor = parse_proxy_line(raw)
            except ProxyProtocolError as exc:
                raise ProxyValidationError(
                    f"高级代理节点无效: {exc}"
                ) from exc
            return descriptor.raw_uri.strip()

    if "://" not in raw:
        parts = raw.split(":")
        if len(parts) == 2:
            host, port = parts
            raw = f"http://{host}:{port}"
        elif len(parts) >= 4:
            host, port, username = parts[:3]
            password = ":".join(parts[3:])
            if not username or not password:
                raise ProxyValidationError("代理账号或密码为空")
            raw = (
                f"http://{quote(username, safe='')}:{quote(password, safe='')}"
                f"@{host}:{port}"
            )
        else:
            raise ProxyValidationError("格式应为 URL、host:port 或 host:port:user:pass")

    try:
        try:
            validate_proxy_template_parts(raw)
        except ValueError as exc:
            raise ProxyValidationError(str(exc)) from exc
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower()
        if scheme not in ALLOWED_SCHEMES:
            raise ProxyValidationError(
                "仅支持 http、https、socks5、socks5h 及 VLESS/VMess/Trojan/Hysteria2/TUIC/SS"
            )
        if not parsed.hostname:
            raise ProxyValidationError("缺少代理主机")
        if parsed.path not in ("", "/") or parsed.query:
            raise ProxyValidationError("代理地址不能包含路径或查询参数")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ProxyValidationError("代理端口无效") from exc
        if port is None or not 1 <= port <= 65535:
            raise ProxyValidationError("代理端口必须在 1-65535 之间")

        host = parsed.hostname.lower().rstrip(".")
        if not host:
            raise ProxyValidationError("缺少代理主机")
        if ":" in host:
            host = f"[{host}]"

        username = unquote(parsed.username or "")
        password = unquote(parsed.password or "")
        if (parsed.username is None) != (parsed.password is None):
            raise ProxyValidationError("代理账号和密码必须同时填写")
        auth = ""
        if parsed.username is not None:
            if not username or not password:
                raise ProxyValidationError("代理账号或密码为空")
            auth = f"{quote(username, safe='')}:{quote(password, safe='')}@"
        return f"{scheme}://{auth}{host}:{port}"
    except ProxyValidationError:
        raise
    except Exception as exc:
        raise ProxyValidationError("无法解析代理地址") from exc


def _proxy_id(url: str) -> str:
    try:
        if (urlsplit(url).scheme or "").lower() in ADVANCED_SCHEMES:
            return parse_proxy_line(url).node_id
    except Exception:
        pass
    return hashlib.sha256(url.encode("utf-8")).hexdigest()[:20]


def _proxy_meta(url: object) -> tuple[str, str]:
    raw = str(url or "")
    try:
        parsed = urlsplit(raw)
        scheme = (parsed.scheme or "").lower()
        name = unquote(parsed.fragment or "")
    except ValueError:
        return "", ""
    if scheme in ADVANCED_SCHEMES:
        try:
            descriptor = parse_proxy_line(raw)
            return descriptor.protocol, descriptor.name or name
        except ProxyProtocolError:
            pass
    return scheme, name


def _default_state() -> dict:
    return {"version": 1, "items": [], "updated_at": _utc_now()}


def _normalize_item(raw: object) -> dict | None:
    if not isinstance(raw, dict):
        return None
    try:
        url = normalize_proxy(raw.get("url"))
    except ProxyValidationError:
        return None
    status = str(raw.get("status") or "unknown").strip().lower()
    if status not in ALLOWED_STATUSES:
        status = "unknown"
    asn = raw.get("asn")
    try:
        asn = int(asn) if asn not in (None, "") else None
    except (TypeError, ValueError):
        asn = None
    if asn is not None and asn <= 0:
        asn = None
    latency = raw.get("latency_ms")
    try:
        latency = max(0, int(latency)) if latency not in (None, "") else None
    except (TypeError, ValueError):
        latency = None
    created_at = str(raw.get("created_at") or "").strip() or _utc_now()
    protocol, name = _proxy_meta(url)
    return {
        "id": _proxy_id(url),
        "url": url,
        "protocol": protocol or _clean_text(raw.get("protocol"), 16),
        "name": _clean_text(raw.get("name") or name, 120),
        "enabled": bool(raw.get("enabled", True)),
        "status": status,
        "exit_ip": _clean_text(raw.get("exit_ip"), 64),
        "asn": asn,
        "asn_org": _clean_text(raw.get("asn_org"), 120),
        "latency_ms": latency,
        "last_checked_at": _clean_text(raw.get("last_checked_at"), 40),
        "last_error": _clean_text(raw.get("last_error"), 180),
        "failure_count": _safe_int(raw.get("failure_count")),
        "cooldown_until": _clean_text(raw.get("cooldown_until"), 40),
        "cooldown_reason": _clean_text(raw.get("cooldown_reason"), 24),
        "last_used_at": _clean_text(raw.get("last_used_at"), 40),
        "success_count": _safe_int(raw.get("success_count")),
        "risk_count": _safe_int(raw.get("risk_count")),
        "source": _clean_text(raw.get("source") or "panel", 32),
        "created_at": _clean_text(created_at, 40),
    }


def _normalize_state(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise ValueError("proxy pool state must be an object")
    items_by_id = {}
    for candidate in raw.get("items") or []:
        item = _normalize_item(candidate)
        if item:
            items_by_id[item["id"]] = item
    return {
        "version": 1,
        "items": list(items_by_id.values()),
        "updated_at": _clean_text(raw.get("updated_at"), 40) or _utc_now(),
    }


def _read_unlocked() -> tuple[dict, list[str]]:
    if not STATE_PATH.exists():
        return _default_state(), []
    try:
        import json

        raw = json.loads(STATE_PATH.read_text(encoding="utf-8") or "{}")
        return _normalize_state(raw), []
    except Exception as exc:
        return _default_state(), [_clean_text(exc)]


def _write_unlocked(state: dict) -> None:
    state["updated_at"] = _utc_now()
    atomic_write_json(STATE_PATH, _normalize_state(state))


def _release_expired_cooldowns(state: dict) -> bool:
    now = datetime.now(timezone.utc)
    changed = False
    for item in state["items"]:
        if item.get("status") != "cooldown":
            continue
        until = _parse_utc(item.get("cooldown_until"))
        if until is not None and until > now:
            continue
        reason = str(item.get("cooldown_reason") or "").strip().lower()
        # A previous exit IP does not prove that a proxy recovered from a
        # network/TLS failure. Require an explicit probe before reusing it.
        item["status"] = (
            "unknown"
            if reason == "network"
            else ("healthy" if item.get("exit_ip") else "unknown")
        )
        item["cooldown_until"] = ""
        item["cooldown_reason"] = ""
        changed = True
    return changed


def _legacy_info() -> dict:
    count = 0
    try:
        if LEGACY_PATH.is_file():
            for line in LEGACY_PATH.read_text(encoding="utf-8").splitlines():
                text = line.strip()
                if text and not text.startswith("#"):
                    count += 1
    except OSError:
        pass
    return {
        "available": count > 0,
        "count": count,
        "filename": LEGACY_PATH.name,
    }


def _public_item(item: dict, testing_ids: set[str], now: datetime) -> dict:
    cooldown_until = _parse_utc(item.get("cooldown_until"))
    remaining = 0
    if cooldown_until and cooldown_until > now:
        remaining = max(0, int((cooldown_until - now).total_seconds()))
    parsed = urlsplit(item["url"])
    scheme = (parsed.scheme or "").lower()
    protocol = str(item.get("protocol") or scheme or "")
    return {
        "id": item["id"],
        "display_url": redact_proxy(item["url"]),
        "scheme": scheme,
        "protocol": protocol,
        "name": item.get("name") or "",
        "host": parsed.hostname or "",
        "port": parsed.port,
        "has_auth": parsed.username is not None or scheme in ADVANCED_SCHEMES,
        "is_template": has_proxy_template(item["url"]),
        "enabled": item["enabled"],
        "status": "testing" if item["id"] in testing_ids else item["status"],
        "stored_status": item["status"],
        "exit_ip": item.get("exit_ip") or "",
        "asn": item.get("asn"),
        "asn_org": item.get("asn_org") or "",
        "latency_ms": item.get("latency_ms"),
        "last_checked_at": item.get("last_checked_at") or "",
        "last_error": item.get("last_error") or "",
        "failure_count": item.get("failure_count", 0),
        "cooldown_until": item.get("cooldown_until") or "",
        "cooldown_reason": item.get("cooldown_reason") or "",
        "cooldown_remaining_seconds": remaining,
        "last_used_at": item.get("last_used_at") or "",
        "success_count": item.get("success_count", 0),
        "risk_count": item.get("risk_count", 0),
        # 该出口 IP 的历史累计使用次数（所有任务合计，来自 log/ip_usage.json）
        "ip_usage": _get_ip_usage(item.get("exit_ip") or ""),
        "source": item.get("source") or "panel",
        "created_at": item.get("created_at") or "",
    }


def _get_ip_usage(exit_ip: str) -> int:
    try:
        from ip_usage_store import get_ip_usage

        return get_ip_usage(exit_ip)
    except Exception:
        return 0


def proxy_test_status() -> dict:
    with _TEST_LOCK:
        return {
            key: (list(value) if isinstance(value, list) else value)
            for key, value in _TEST_JOB.items()
        }


def read_proxy_pool(
    *,
    page: object | None = None,
    page_size: object | None = None,
) -> dict:
    with exclusive_file_lock(LOCK_PATH):
        state, errors = _read_unlocked()
        if _release_expired_cooldowns(state):
            _write_unlocked(state)
    job = proxy_test_status()
    testing_ids = set(job.get("testing_ids") or [])
    now = datetime.now(timezone.utc)
    all_items = [_public_item(item, testing_ids, now) for item in state["items"]]
    summary = {
        "total": len(all_items),
        "enabled": sum(1 for item in all_items if item["enabled"]),
        "healthy": sum(1 for item in all_items if item["stored_status"] == "healthy"),
        "unhealthy": sum(1 for item in all_items if item["stored_status"] == "unhealthy"),
        "cooldown": sum(1 for item in all_items if item["stored_status"] == "cooldown"),
        "unknown": sum(1 for item in all_items if item["stored_status"] == "unknown"),
        "usable": sum(
            1
            for item in all_items
            if item["enabled"] and item["stored_status"] == "healthy"
        ),
        "templates": sum(1 for item in all_items if item["is_template"]),
        "usable_templates": sum(
            1
            for item in all_items
            if item["is_template"]
            and item["enabled"]
            and item["stored_status"] == "healthy"
        ),
        "advanced": sum(
            1 for item in all_items if item.get("protocol") in ADVANCED_SCHEMES
        ),
    }
    pagination = None
    items = all_items
    if page is not None or page_size is not None:
        try:
            normalized_size = max(10, min(200, int(page_size or 50)))
        except (TypeError, ValueError):
            normalized_size = 50
        total_pages = max(1, (len(all_items) + normalized_size - 1) // normalized_size)
        try:
            normalized_page = max(1, min(total_pages, int(page or 1)))
        except (TypeError, ValueError):
            normalized_page = 1
        start = (normalized_page - 1) * normalized_size
        items = all_items[start : start + normalized_size]
        pagination = {
            "page": normalized_page,
            "page_size": normalized_size,
            "total": len(all_items),
            "pages": total_pages,
            "has_previous": normalized_page > 1,
            "has_next": normalized_page < total_pages,
        }
    try:
        mtime = STATE_PATH.stat().st_mtime
    except OSError:
        mtime = None
    return {
        "ok": not errors,
        "error": errors[0] if errors else None,
        "errors": errors,
        "summary": summary,
        "items": items,
        "fixed_session_hints": [
            hint
            for item in state["items"]
            if (hint := fixed_session_hint(item["url"]))
        ],
        "test_job": job,
        "legacy": _legacy_info(),
        "subscription": subscription_info(),
        "updated_at": state.get("updated_at") or "",
        "mtime": mtime,
        **({"pagination": pagination} if pagination is not None else {}),
    }


def _input_lines(values: object) -> list[str]:
    if isinstance(values, str):
        return values.splitlines()
    if isinstance(values, (list, tuple)):
        return [str(value or "") for value in values]
    return []


def import_proxies(values: object, *, source: str = "panel") -> dict:
    lines = _input_lines(values)
    if isinstance(values, str):
        raw_text = values.lstrip("\ufeff").strip()
        if raw_text and "://" not in raw_text:
            try:
                parsed_source = parse_subscription_source(raw_text)
                lines = [node.raw_uri for node in parsed_source.nodes]
            except ProxyProtocolError:
                pass
    candidates = []
    errors = []
    seen = set()
    for line_number, line in enumerate(lines, 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        if len(candidates) >= MAX_IMPORT_ITEMS:
            errors.append({"line": line_number, "error": f"单次最多导入 {MAX_IMPORT_ITEMS} 条"})
            break
        try:
            normalized = normalize_proxy(text)
        except ProxyValidationError as exc:
            errors.append({"line": line_number, "error": str(exc)})
            continue
        normalized_id = _proxy_id(normalized)
        if normalized_id in seen:
            continue
        seen.add(normalized_id)
        candidates.append(normalized)

    if not candidates:
        return {
            "ok": False,
            "error": "没有可导入的有效代理",
            "errors": errors,
            "imported_count": 0,
            "duplicate_count": 0,
        }

    imported_ids = []
    duplicate_count = 0
    fixed_session_hints = []
    with exclusive_file_lock(LOCK_PATH):
        state, _ = _read_unlocked()
        existing = {item["id"]: item for item in state["items"]}
        for url in candidates:
            item_id = _proxy_id(url)
            if item_id in existing:
                duplicate_count += 1
                continue
            item = _normalize_item(
                {
                    "url": url,
                    "enabled": True,
                    "status": "unknown",
                    "source": source,
                    "created_at": _utc_now(),
                }
            )
            if item:
                existing[item_id] = item
                imported_ids.append(item_id)
                hint = fixed_session_hint(url)
                if hint:
                    # 提示串只掩码密码，保留 {session} 用户名引导改写；
                    # redact_proxy 会连用户名一起脱敏，模板建议就失去意义了。
                    try:
                        _hp = urlsplit(hint)
                        _hint_user = unquote(_hp.username or "")
                        _masked = (
                            f"{_hp.scheme}://{quote(_hint_user, safe='')}:***@"
                            f"{_hp.hostname}:{_hp.port}"
                        )
                    except ValueError:
                        _masked = hint
                    fixed_session_hints.append(
                        {
                            "original": redact_proxy(url),
                            "suggested_template": _masked,
                        }
                    )
        state["items"] = list(existing.values())
        _write_unlocked(state)

    result = read_proxy_pool()
    result.update(
        {
            "ok": True,
            "imported_count": len(imported_ids),
            "duplicate_count": duplicate_count,
            "imported_ids": imported_ids,
            "errors": errors,
            "fixed_session_hints": fixed_session_hints,
        }
    )
    return result


def import_legacy_proxies() -> dict:
    try:
        text = LEGACY_PATH.read_text(encoding="utf-8")
    except OSError as exc:
        return {"ok": False, "error": _clean_text(exc), "imported_count": 0}
    return import_proxies(text, source="proxies.txt")


def redact_subscription_url(url: object) -> str:
    """Mask the subscription token while keeping the host visible."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
        host = parsed.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        netloc = f"{host}:{parsed.port}" if parsed.port else host
        path = parsed.path or ""
        return f"{parsed.scheme}://{netloc}{path}" + ("?***" if parsed.query else "")
    except ValueError:
        return "***"


def subscription_info() -> dict:
    try:
        data = json.loads(SUBSCRIPTION_STATE_PATH.read_text(encoding="utf-8") or "{}")
    except Exception:
        data = {}
    url = str(data.get("url") or "").strip()
    return {
        "configured": bool(url),
        "url": redact_subscription_url(url) if url else "",
        "updated_at": str(data.get("updated_at") or ""),
        "protocol_counts": dict(data.get("protocol_counts") or {}),
        "total_nodes": int(data.get("total_nodes") or 0),
        "imported_count": int(data.get("imported_count") or 0),
        "last_error": _clean_text(data.get("last_error") or ""),
    }


def _save_subscription_state(
    url: str,
    *,
    protocol_counts: dict | None = None,
    total_nodes: int = 0,
    imported_count: int = 0,
    last_error: str = "",
) -> None:
    data = {
        "url": str(url or "").strip(),
        "updated_at": _utc_now(),
        "protocol_counts": dict(protocol_counts or {}),
        "total_nodes": int(total_nodes or 0),
        "imported_count": int(imported_count or 0),
        "last_error": _clean_text(last_error),
    }
    with exclusive_file_lock(SUBSCRIPTION_LOCK_PATH):
        atomic_write_json(SUBSCRIPTION_STATE_PATH, data)


def fetch_subscription_text(url: object, timeout: float = 30.0) -> str:
    """Fetch a subscription URL server-side with bounded redirects and size."""
    current = str(url or "").strip()
    if not current:
        raise ProxyValidationError("订阅地址为空")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in current):
        raise ProxyValidationError("订阅地址包含控制字符")

    def _validate(target: str) -> None:
        try:
            parsed = urlsplit(target)
        except ValueError as exc:
            raise ProxyValidationError("订阅地址无法解析") from exc
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ProxyValidationError("订阅必须是有效的 http/https 地址")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ProxyValidationError("订阅端口无效") from exc
        if port is not None and not 1 <= port <= 65535:
            raise ProxyValidationError("订阅端口必须在 1-65535 之间")

    _validate(current)
    try:
        from curl_cffi import requests as curl_requests
    except Exception:
        curl_requests = None

    for redirect_count in range(4):
        try:
            if curl_requests is not None:
                response = curl_requests.get(
                    current,
                    timeout=timeout,
                    allow_redirects=False,
                    impersonate="chrome",
                    proxies={},
                    headers={"Accept": "text/plain, text/*;q=0.9, */*;q=0.1"},
                )
                status = int(getattr(response, "status_code", 0) or 0)
                headers = dict(getattr(response, "headers", {}) or {})
                content = bytes(getattr(response, "content", b"") or b"")
            else:
                import urllib.request

                request = urllib.request.Request(
                    current,
                    headers={
                        "Accept": "text/plain, text/*;q=0.9, */*;q=0.1",
                        "User-Agent": "GrokRegisterPanel/1",
                    },
                )
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler({})
                )
                try:
                    response = opener.open(request, timeout=timeout)
                    status = int(response.status)
                    headers = dict(response.headers.items())
                    content = response.read(SUBSCRIPTION_MAX_BYTES + 1)
                except urllib.error.HTTPError as exc:
                    status = int(exc.code)
                    headers = dict(exc.headers.items())
                    content = exc.read(SUBSCRIPTION_MAX_BYTES + 1)
        except ProxyValidationError:
            raise
        except Exception as exc:
            raise ProxyValidationError(f"订阅请求失败: {_clean_text(exc)}") from exc

        if status in (301, 302, 303, 307, 308):
            if redirect_count >= 3:
                raise ProxyValidationError("订阅重定向次数超过 3 次")
            location = ""
            for key, value in headers.items():
                if str(key).lower() == "location":
                    location = str(value or "").strip()
                    break
            if not location:
                raise ProxyValidationError("订阅重定向缺少 Location")
            current = urljoin(current, location)
            _validate(current)
            continue
        if not 200 <= status < 300:
            raise ProxyValidationError(f"订阅返回 HTTP {status}")
        if len(content) > SUBSCRIPTION_MAX_BYTES:
            raise ProxyValidationError("订阅内容超过 2 MiB 限制")
        try:
            return content.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ProxyValidationError("订阅内容不是有效 UTF-8") from exc
    raise ProxyValidationError("订阅重定向次数超过限制")


def import_subscription(url: object) -> dict:
    raw_url = str(url or "").strip()
    try:
        text = fetch_subscription_text(raw_url)
        parsed = parse_subscription_source(text)
    except (ProxyValidationError, ProxyProtocolError) as exc:
        try:
            _save_subscription_state(raw_url, last_error=str(exc))
        except Exception:
            pass
        return {"ok": False, "error": _clean_text(exc), "imported_count": 0}

    nodes = [node.raw_uri for node in parsed.nodes]
    result = import_proxies(nodes, source="subscription")
    if result.get("ok"):
        _save_subscription_state(
            raw_url,
            protocol_counts=parsed.protocol_counts,
            total_nodes=len(parsed.nodes),
            imported_count=int(result.get("imported_count") or 0),
        )
        result["protocol_counts"] = dict(parsed.protocol_counts)
        result["subscription_parse"] = parsed.as_dict()
    else:
        _save_subscription_state(
            raw_url,
            protocol_counts=parsed.protocol_counts,
            total_nodes=len(parsed.nodes),
            last_error=str(result.get("error") or ""),
        )
    result["subscription"] = subscription_info()
    return result


def refresh_subscription() -> dict:
    info = subscription_info()
    if not info.get("configured"):
        return {"ok": False, "error": "尚未保存订阅地址", "imported_count": 0}
    try:
        data = json.loads(SUBSCRIPTION_STATE_PATH.read_text(encoding="utf-8") or "{}")
    except Exception:
        data = {}
    url = str(data.get("url") or "").strip()
    if not url:
        return {"ok": False, "error": "尚未保存订阅地址", "imported_count": 0}
    return import_subscription(url)


def update_proxy(proxy_id: str, *, enabled: object | None = None) -> dict:
    proxy_id = str(proxy_id or "").strip()
    found = False
    with exclusive_file_lock(LOCK_PATH):
        state, _ = _read_unlocked()
        for item in state["items"]:
            if item["id"] != proxy_id:
                continue
            found = True
            if enabled is not None:
                if not isinstance(enabled, bool):
                    raise ProxyValidationError("enabled 必须是布尔值")
                if enabled is False and is_home_proxy(item.get("url")):
                    raise ProxyValidationError("家宽出口不能禁用")
                item["enabled"] = enabled
            break
        if not found:
            return {"ok": False, "error": "代理不存在"}
        _write_unlocked(state)
    return read_proxy_pool()


def delete_proxy(proxy_id: str) -> dict:
    proxy_id = str(proxy_id or "").strip()
    with exclusive_file_lock(LOCK_PATH):
        state, _ = _read_unlocked()
        before = len(state["items"])
        state["items"] = [item for item in state["items"] if item["id"] != proxy_id]
        if len(state["items"]) == before:
            return {"ok": False, "error": "代理不存在"}
        _write_unlocked(state)
    result = read_proxy_pool()
    result["deleted_id"] = proxy_id
    return result


def delete_proxies(proxy_ids: object) -> dict:
    requested = {
        str(value or "").strip()
        for value in (
            proxy_ids if isinstance(proxy_ids, (list, tuple, set)) else []
        )
        if re.fullmatch(r"[a-f0-9]{20}", str(value or "").strip())
    }
    if not requested:
        return {"ok": False, "error": "没有选择可删除的代理", "deleted_ids": []}
    with exclusive_file_lock(LOCK_PATH):
        state, _ = _read_unlocked()
        existing_ids = {item["id"] for item in state["items"]}
        deleted_ids = sorted(requested & existing_ids)
        if not deleted_ids:
            return {"ok": False, "error": "所选代理不存在", "deleted_ids": []}
        deleted_set = set(deleted_ids)
        state["items"] = [
            item for item in state["items"] if item["id"] not in deleted_set
        ]
        _write_unlocked(state)
    return {
        "ok": True,
        "deleted_ids": deleted_ids,
        "deleted_count": len(deleted_ids),
        "summary": read_proxy_pool()["summary"],
    }


def worker_proxy_snapshot() -> dict:
    """Return secret worker URLs plus whether a managed pool is configured."""
    with exclusive_file_lock(LOCK_PATH):
        state, _ = _read_unlocked()
        changed = _release_expired_cooldowns(state)
        urls = [
            item["url"]
            for item in state["items"]
            if _item_usable_for_workers(item)
        ]
        if changed:
            _write_unlocked(state)
    return {"configured": bool(state["items"]), "urls": urls}


def pool_endpoints() -> set[str]:
    """全部已配置代理的 host:port 集合（含冷却/禁用项）。

    取口侧用它隔离历史可信身份：ip_health 里的成功身份可能属于旧端点，
    当前池没有该端点时绝不允许跨端点复用，否则 worker 会静默跑回旧代理。
    """
    with exclusive_file_lock(LOCK_PATH):
        state, _ = _read_unlocked()
    endpoints: set[str] = set()
    for item in state.get("items") or []:
        url = str(item.get("url") or "")
        try:
            parsed = urlsplit(url)
            host = (parsed.hostname or "").lower()
            port = parsed.port
        except ValueError:
            continue
        if host:
            endpoints.add(f"{host}:{port}")
    return endpoints


def list_worker_proxies() -> list[str]:
    """Return only enabled, currently healthy proxy URLs with credentials."""
    return list(worker_proxy_snapshot()["urls"])


def mark_proxy_used(url: object) -> bool:
    try:
        normalized = normalize_proxy(url)
    except ProxyValidationError:
        return False
    changed = False
    with exclusive_file_lock(LOCK_PATH):
        state, _ = _read_unlocked()
        for item in state["items"]:
            if proxy_template_matches(item["url"], normalized):
                item["last_used_at"] = _utc_now()
                changed = True
                break
        if changed:
            _write_unlocked(state)
    return changed


def record_proxy_result(url: object, outcome: str, error: object = "") -> bool:
    """Persist runtime feedback. Email/provider failures should not call this."""
    try:
        normalized = normalize_proxy(url)
    except ProxyValidationError:
        return False
    outcome = str(outcome or "").strip().lower()
    if outcome not in {"success", "network", "risk"}:
        raise ValueError(f"unknown proxy outcome: {outcome}")
    changed = False
    with exclusive_file_lock(LOCK_PATH):
        state, _ = _read_unlocked()
        for item in state["items"]:
            if not proxy_template_matches(item["url"], normalized):
                continue
            changed = True
            item["last_used_at"] = _utc_now()
            if outcome == "success":
                item["status"] = "healthy"
                item["success_count"] += 1
                item["last_error"] = ""
                item["cooldown_until"] = ""
                item["cooldown_reason"] = ""
            elif has_proxy_template(item["url"]):
                # A Resin template can mint a fresh sticky identity. One failed
                # expanded session must not cool down the whole source template,
                # otherwise a one-entry managed pool becomes unusable and cannot
                # rotate to the next {session}.
                item["status"] = "healthy"
                item["failure_count"] += 1
                item["last_error"] = _clean_text(error) or (
                    "当前动态会话触发风控，模板仍可继续轮换"
                    if outcome == "risk"
                    else "当前动态会话网络异常，模板仍可继续轮换"
                )
                if outcome == "risk":
                    item["risk_count"] += 1
                item["cooldown_until"] = ""
                item["cooldown_reason"] = ""
            elif outcome == "risk" and is_home_proxy(normalized):
                # 家宽风控：只记账，不冷却、不禁用；换口靠 40 分钟 IP 去重
                item["risk_count"] += 1
                item["failure_count"] += 1
                item["last_error"] = _clean_text(error) or "运行时风控"
                if item.get("status") == "cooldown":
                    item["status"] = "healthy" if item.get("exit_ip") else "unknown"
                item["cooldown_until"] = ""
                item["cooldown_reason"] = ""
            else:
                item["status"] = "cooldown"
                item["failure_count"] += 1
                item["last_error"] = _clean_text(error) or (
                    "运行时风控" if outcome == "risk" else "运行时网络异常"
                )
                if outcome == "risk":
                    item["risk_count"] += 1
                    item["cooldown_reason"] = "risk"
                    item["cooldown_until"] = _future_utc(RISK_COOLDOWN_SECONDS)
                else:
                    item["cooldown_reason"] = "network"
                    item["cooldown_until"] = _future_utc(NETWORK_COOLDOWN_SECONDS)
            break
        if changed:
            _write_unlocked(state)
    return changed


def _parse_probe_payload(payload: object) -> tuple[str, int | None, str]:
    if not isinstance(payload, dict):
        raise RuntimeError("探测服务返回了无效 JSON")
    ip = str(payload.get("ip") or "").strip()
    if not ip:
        raise RuntimeError("探测服务没有返回出口 IP")
    try:
        ipaddress.ip_address(ip)
    except ValueError as exc:
        raise RuntimeError("探测服务返回了无效出口 IP") from exc

    asn = None
    org = ""
    connection = payload.get("connection")
    if isinstance(connection, dict):
        raw_asn = connection.get("asn")
        org = str(connection.get("org") or connection.get("isp") or "").strip()
        try:
            asn = int(raw_asn) if raw_asn not in (None, "") else None
        except (TypeError, ValueError):
            asn = None
    raw_org = str(payload.get("org") or "").strip()
    match = re.match(r"AS(\d+)\s*(.*)", raw_org, re.I)
    if match:
        asn = int(match.group(1))
        org = org or match.group(2).strip()
    return ip, asn, _clean_text(org, 120)


def probe_xai_signup(url: object, timeout: float = DEFAULT_TEST_TIMEOUT, *, http_get=None) -> str:
    """Require the proxy to reach the actual registration page, not only an IP API."""
    normalized = normalize_proxy(url)
    effective = effective_proxy_url(normalized)
    timeout = max(2.0, min(float(timeout), 20.0))
    from connectivity import check_xai_signup

    if http_get is None:
        from curl_cffi import requests as curl_requests

        def http_get(target, **kwargs):
            kwargs.pop("_allow_direct_fallback", None)
            kwargs["timeout"] = min(float(kwargs.get("timeout", timeout)), timeout)
            return curl_requests.get(target, **kwargs)

    _name, ok, detail = check_xai_signup(effective, http_get)
    if not ok:
        raise RuntimeError(f"xAI 注册页不可用: {detail}")
    return detail


def probe_proxy(url: object, timeout: float = DEFAULT_TEST_TIMEOUT) -> dict:
    """Probe one proxy via public IP services and return non-secret metadata."""
    normalized = normalize_proxy(url)
    normalized = expand_proxy_template(
        normalized,
        identity=f"probe-{int(time.time())}",
    )
    try:
        effective = effective_proxy_url(normalized)
    except Exception as exc:
        raise RuntimeError(_probe_error_message(exc)) from exc
    timeout = max(2.0, min(float(timeout), 20.0))
    import requests

    session = requests.Session()
    session.trust_env = False
    proxies = {"http": effective, "https": effective}
    endpoints = (
        "https://ipwho.is/",
        "https://ipinfo.io/json",
        "https://api.ipify.org?format=json",
    )
    last_error = None
    result = None
    started = time.monotonic()
    for endpoint in endpoints:
        try:
            response = session.get(
                endpoint,
                proxies=proxies,
                timeout=(min(4.0, timeout), timeout),
                headers={"Accept": "application/json", "User-Agent": "GrokRegister/1"},
            )
            response.raise_for_status()
            payload = response.json()
            if endpoint.startswith("https://ipwho.is") and payload.get("success") is False:
                raise RuntimeError("探测服务拒绝了请求")
            ip, asn, org = _parse_probe_payload(payload)
            result = {
                "ok": True,
                "exit_ip": ip,
                "asn": asn,
                "asn_org": org,
                "latency_ms": max(1, int((time.monotonic() - started) * 1000)),
                "checked_at": _utc_now(),
            }
            break
        except Exception as exc:
            last_error = exc
    if result is None:
        raise RuntimeError(_probe_error_message(last_error))
    probe_xai_signup(effective, timeout=timeout)
    return result


def _apply_probe_result(proxy_id: str, result: dict) -> None:
    with exclusive_file_lock(LOCK_PATH):
        state, _ = _read_unlocked()
        found = False
        for item in state["items"]:
            if item["id"] != proxy_id:
                continue
            found = True
            item["last_checked_at"] = result.get("checked_at") or _utc_now()
            if result.get("ok"):
                item["status"] = "healthy"
                item["exit_ip"] = _clean_text(result.get("exit_ip"), 64)
                item["asn"] = result.get("asn")
                item["asn_org"] = _clean_text(result.get("asn_org"), 120)
                item["latency_ms"] = result.get("latency_ms")
                item["last_error"] = ""
                item["cooldown_until"] = ""
                item["cooldown_reason"] = ""
            else:
                item["status"] = "unhealthy"
                item["latency_ms"] = None
                item["last_error"] = _clean_text(result.get("error")) or "代理探测失败"
                item["failure_count"] += 1
                item["cooldown_until"] = ""
                item["cooldown_reason"] = ""
            break
        if found:
            _write_unlocked(state)


def _probe_task(proxy_id: str, url: str, timeout: float) -> tuple[str, dict]:
    try:
        return proxy_id, probe_proxy(url, timeout=timeout)
    except Exception as exc:
        return proxy_id, {
            "ok": False,
            "error": _probe_error_message(exc),
            "checked_at": _utc_now(),
        }


def _run_test_job(job_id: str, selected: list[tuple[str, str]], timeout: float) -> None:
    try:
        batches = [
            selected[offset : offset + MAX_TEST_ITEMS]
            for offset in range(0, len(selected), MAX_TEST_ITEMS)
        ]
        for batch_index, batch in enumerate(batches, 1):
            with _TEST_LOCK:
                if _TEST_JOB.get("job_id") != job_id:
                    return
                _TEST_JOB["batch_index"] = batch_index
                _TEST_JOB["batch_total"] = len(batches)
                _TEST_JOB["testing_ids"] = [proxy_id for proxy_id, _ in batch]
            workers = min(4, max(1, len(batch)))
            with ThreadPoolExecutor(
                max_workers=workers,
                thread_name_prefix="proxy-test",
            ) as executor:
                futures = [
                    executor.submit(_probe_task, proxy_id, url, timeout)
                    for proxy_id, url in batch
                ]
                for future in as_completed(futures):
                    proxy_id, result = future.result()
                    _apply_probe_result(proxy_id, result)
                    with _TEST_LOCK:
                        if _TEST_JOB.get("job_id") != job_id:
                            continue
                        _TEST_JOB["completed"] += 1
                        key = "healthy" if result.get("ok") else "failed"
                        _TEST_JOB[key] += 1
                        _TEST_JOB["testing_ids"] = [
                            value
                            for value in _TEST_JOB["testing_ids"]
                            if value != proxy_id
                        ]
    finally:
        with _TEST_LOCK:
            if _TEST_JOB.get("job_id") == job_id:
                _TEST_JOB["running"] = False
                _TEST_JOB["finished_at"] = _utc_now()
                _TEST_JOB["testing_ids"] = []


def start_proxy_tests(ids: object = None, *, timeout: float = DEFAULT_TEST_TIMEOUT) -> dict:
    requested = {
        str(value or "").strip()
        for value in (ids if isinstance(ids, (list, tuple, set)) else [])
        if str(value or "").strip()
    }
    with _TEST_LOCK:
        if _TEST_JOB.get("running"):
            return {"ok": False, "error": "已有代理检测任务正在运行", **proxy_test_status()}
        with exclusive_file_lock(LOCK_PATH):
            state, _ = _read_unlocked()
            selected = [
                (item["id"], item["url"])
                for item in state["items"]
                if (item["id"] in requested if requested else item["enabled"])
            ]
        if not selected:
            return {"ok": False, "error": "没有可检测的代理"}
        job_id = hashlib.sha256(f"{time.time_ns()}:{len(selected)}".encode()).hexdigest()[:12]
        batch_total = max(1, (len(selected) + MAX_TEST_ITEMS - 1) // MAX_TEST_ITEMS)
        _TEST_JOB.update(
            {
                "running": True,
                "job_id": job_id,
                "total": len(selected),
                "completed": 0,
                "healthy": 0,
                "failed": 0,
                "started_at": _utc_now(),
                "finished_at": None,
                "testing_ids": [
                    proxy_id for proxy_id, _ in selected[:MAX_TEST_ITEMS]
                ],
                "batch_index": 1,
                "batch_total": batch_total,
                "batch_size": MAX_TEST_ITEMS,
            }
        )
        thread = threading.Thread(
            target=_run_test_job,
            args=(job_id, selected, max(2.0, min(float(timeout), 20.0))),
            name=f"proxy-test-{job_id}",
            daemon=True,
        )
        thread.start()
        return {"ok": True, **proxy_test_status()}
