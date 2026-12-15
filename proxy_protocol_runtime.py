"""Lazy sing-box runtime for advanced proxy nodes (VLESS/VMess/Trojan/SS/HY2/TUIC).

HTTP(S) and SOCKS proxies keep using the existing native path.  Advanced
subscription nodes are parsed by ``proxy_protocols`` and exposed as a local
HTTP endpoint only when a worker or probe actually needs them.
"""
from __future__ import annotations

import atexit
import copy
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

from proxy_protocols import (
    ADVANCED_SCHEMES,
    NATIVE_SCHEMES,
    ProxyDescriptor,
    ProxyProtocolError,
    parse_proxy_line,
)


ROOT = Path(__file__).resolve().parent
DEFAULT_IDLE_TTL = 120
DEFAULT_CACHE_MAX = 16


class ProxyRuntimeError(RuntimeError):
    """Raised when an advanced proxy node cannot be turned into a local endpoint."""


@dataclass
class RuntimeEntry:
    node_id: str
    protocol: str
    process: subprocess.Popen
    port: int
    config_path: str
    last_used: float

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def alive(self) -> bool:
        return self.process is not None and self.process.poll() is None


def _load_runtime_config() -> dict:
    """Read only the runtime settings we need; never log the config content."""
    try:
        return json.loads((ROOT / "config.json").read_text(encoding="utf-8") or "{}")
    except Exception:
        return {}


def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = str(os.environ.get(name, "") or "").strip()
    if not raw:
        return int(default)
    try:
        return max(minimum, int(raw))
    except (TypeError, ValueError):
        return int(default)


class ProtocolRuntimeManager:
    """Keep at most a bounded number of sing-box processes alive."""

    def __init__(self, config: dict | None = None, log=None):
        self.config = dict(config or _load_runtime_config())
        self.log = log or (lambda _message: None)
        self.backend = str(self.config.get("proxy_protocol_backend") or "auto").strip().lower()
        self.executable = str(self.config.get("proxy_singbox_path") or "").strip()
        self.start_timeout = max(
            3, int(self.config.get("proxy_protocol_start_timeout_sec") or 10)
        )
        self.idle_ttl = _env_int(
            "PROXY_RUNTIME_IDLE_TTL_SEC",
            max(0, int(self.config.get("proxy_runtime_idle_ttl_sec", DEFAULT_IDLE_TTL) or 0)),
            0,
        )
        self.cache_max = _env_int(
            "PROXY_RUNTIME_CACHE_MAX",
            max(1, int(self.config.get("proxy_runtime_cache_max", DEFAULT_CACHE_MAX) or DEFAULT_CACHE_MAX)),
            1,
        )
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._entries: dict[str, RuntimeEntry] = {}
        self._starting: set[str] = set()
        self._closed = False

    def _find_executable(self) -> str:
        if self.backend == "native-only":
            raise ProxyRuntimeError(
                "高级代理协议已被 proxy_protocol_backend=native-only 禁用"
            )
        raw_env = str(os.environ.get("PROXY_SINGBOX_PATH", "") or "").strip()
        candidates: list[str] = []
        for value in (raw_env, self.executable):
            if value:
                candidates.append(os.path.expanduser(value))
        candidates.append(str(ROOT / "bin" / "sing-box"))
        found = shutil.which("sing-box")
        if found:
            candidates.append(found)
        for candidate in candidates:
            path = Path(candidate)
            if path.is_file() and os.access(path, os.X_OK):
                return str(path)
        raise ProxyRuntimeError(
            "检测到高级代理节点，但未找到 sing-box；请安装到 PATH、"
            "放到项目 bin/sing-box，或配置 proxy_singbox_path"
        )

    @staticmethod
    def _free_port() -> int:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])
        finally:
            sock.close()

    @staticmethod
    def _build_config(descriptor: ProxyDescriptor, port: int) -> dict:
        outbound = copy.deepcopy(descriptor.outbound_config or {})
        if not outbound:
            raise ProxyRuntimeError("高级代理节点缺少 outbound 配置")
        outbound["tag"] = "proxy"
        return {
            "log": {"level": "warn", "timestamp": True},
            "inbounds": [
                {
                    "type": "http",
                    "tag": "local-http",
                    "listen": "127.0.0.1",
                    "listen_port": int(port),
                }
            ],
            "outbounds": [outbound],
            "route": {"final": "proxy"},
        }

    @staticmethod
    def _write_config(value: dict) -> str:
        fd, path = tempfile.mkstemp(prefix="grok-register-proxy-", suffix=".json")
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(value, handle, ensure_ascii=False, separators=(",", ":"))
                handle.write("\n")
            return path
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                os.unlink(path)
            except OSError:
                pass
            raise

    def _check_config(self, executable: str, path: str) -> None:
        try:
            completed = subprocess.run(
                [executable, "check", "-c", path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=self.start_timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise ProxyRuntimeError("sing-box 配置检查超时") from exc
        except Exception as exc:
            raise ProxyRuntimeError(f"无法执行 sing-box check: {exc}") from exc
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "configuration rejected").strip()
            raise ProxyRuntimeError(f"sing-box 配置检查失败: {detail[:500]}")

    @staticmethod
    def _port_ready(port: int) -> bool:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.2)
        try:
            return sock.connect_ex(("127.0.0.1", int(port))) == 0
        finally:
            sock.close()

    def _start_entry(self, descriptor: ProxyDescriptor) -> RuntimeEntry:
        executable = self._find_executable()
        errors: list[str] = []
        for attempt in range(1, 4):
            port = self._free_port()
            path = self._write_config(self._build_config(descriptor, port))
            process = None
            try:
                self._check_config(executable, path)
                process = subprocess.Popen(
                    [executable, "run", "-c", path],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                deadline = time.time() + self.start_timeout
                while time.time() < deadline:
                    code = process.poll()
                    if code is not None:
                        raise ProxyRuntimeError(f"sing-box 在本地代理就绪前退出，code={code}")
                    if self._port_ready(port):
                        self.log(
                            f"[*] 高级代理运行时已就绪: {descriptor.protocol} -> "
                            f"127.0.0.1:{port}"
                        )
                        return RuntimeEntry(
                            descriptor.node_id,
                            descriptor.protocol,
                            process,
                            port,
                            path,
                            time.time(),
                        )
                    time.sleep(0.05)
                raise ProxyRuntimeError("等待 sing-box 本地代理启动超时")
            except Exception as exc:
                errors.append(f"attempt={attempt} port={port}: {exc}")
                if process is not None:
                    try:
                        process.terminate()
                        process.wait(timeout=2)
                    except Exception:
                        try:
                            process.kill()
                        except Exception:
                            pass
                try:
                    os.unlink(path)
                except OSError:
                    pass
        raise ProxyRuntimeError(
            "sing-box 启动失败（已重试 3 次）: " + "; ".join(errors)
        )

    @staticmethod
    def _stop_entry(entry: RuntimeEntry) -> None:
        try:
            if entry.process is not None and entry.process.poll() is None:
                entry.process.terminate()
                try:
                    entry.process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    entry.process.kill()
                    entry.process.wait(timeout=2)
        except Exception:
            pass
        if entry.config_path:
            try:
                os.unlink(entry.config_path)
            except OSError:
                pass

    def _cleanup_locked(self, now: float | None = None) -> list[RuntimeEntry]:
        now = time.time() if now is None else float(now)
        stale: list[RuntimeEntry] = []
        for key, entry in list(self._entries.items()):
            if not entry.alive:
                stale.append(self._entries.pop(key))
            elif self.idle_ttl >= 0 and now - entry.last_used >= self.idle_ttl:
                stale.append(self._entries.pop(key))
        if len(self._entries) > self.cache_max:
            ordered = sorted(
                self._entries.items(), key=lambda pair: pair[1].last_used
            )
            for key, entry in ordered[: len(self._entries) - self.cache_max]:
                if self._entries.pop(key, None) is entry:
                    stale.append(entry)
        return stale

    def cleanup_idle(self) -> int:
        with self._condition:
            stale = self._cleanup_locked()
        for entry in stale:
            self._stop_entry(entry)
        return len(stale)

    def _ensure_entry(self, descriptor: ProxyDescriptor) -> RuntimeEntry:
        while True:
            with self._condition:
                stale = self._cleanup_locked()
                current = self._entries.get(descriptor.node_id)
                if current is not None and current.alive:
                    current.last_used = time.time()
                    endpoint = current
                    should_start = False
                elif descriptor.node_id in self._starting:
                    endpoint = None
                    should_start = False
                    self._condition.wait(timeout=0.25)
                else:
                    self._starting.add(descriptor.node_id)
                    endpoint = None
                    should_start = True
            for entry in stale:
                self._stop_entry(entry)
            if endpoint is not None:
                return endpoint
            if should_start:
                break
            if self._closed:
                raise ProxyRuntimeError("代理运行时已关闭")

        try:
            entry = self._start_entry(descriptor)
            with self._condition:
                self._entries[descriptor.node_id] = entry
                return entry
        finally:
            with self._condition:
                self._starting.discard(descriptor.node_id)
                self._condition.notify_all()

    def resolve(self, proxy_url: str) -> str:
        """Return an HTTP-compatible endpoint for the supplied proxy URI."""
        raw = str(proxy_url or "").strip()
        if not raw:
            return raw
        scheme = ""
        try:
            scheme = (urlsplit(raw).scheme or "").lower()
        except ValueError:
            pass
        if scheme in NATIVE_SCHEMES or not scheme:
            return raw
        if scheme not in ADVANCED_SCHEMES:
            raise ProxyRuntimeError(f"不支持的代理协议: {scheme}")
        if self.backend == "native-only":
            raise ProxyRuntimeError("高级代理协议已被 proxy_protocol_backend=native-only 禁用")
        try:
            descriptor = parse_proxy_line(raw)
        except ProxyProtocolError as exc:
            raise ProxyRuntimeError(str(exc)) from exc
        if descriptor.backend != "sing-box":
            return raw
        entry = self._ensure_entry(descriptor)
        return entry.proxy_url

    def active_snapshot(self) -> dict:
        self.cleanup_idle()
        with self._condition:
            now = time.time()
            return {
                key: {
                    "protocol": value.protocol,
                    "port": value.port,
                    "alive": value.alive,
                    "idle_sec": int(max(0, now - value.last_used)),
                }
                for key, value in self._entries.items()
            }

    def shutdown(self) -> None:
        with self._condition:
            self._closed = True
            entries = list(self._entries.values())
            self._entries.clear()
            self._starting.clear()
            self._condition.notify_all()
        for entry in entries:
            self._stop_entry(entry)


_MANAGER_LOCK = threading.Lock()
_MANAGER: Optional[ProtocolRuntimeManager] = None


def get_runtime_manager() -> ProtocolRuntimeManager:
    global _MANAGER
    with _MANAGER_LOCK:
        if _MANAGER is None:
            _MANAGER = ProtocolRuntimeManager()
        return _MANAGER


def effective_proxy_url(proxy_url: object) -> str:
    """Translate an advanced proxy URI to its local HTTP endpoint."""
    raw = str(proxy_url or "").strip()
    if not raw:
        return ""
    try:
        scheme = (urlsplit(raw).scheme or "").lower()
    except ValueError:
        return raw
    if scheme not in ADVANCED_SCHEMES:
        return raw
    return get_runtime_manager().resolve(raw)


def is_advanced_proxy(proxy_url: object) -> bool:
    try:
        return (urlsplit(str(proxy_url or "")).scheme or "").lower() in ADVANCED_SCHEMES
    except ValueError:
        return False


def shutdown_runtime() -> None:
    global _MANAGER
    with _MANAGER_LOCK:
        manager = _MANAGER
        _MANAGER = None
    if manager is not None:
        manager.shutdown()


atexit.register(shutdown_runtime)
