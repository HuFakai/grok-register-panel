"""Asynchronous recovery jobs for pending SSO and account text files."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from runtime_platform import popen_group_kwargs, runtime_python
from account_exports import GENERATED_EXPORT_FILENAMES

try:
    from secure_files import best_effort_fchmod, ensure_private_dir, exclusive_file_lock
    from webui.process_utils import (
        find_managed_processes,
        terminate_managed_processes,
        write_pid_file,
    )
except ImportError:  # running from webui/
    from secure_files import best_effort_fchmod, ensure_private_dir, exclusive_file_lock
    from process_utils import (  # type: ignore
        find_managed_processes,
        terminate_managed_processes,
        write_pid_file,
    )

ACCOUNTS_DIR = ROOT / "accounts"
TASKS_DIR = ACCOUNTS_DIR / "tasks"
PENDING_FILE = ACCOUNTS_DIR / "sso_pending.txt"
RISK_FILE = ACCOUNTS_DIR / "sso_risk_rejected.txt"
CPA_DIR = Path(os.environ.get("CPA_AUTH_DIR", str(ROOT / "cpa_auth")))
LOG_DIR = ROOT / "log"
REPORT_FILE = LOG_DIR / "recovery_report.json"
PID_FILE = LOG_DIR / "recovery.pid"
RECOVERY_SCRIPT = ROOT / "sso_to_auth_json.py"
VENV_PY = runtime_python(ROOT)
CONFIG_FILE = ROOT / "config.json"

# /api/recovery 的账号目录扫描受面板轮询驱动，6 万+ 账号文件全量读一次
# 就要 40s+；签名盲区兜底的 TTL 保证原地改写最迟 64s 被看到。
_STATUS_LOCK = threading.Lock()
_STATUS_CACHE: dict = {"signature": None, "built_at": 0.0, "payload": None}
_STATUS_TTL_SECONDS = 64.0


def _scoped_files(root_file: Path) -> list[Path]:
    """根目录遗留 + 各任务目录下的同名附属文件（sso_pending 等）。

    账号按任务分目录后，每任务的附属文件在 accounts/tasks/<任务ID>/ 下，
    恢复流程需要汇总所有任务的文件。
    """
    files = []
    if root_file.is_file():
        files.append(root_file)
    tasks_root = ACCOUNTS_DIR / "tasks"
    if tasks_root.is_dir():
        files.extend(
            sorted(
                p for p in tasks_root.rglob(root_file.name) if p.is_file()
            )
        )
    return files


def _pending_files() -> list[Path]:
    return _scoped_files(PENDING_FILE)


def _risk_files() -> list[Path]:
    return _scoped_files(RISK_FILE)


def _parse_line(line: str) -> tuple[str, str] | None:
    raw = str(line or "").strip()
    if not raw or raw.startswith("#"):
        return None
    email = ""
    sso = raw
    if "----" in raw:
        parts = [part.strip() for part in raw.split("----")]
        email = parts[0] if len(parts) >= 2 else ""
        sso = parts[-1]
    if sso.startswith("sso="):
        sso = sso[4:].strip()
    if len(sso) < 24 or any(ch.isspace() for ch in sso):
        return None
    return email.lower(), sso


def _records_from_file(path: Path) -> dict[str, str]:
    try:
        if path.name == "sso_pending.txt":
            with exclusive_file_lock(path.with_suffix(path.suffix + ".lock")):
                lines = path.read_text(encoding="utf-8").splitlines()
        else:
            lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}
    records: dict[str, str] = {}
    for line in lines:
        parsed = _parse_line(line)
        if not parsed:
            continue
        email, sso = parsed
        if sso not in records or email:
            records[sso] = email
    return records


def _nonempty_line_count(path: Path) -> int:
    try:
        return sum(
            1
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        )
    except OSError:
        return 0


def _account_records() -> dict[str, str]:
    records: dict[str, str] = {}
    if not ACCOUNTS_DIR.is_dir():
        return records
    # 递归扫描：根目录历史账号 + tasks/<任务>/ 下各任务账号
    for path in sorted(ACCOUNTS_DIR.rglob("*.txt")):
        if path.name in (
            {"mail_credentials.txt", "sso_risk_rejected.txt", "sso_bfs_flagged.txt"}
            | GENERATED_EXPORT_FILENAMES
        ):
            continue
        for sso, email in _records_from_file(path).items():
            if sso not in records or email:
                records[sso] = email
    return records


def _dir_signature() -> tuple:
    """廉价嗅探账号/CPA 目录变化：根目录 mtime + 任务目录 mtime 之和。"""
    parts = []
    for directory in (ACCOUNTS_DIR, CPA_DIR):
        try:
            parts.append(int(directory.stat().st_mtime_ns))
        except OSError:
            parts.append(-1)
    tasks_root = ACCOUNTS_DIR / "tasks"
    try:
        parts.append(sum(
            entry.stat().st_mtime_ns
            for entry in tasks_root.iterdir()
            if entry.is_dir()
        ))
    except OSError:
        parts.append(-1)
    return tuple(parts)


def _cpa_emails() -> set[str]:
    emails: set[str] = set()
    if not CPA_DIR.is_dir():
        return emails
    for path in CPA_DIR.glob("xai-*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        email = str(data.get("email") or "").strip().lower()
        if email:
            emails.add(email)
    return emails


def _read_report() -> dict:
    try:
        report = json.loads(REPORT_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(report, dict):
        return {}
    failures = []
    for item in report.get("failures") or []:
        if not isinstance(item, dict):
            continue
        failures.append(
            {
                "index": int(item.get("index") or 0),
                "email": str(item.get("email") or "")[:120],
                "reason": str(item.get("reason") or "")[:240],
            }
        )
    return {
        "finished_at": report.get("finished_at"),
        "input_count": int(report.get("input_count") or 0),
        "skipped_existing_count": int(report.get("skipped_existing_count") or 0),
        "success_count": int(report.get("success_count") or 0),
        "failure_count": int(report.get("failure_count") or 0),
        "remaining_count": report.get("remaining_count"),
        "failures": failures[:20],
    }


def recovery_status() -> dict:
    now = time.time()
    signature = _dir_signature()
    with _STATUS_LOCK:
        cached = _STATUS_CACHE
        fresh = (
            cached.get("payload") is not None
            and cached.get("signature") == signature
            and now - float(cached.get("built_at") or 0) <= _STATUS_TTL_SECONDS
        )
        if fresh:
            return dict(cached["payload"])
    pending = sum(_nonempty_line_count(path) for path in _pending_files())
    all_records = _account_records()
    cpa_emails = _cpa_emails()
    recoverable = sum(
        1
        for email in all_records.values()
        if not email or email not in cpa_emails
    )
    jobs = find_managed_processes(ROOT, ("sso_to_auth_json.py",))
    payload = {
        "ok": True,
        "running": bool(jobs),
        "pid": jobs[0]["pid"] if jobs else None,
        "pending_count": pending,
        "account_record_count": len(all_records),
        "recoverable_count": recoverable,
        "risk_rejected_count": sum(
            _nonempty_line_count(path) for path in _risk_files()
        ),
        "last_report": _read_report(),
    }
    with _STATUS_LOCK:
        _STATUS_CACHE.update(
            {"signature": signature, "built_at": now, "payload": payload}
        )
    return dict(payload)


def start_recovery(scope: str = "pending") -> dict:
    normalized_scope = str(scope or "pending").strip().lower()
    if normalized_scope not in ("pending", "accounts"):
        return {"ok": False, "error": f"unknown recovery scope: {normalized_scope}"}
    if find_managed_processes(ROOT, ("run_until_100.py", "run_batch_headless.py")):
        return {"ok": False, "error": "registration task is running"}
    existing = find_managed_processes(ROOT, ("sso_to_auth_json.py",))
    if existing:
        return {"ok": False, "error": "recovery already running", "pid": existing[0]["pid"]}
    if not VENV_PY.is_file():
        return {"ok": False, "error": f"missing runtime python: {VENV_PY}"}
    if not CONFIG_FILE.is_file():
        return {"ok": False, "error": f"missing config: {CONFIG_FILE}"}

    status = recovery_status()
    count = status["pending_count"] if normalized_scope == "pending" else status["recoverable_count"]
    if count <= 0:
        return {"ok": False, "error": "no recoverable records", "status": status}

    ensure_private_dir(LOG_DIR)
    timestamp = time.strftime("%Y%m%d-%H%M%S")
    log_path = LOG_DIR / f"recovery-{timestamp}-{normalized_scope}.log"
    fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        best_effort_fchmod(fd, 0o600)
    except OSError:
        pass
    output = os.fdopen(fd, "w", encoding="utf-8")
    command = [
        str(VENV_PY),
        "-u",
        str(RECOVERY_SCRIPT),
        "--from-config",
        str(CONFIG_FILE),
        "--report-json",
        str(REPORT_FILE),
    ]
    if normalized_scope == "pending":
        command.extend(
            (
                "--accounts-dir",
                str(ACCOUNTS_DIR),
                "--pending-only",
                "--consume-success",
            )
        )
    else:
        command.extend(("--accounts-dir", str(ACCOUNTS_DIR)))
    try:
        process = subprocess.Popen(
            command,
            cwd=str(ROOT),
            stdout=output,
            stderr=subprocess.STDOUT,
            env={**os.environ, "PYTHONUNBUFFERED": "1"},
            **popen_group_kwargs(),
        )
    finally:
        output.close()
    write_pid_file(PID_FILE, process.pid)
    return {
        "ok": True,
        "running": True,
        "pid": process.pid,
        "scope": normalized_scope,
        "input_count": count,
        "log": log_path.name,
    }


def stop_recovery() -> dict:
    killed = terminate_managed_processes(ROOT, ("sso_to_auth_json.py",))
    return {"ok": True, "killed": killed, "status": recovery_status()}
