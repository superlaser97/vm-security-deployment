#!/usr/bin/env python3
"""Daily ClamAV/YARA scanner with structured Wazuh JSON event output."""
from __future__ import annotations
import datetime as dt
import json
import pathlib
import socket
import subprocess
import sys
import uuid
from typing import Any

CONFIG_PATH = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path("/etc/linux-security/security-scan.json")
CFG: dict[str, Any] = {}
SCAN_ID = ""

def load_config() -> dict[str, Any]:
    if not CONFIG_PATH.is_file():
        raise FileNotFoundError(f"Configuration not found: {CONFIG_PATH}")
    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    for key in ("scan_paths", "yara_rule_dir", "event_log", "operational_log"):
        if key not in cfg:
            raise ValueError(f"Missing config key: {key}")
    return cfg

def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()

def append_json(path: str, record: dict[str, Any]) -> None:
    target = pathlib.Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(record, sort_keys=True) + "\n")

def emit(event_type: str, scanner: str, severity: str, result: str, **fields: Any) -> None:
    record = {"timestamp": now(), "event_type": event_type, "hostname": socket.getfqdn(),
              "scanner": scanner, "severity": severity, "result": result, "scan_id": SCAN_ID}
    record.update(fields)
    append_json(CFG["event_log"], record)

def operational(message: str) -> None:
    path = pathlib.Path(CFG["operational_log"])
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as stream:
        stream.write(f"[{now()}] {message}\n")

def run(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout, check=False)

def targets(paths: list[str]) -> list[str]:
    existing = []
    for entry in paths:
        p = pathlib.Path(entry)
        if p.exists():
            existing.append(str(p))
        else:
            operational(f"WARNING: scan path does not exist and was skipped: {entry}")
    return existing

def clamav_scan(path: str) -> None:
    try:
        result = run(["clamscan", "--recursive", "--infected", "--no-summary", path], 14400)
    except subprocess.TimeoutExpired:
        emit("security_scan_error", "clamav", "high", "error", path=path, error="ClamAV scan timed out")
        operational(f"ERROR: ClamAV timeout for {path}")
        return
    if result.returncode == 1:
        for line in result.stdout.splitlines():
            if line.rstrip().endswith("FOUND"):
                file_name, _, signature = line.partition(": ")
                emit("clamav_detection", "clamav", "critical", "infected",
                     file=file_name, signature=signature.removesuffix(" FOUND"))
    elif result.returncode != 0:
        emit("security_scan_error", "clamav", "high", "error", path=path,
             exit_code=result.returncode, error=(result.stderr.strip() or result.stdout.strip() or "ClamAV failed"))
        operational(f"ERROR: ClamAV exited {result.returncode} for {path}")

def yara_scan(path: str, rules: list[str]) -> None:
    for rule_file in rules:
        try:
            result = run(["yara", "-r", rule_file, path], 14400)
        except subprocess.TimeoutExpired:
            emit("security_scan_error", "yara", "high", "error", path=path,
                 rule_file=rule_file, error="YARA scan timed out")
            operational(f"ERROR: YARA timeout for {path} using {rule_file}")
            continue
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                parts = line.split(maxsplit=1)
                if len(parts) == 2:
                    emit("yara_detection", "yara", "high", "matched",
                         rule=parts[0], file=parts[1], rule_file=rule_file)
        elif result.returncode not in (1,):
            emit("security_scan_error", "yara", "high", "error", path=path,
                 rule_file=rule_file, exit_code=result.returncode,
                 error=(result.stderr.strip() or "YARA failed"))
            operational(f"ERROR: YARA exited {result.returncode} for {path}")

def main() -> int:
    global CFG, SCAN_ID
    CFG = load_config()
    SCAN_ID = str(uuid.uuid4())
    configured_paths = CFG["scan_paths"]
    if not isinstance(configured_paths, list) or not configured_paths:
        raise ValueError("scan_paths must be a non-empty list")
    existing = targets(configured_paths)
    rules_dir = pathlib.Path(CFG["yara_rule_dir"])
    rules = sorted(str(p) for p in rules_dir.glob("*.yar")) + sorted(str(p) for p in rules_dir.glob("*.yara"))
    if not rules:
        emit("security_scan_error", "yara", "high", "error",
             error=f"no YARA .yar/.yara rules found in {rules_dir}; YARA scan skipped")
        operational(f"ERROR: YARA skipped because no .yar/.yara rules were found in {rules_dir}")
    for path in existing:
        clamav_scan(path)
        if rules:
            yara_scan(path, rules)
    operational(f"Daily security scan completed; scan_id={SCAN_ID}")
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        try:
            CFG = load_config()
            SCAN_ID = str(uuid.uuid4())
            emit("security_scan_error", "orchestrator", "high", "error",
                 error=f"unhandled scanner exception: {type(exc).__name__}: {exc}")
            operational(f"FATAL: {type(exc).__name__}: {exc}")
        except Exception as nested:
            print(f"FATAL: {exc}; unable to write event: {nested}", file=sys.stderr)
        sys.exit(1)
