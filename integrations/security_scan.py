#!/usr/bin/env python3
"""Daily ClamAV/YARA scanner with structured Wazuh JSON event output."""
from __future__ import annotations

import datetime as dt
import grp
import hashlib
import json
import os
import pathlib
import pwd
import re
import socket
import stat
import subprocess
import sys
import uuid
from typing import Any

CONFIG_PATH = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(
    "/etc/linux-security/security-scan.json"
)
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
    record = {
        "timestamp": now(),
        "event_type": event_type,
        "hostname": socket.getfqdn(),
        "scanner": scanner,
        "severity": severity,
        "result": result,
        "scan_id": SCAN_ID,
    }
    record.update(fields)
    append_json(CFG["event_log"], record)



def file_metadata(file_path: str) -> dict[str, Any]:
    """Return forensic metadata for a detected file.

    file_owner is the current filesystem owner, not necessarily the person or
    process that introduced the file. The scheduled scanner cannot establish
    that actor retrospectively.
    """
    target = pathlib.Path(file_path)
    try:
        info = target.stat()
    except OSError as exc:
        return {"file_metadata_error": f"{type(exc).__name__}: {exc}"}

    try:
        owner = pwd.getpwuid(info.st_uid).pw_name
    except KeyError:
        owner = str(info.st_uid)
    try:
        group = grp.getgrgid(info.st_gid).gr_name
    except KeyError:
        group = str(info.st_gid)

    metadata: dict[str, Any] = {
        "file_owner": owner,
        "file_group": group,
        "file_uid": info.st_uid,
        "file_gid": info.st_gid,
        "file_mode": f"{stat.S_IMODE(info.st_mode):04o}",
        "file_size_bytes": info.st_size,
        "file_mtime_utc": dt.datetime.fromtimestamp(
            info.st_mtime, dt.timezone.utc
        ).isoformat(),
    }

    if not stat.S_ISREG(info.st_mode):
        metadata["file_hash_status"] = "not_regular_file"
        return metadata

    digest = hashlib.sha256()
    try:
        with target.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        metadata["file_sha256"] = digest.hexdigest()
        metadata["file_hash_status"] = "computed"
    except OSError as exc:
        metadata["file_hash_status"] = "unavailable"
        metadata["file_hash_error"] = f"{type(exc).__name__}: {exc}"
    return metadata


def operational(message: str) -> None:
    path = pathlib.Path(CFG["operational_log"])
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as stream:
        stream.write(f"[{now()}] {message}\n")


def run(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout, check=False)


def scan_timeout() -> int:
    try:
        return max(1, int(CFG.get("scan_timeout_seconds", 14400)))
    except (TypeError, ValueError):
        return 14400


def targets(paths: list[str]) -> tuple[list[str], list[str]]:
    existing: list[str] = []
    unavailable: list[str] = []
    for entry in paths:
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError("Every scan_paths entry must be a non-empty string")
        p = pathlib.Path(entry)
        accessible = os.access(p, os.R_OK)
        if p.is_dir():
            accessible = accessible and os.access(p, os.X_OK)
        if p.exists() and (p.is_dir() or p.is_file()) and accessible:
            existing.append(str(p))
        else:
            unavailable.append(entry)
            operational(f"WARNING: scan path is missing, unsupported, or unreadable and was skipped: {entry}")
    return existing, unavailable


def clamav_scan(path: str) -> bool:
    try:
        result = run(
            ["clamscan", "--recursive", "--infected", "--no-summary", path],
            scan_timeout(),
        )
    except subprocess.TimeoutExpired:
        emit(
            "security_scan_error", "clamav", "high", "error",
            path=path, error="ClamAV scan timed out",
        )
        operational(f"ERROR: ClamAV timeout for {path}")
        return False

    if result.returncode == 1:
        for line in result.stdout.splitlines():
            if line.rstrip().endswith("FOUND"):
                file_name, _, signature = line.partition(": ")
                emit(
                    "clamav_detection", "clamav", "critical", "infected",
                    file=file_name,
                    signature=signature.removesuffix(" FOUND"),
                    **file_metadata(file_name),
                )
    elif result.returncode != 0:
        emit(
            "security_scan_error", "clamav", "high", "error",
            path=path,
            exit_code=result.returncode,
            error=(result.stderr.strip() or result.stdout.strip() or "ClamAV failed"),
        )
        operational(f"ERROR: ClamAV exited {result.returncode} for {path}")
        return False
    return True


def parse_yara_metadata(raw: str) -> dict[str, str]:
    """Parse YARA's -m metadata display (key=\"value\" pairs)."""
    values: dict[str, str] = {}
    pattern = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)="((?:\\.|[^"\\])*)"')
    for match in pattern.finditer(raw):
        escaped_value = match.group(2)
        try:
            value = json.loads('"' + escaped_value + '"')
        except json.JSONDecodeError:
            value = escaped_value
        values[match.group(1).lower()] = str(value)
    return values


def parse_yara_match(line: str, metadata_enabled: bool) -> tuple[str, str, str, dict[str, str]]:
    """Return rule name, file path, raw metadata and parsed metadata."""
    raw_metadata = ""
    if metadata_enabled and " [" in line and "] " in line:
        rule_name, rest = line.split(" [", 1)
        raw_metadata, file_path = rest.split("] ", 1)
    else:
        parts = line.split(maxsplit=1)
        if len(parts) != 2:
            raise ValueError(f"Unrecognised YARA output line: {line}")
        rule_name, file_path = parts
    return rule_name.strip(), file_path.strip(), raw_metadata, parse_yara_metadata(raw_metadata)


def severity_from_metadata(metadata: dict[str, str]) -> str:
    value = (metadata.get("severity") or metadata.get("risk") or "high").strip().lower()
    aliases = {
        "critical": "critical",
        "severe": "critical",
        "high": "high",
        "medium": "medium",
        "moderate": "medium",
        "low": "low",
        "info": "low",
        "informational": "low",
    }
    # Unknown/missing metadata stays high; metadata must not silently lower detections.
    return aliases.get(value, "high")


def yara_scan(path: str, rules: list[str]) -> bool:
    metadata_enabled = bool(CFG.get("yara_include_metadata", True))
    all_ok = True
    for rule_file in rules:
        command = ["yara", "-r"]
        if metadata_enabled:
            command.append("-m")
        command.extend([rule_file, path])
        try:
            result = run(command, scan_timeout())
        except subprocess.TimeoutExpired:
            emit(
                "security_scan_error", "yara", "high", "error",
                path=path, rule_file=rule_file, error="YARA scan timed out",
            )
            operational(f"ERROR: YARA timeout for {path} using {rule_file}")
            all_ok = False
            continue

        if result.returncode == 0:
            for line in result.stdout.splitlines():
                try:
                    rule_name, file_path, raw_metadata, metadata = parse_yara_match(
                        line, metadata_enabled
                    )
                except ValueError as exc:
                    emit(
                        "security_scan_error", "yara", "high", "error",
                        path=path, rule_file=rule_file, error=str(exc),
                    )
                    all_ok = False
                    continue
                severity = severity_from_metadata(metadata)
                emit(
                    "yara_detection", "yara", severity, "matched",
                    rule=rule_name,
                    file=file_path,
                    rule_file=rule_file,
                    rule_severity=severity,
                    rule_metadata=metadata,
                    rule_metadata_raw=raw_metadata,
                    rule_description=metadata.get("description", ""),
                    rule_author=metadata.get("author", ""),
                    rule_reference=metadata.get("reference", ""),
                    rule_mitre=metadata.get("mitre", ""),
                    yara_metadata_profile=("enabled" if metadata_enabled else "disabled"),
                    **file_metadata(file_path),
                )
        elif result.returncode not in (1,):
            emit(
                "security_scan_error", "yara", "high", "error",
                path=path,
                rule_file=rule_file,
                exit_code=result.returncode,
                error=(result.stderr.strip() or "YARA failed"),
            )
            operational(f"ERROR: YARA exited {result.returncode} for {path}")
            all_ok = False
    return all_ok


def main() -> int:
    global CFG, SCAN_ID
    CFG = load_config()
    SCAN_ID = str(uuid.uuid4())
    configured_paths = CFG["scan_paths"]
    if not isinstance(configured_paths, list) or not configured_paths:
        raise ValueError("scan_paths must be a non-empty list")

    existing, unavailable = targets(configured_paths)
    scan_failed = bool(unavailable)
    if unavailable:
        no_targets = not existing
        emit(
            "security_scan_error",
            "orchestrator",
            "high" if no_targets else "medium",
            "error" if no_targets else "partial",
            error=(
                "No configured scan paths were available; no files were scanned"
                if no_targets
                else "Scan coverage was incomplete because configured paths were unavailable"
            ),
            configured_paths=configured_paths,
            unavailable_paths=unavailable,
        )
    if not existing:
        operational("ERROR: no configured scan paths were available; no files were scanned")
        return 1

    rules_dir = pathlib.Path(CFG["yara_rule_dir"])
    rules = sorted(str(p) for p in rules_dir.glob("*.yar"))
    rules += sorted(str(p) for p in rules_dir.glob("*.yara"))
    if not rules:
        # YARA rules are operator-supplied and the directory is empty on a
        # fresh install. This is an unconfigured optional capability, not a
        # scanner execution failure; keep it in the operational log only.
        operational(f"WARNING: no YARA .yar/.yara rules found in {rules_dir}; YARA scan skipped")

    for path in existing:
        if not clamav_scan(path):
            scan_failed = True
        if rules and not yara_scan(path, rules):
            scan_failed = True

    if scan_failed:
        operational(f"Daily security scan ended with errors or incomplete coverage; scan_id={SCAN_ID}")
        return 1
    operational(f"Daily security scan completed; scan_id={SCAN_ID}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        try:
            CFG = load_config()
            SCAN_ID = str(uuid.uuid4())
            emit(
                "security_scan_error", "orchestrator", "high", "error",
                error=f"unhandled scanner exception: {type(exc).__name__}: {exc}",
            )
            operational(f"FATAL: {type(exc).__name__}: {exc}")
        except Exception as nested:
            print(f"FATAL: {exc}; unable to write event: {nested}", file=sys.stderr)
        sys.exit(1)
