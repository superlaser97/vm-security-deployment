#!/usr/bin/env python3
"""Offline scanner integration test using stub binaries; no malware is used."""
import hashlib
import json
import os
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]

with tempfile.TemporaryDirectory(prefix="linux-security-test-") as temp:
    base = pathlib.Path(temp)
    fakebin = base / "bin"
    fakebin.mkdir()
    sample = base / "sample.txt"
    sample.write_text("harmless test fixture\n", encoding="utf-8")
    rules = base / "rules"
    rules.mkdir()
    (rules / "test.yar").write_text(
        'rule Test_Rule { strings: $a = "fixture" condition: $a }\n',
        encoding="utf-8",
    )

    clam = fakebin / "clamscan"
    clam.write_text('#!/bin/sh\necho "$4: Test.Signature FOUND"\nexit 1\n', encoding="utf-8")
    yara = fakebin / "yara"
    yara.write_text(
        '#!/bin/sh\n'
        'last=""\n'
        'for arg in "$@"; do last="$arg"; done\n'
        'echo "Test_Rule [severity=\\"critical\\" description=\\"synthetic test\\" author=\\"unit-test\\"] $last"\n'
        'exit 0\n',
        encoding="utf-8",
    )
    clam.chmod(0o755)
    yara.chmod(0o755)

    event_log = base / "events.json"
    config = base / "config.json"
    config.write_text(
        json.dumps({
            "scan_paths": [str(sample)],
            "yara_rule_dir": str(rules),
            "event_log": str(event_log),
            "operational_log": str(base / "scan.log"),
            "scan_timeout_seconds": 30,
            "yara_include_metadata": True,
        }),
        encoding="utf-8",
    )
    env = os.environ.copy()
    env["PATH"] = str(fakebin) + os.pathsep + env.get("PATH", "")
    subprocess.run(
        ["python3", str(ROOT / "integrations/security_scan.py"), str(config)],
        env=env,
        check=True,
    )

    events = [json.loads(line) for line in event_log.read_text(encoding="utf-8").splitlines()]
    by_type = {event["event_type"]: event for event in events}
    assert "clamav_detection" in by_type, events
    assert "yara_detection" in by_type, events
    assert by_type["yara_detection"]["rule"] == "Test_Rule"
    assert by_type["yara_detection"]["rule_severity"] == "critical"
    assert by_type["yara_detection"]["rule_description"] == "synthetic test"
    assert by_type["yara_detection"]["rule_author"] == "unit-test"
    expected_sha256 = hashlib.sha256(sample.read_bytes()).hexdigest()
    assert by_type["clamav_detection"]["file_sha256"] == expected_sha256
    assert by_type["clamav_detection"]["file_size_bytes"] == sample.stat().st_size
    assert by_type["clamav_detection"]["file_owner"]
    assert by_type["clamav_detection"]["file_group"]
    assert by_type["clamav_detection"]["file_mode"]
    assert by_type["clamav_detection"]["file_hash_status"] == "computed"
    assert by_type["yara_detection"]["file_sha256"] == expected_sha256
    assert all("timestamp" in event and "hostname" in event for event in events)
    assert not any(event["event_type"] == "security_scan_completed" for event in events)

    print("PASS: ClamAV and metadata-rich YARA detections emit valid JSON; clean scan completion is not alerted")


    # An empty operator-managed YARA directory is a configuration warning, not
    # a high-severity Wazuh scanner error on every daily run.
    empty_rules = base / "empty-rules"
    empty_rules.mkdir()
    no_rules_event_log = base / "no-rules-events.json"
    no_rules_operational_log = base / "no-rules-scan.log"
    no_rules_config = json.loads(config.read_text(encoding="utf-8"))
    no_rules_config.update({
        "yara_rule_dir": str(empty_rules),
        "event_log": str(no_rules_event_log),
        "operational_log": str(no_rules_operational_log),
    })
    config.write_text(json.dumps(no_rules_config), encoding="utf-8")
    no_rules_run = subprocess.run(
        ["python3", str(ROOT / "integrations/security_scan.py"), str(config)],
        env=env, check=False, capture_output=True, text=True,
    )
    assert no_rules_run.returncode == 0, no_rules_run.stdout + no_rules_run.stderr
    no_rules_events = [json.loads(line) for line in no_rules_event_log.read_text().splitlines()]
    assert any(event["event_type"] == "clamav_detection" for event in no_rules_events)
    assert not any(event["event_type"] == "security_scan_error" for event in no_rules_events)
    assert "YARA scan skipped" in no_rules_operational_log.read_text(encoding="utf-8")

    # A missing configured path makes coverage partial: remaining paths are
    # scanned, an orchestrator event is emitted, and the process exits non-zero.
    partial_event_log = base / "partial-events.json"
    partial_operational_log = base / "partial-scan.log"
    partial_config = json.loads(config.read_text(encoding="utf-8"))
    partial_config.update({
        "scan_paths": [str(sample), str(base / "missing-scan-target")],
        "yara_rule_dir": str(rules),
        "event_log": str(partial_event_log),
        "operational_log": str(partial_operational_log),
    })
    config.write_text(json.dumps(partial_config), encoding="utf-8")
    partial_run = subprocess.run(
        ["python3", str(ROOT / "integrations/security_scan.py"), str(config)],
        env=env, check=False, capture_output=True, text=True,
    )
    assert partial_run.returncode == 1, partial_run.stdout + partial_run.stderr
    partial_events = [json.loads(line) for line in partial_event_log.read_text().splitlines()]
    assert any(event["event_type"] == "clamav_detection" for event in partial_events)
    assert any(event["event_type"] == "yara_detection" for event in partial_events)
    coverage_events = [
        event for event in partial_events
        if event["event_type"] == "security_scan_error" and event["scanner"] == "orchestrator"
    ]
    assert len(coverage_events) == 1, partial_events
    assert coverage_events[0]["result"] == "partial"
    assert coverage_events[0]["unavailable_paths"] == [str(base / "missing-scan-target")]

    # If every target is unavailable, no scanner is invoked and the run fails.
    no_targets_event_log = base / "no-targets-events.json"
    no_targets_config = partial_config | {
        "scan_paths": [str(base / "missing-entire-tree")],
        "event_log": str(no_targets_event_log),
    }
    config.write_text(json.dumps(no_targets_config), encoding="utf-8")
    no_targets_run = subprocess.run(
        ["python3", str(ROOT / "integrations/security_scan.py"), str(config)],
        env=env, check=False, capture_output=True, text=True,
    )
    assert no_targets_run.returncode == 1, no_targets_run.stdout + no_targets_run.stderr
    no_targets_events = [json.loads(line) for line in no_targets_event_log.read_text().splitlines()]
    assert len(no_targets_events) == 1
    assert no_targets_events[0]["event_type"] == "security_scan_error"
    assert no_targets_events[0]["scanner"] == "orchestrator"
    assert no_targets_events[0]["result"] == "error"

    print("PASS: missing/partial scan paths fail visibly; empty YARA rules do not generate recurring Wazuh errors.")
