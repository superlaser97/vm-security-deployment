#!/usr/bin/env python3
"""Offline scanner integration test using stub binaries; no malware is used."""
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
    assert all("timestamp" in event and "hostname" in event for event in events)
    assert not any(event["event_type"] == "security_scan_completed" for event in events)

    print("PASS: ClamAV and metadata-rich YARA detections emit valid JSON; clean scan completion is not alerted")
