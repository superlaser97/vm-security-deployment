#!/usr/bin/env python3
"""Offline scanner integration test using stub binaries; no malware is used."""
import json, os, pathlib, subprocess, tempfile
ROOT = pathlib.Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix="linux-security-test-") as temp:
    base = pathlib.Path(temp)
    fakebin = base / "bin"
    fakebin.mkdir()
    sample = base / "sample.txt"
    sample.write_text("harmless test fixture\n")
    rules = base / "rules"
    rules.mkdir()
    (rules / "test.yar").write_text('rule Test_Rule { strings: $a = "fixture" condition: $a }\n')
    clam = fakebin / "clamscan"
    clam.write_text('#!/bin/sh\necho "$4: Test.Signature FOUND"\nexit 1\n')
    yara = fakebin / "yara"
    yara.write_text('#!/bin/sh\necho "Test_Rule $3"\nexit 0\n')
    clam.chmod(0o755); yara.chmod(0o755)
    event_log = base / "events.json"
    config = base / "config.json"
    config.write_text(json.dumps({"scan_paths":[str(sample)], "yara_rule_dir":str(rules),
        "event_log":str(event_log), "operational_log":str(base/"scan.log"), "scan_timeout_seconds":30}))
    env = os.environ.copy()
    env["PATH"] = str(fakebin) + os.pathsep + env.get("PATH", "")
    subprocess.run(["python3", str(ROOT/"integrations/security_scan.py"), str(config)], env=env, check=True)
    events = [json.loads(line) for line in event_log.read_text().splitlines()]
    types = [e["event_type"] for e in events]
    assert "clamav_detection" in types, types
    assert "yara_detection" in types, types
    assert all("timestamp" in e and "hostname" in e for e in events)
    assert not any(t == "security_scan_completed" for t in types)
    print("PASS: detection events are valid JSON; no clean-scan alert emitted")
