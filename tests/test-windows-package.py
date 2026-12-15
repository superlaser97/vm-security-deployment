#!/usr/bin/env python3
"""Static validation for the Windows-native deployment package."""
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "windows" / "deploy.ps1"
INSTALL = ROOT / "windows" / "install.ps1"
UNINSTALL = ROOT / "windows" / "uninstall.ps1"
SCAN = ROOT / "windows" / "scan.ps1"
MANAGER = ROOT / "wazuh-manager" / "windows" / "agent.conf"
README = ROOT / "windows" / "README.md"

for path in (DEPLOY, INSTALL, UNINSTALL, SCAN, MANAGER, README):
    assert path.is_file(), f"Missing Windows package file: {path.relative_to(ROOT)}"

xml_root = ET.parse(MANAGER).getroot()
assert xml_root.tag == "agent_config"
assert xml_root.attrib.get("os") == "Windows"
localfiles = xml_root.findall("./localfile")
assert any(node.findtext("location") == "Microsoft-Windows-Windows Defender/Operational"
           and node.findtext("log_format") == "eventchannel" for node in localfiles)

syscheck = xml_root.find("syscheck")
assert syscheck is not None
assert syscheck.findtext("disabled") == "no"
assert syscheck.findtext("scan_on_start") == "yes"
assert syscheck.findall("windows_registry")
assert syscheck.findall("directories")

deploy = DEPLOY.read_text(encoding="utf-8")
install = INSTALL.read_text(encoding="utf-8")
uninstall = UNINSTALL.read_text(encoding="utf-8")
scan = SCAN.read_text(encoding="utf-8")
readme = README.read_text(encoding="utf-8")
for fragment in ("Get-MpComputerStatus", "Get-AuthenticodeSignature",
                 "WAZUH_MANAGER=", "WAZUH_AGENT_GROUP=", "WAZUH_AGENT_NAME="):
    assert fragment in deploy, f"Missing installer capability: {fragment}"
for fragment in ("Invoke-WebRequest", "windows/deploy.ps1", "& $TempScript"):
    assert fragment in install, f"Missing bootstrap capability: {fragment}"
for fragment in ("wazuh-agent-installed-by-project", "msiexec.exe", "Get-ItemProperty", "Continue? [y/N]"):
    assert fragment in uninstall, f"Missing uninstall capability: {fragment}"
for fragment in ("Start-MpScan", "Get-MpComputerStatus"):
    assert fragment in scan, f"Missing scan capability: {fragment}"
assert "Microsoft Defender Antivirus" in readme and "Microsoft Defender Antivirus" in deploy
assert "does not install clamav" in readme.lower()
assert "Does not install ClamAV" in deploy
assert "Sysmon" in readme and "optional" in readme.lower()
assert "Defender and its settings" in readme
assert "Get-LatestWazuhAgentVersion" in deploy
assert "client.keys" in deploy
assert "https://documentation.wazuh.com/current/installation-guide/packages-list.html" in deploy
assert r"wazuh-agent-(4\.\d+\.\d+-\d+)\.msi" in deploy
assert 'Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/"' not in deploy
print("PASS: Windows-native install, official Wazuh package discovery, uninstall, Defender collection and Manager XML are present.")
