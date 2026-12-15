#!/usr/bin/env python3
"""Static validation for two-step installers and confirmed endpoint uninstallers."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def read(path: str) -> str:
    file_path = ROOT / path
    assert file_path.is_file(), f"Missing file: {path}"
    return file_path.read_text(encoding="utf-8")

readme = read("README.md")
manager_bootstrap = read("manager-install.sh")
manager_setup = read("wazuh-manager/setup.sh")
linux_install = read("install.sh")
linux_uninstall = read("uninstall.sh")
windows_install = read("windows/install.ps1")
windows_deploy = read("windows/deploy.ps1")
windows_uninstall = read("windows/uninstall.ps1")
manager_readme = read("wazuh-manager/README.md")

for fragment in ("manager-install.sh", "install.sh", "windows/install.ps1",
                 "uninstall.sh", "windows/uninstall.ps1"):
    assert fragment in readme, f"README does not mention {fragment}"

assert "wazuh-manager/setup.sh" in manager_bootstrap
assert "linux_group" not in manager_setup.lower() or "--linux-group" in manager_setup
assert "apply-manager-config.sh" in manager_setup
assert "windows/agent.conf" in manager_setup
assert "--skip-linux" in manager_setup and "--skip-windows" in manager_setup
assert "linux-servers" in manager_setup
assert "windows-servers" in manager_setup

assert "deploy.sh" in linux_install
assert "--manager" in linux_install
assert "--group NAME" in linux_install
assert "--group NAME" in read("deploy.sh")
for marker in ("/etc/cron.d/linux-security-daily-scan",
               "/etc/audit/rules.d/50-linux-security.rules",
               "/etc/audit/rules.d/60-linux-security-enhanced.rules",
               "/opt/linux-security/bin/security_scan.py"):
    assert marker in linux_uninstall
assert "Continue? [y/N]" in linux_uninstall
assert "installed-packages" in linux_uninstall
assert "--yes" in linux_uninstall

assert "windows/deploy.ps1" in windows_install
assert "Invoke-WebRequest" in windows_install
assert "& $TempScript" in windows_install
assert "Get-AuthenticodeSignature" in windows_deploy
assert "Get-MpComputerStatus" in windows_deploy
assert "wazuh-agent-installed-by-project" in windows_uninstall
assert "Continue? [y/N]" in windows_uninstall
assert "msiexec.exe" in windows_uninstall
assert "Defender" in windows_uninstall

assert "manager-install.sh -o manager-install.sh\nsudo bash manager-install.sh" in readme
assert "install.sh -o install.sh\nsudo bash install.sh --manager" in readme
assert "manager-install.sh -o manager-install.sh" in manager_readme
assert "sudo bash manager-install.sh --telegram" in manager_readme
assert "install.sh -o install.sh" in linux_install
assert "sudo bash install.sh [OPTIONS]" in linux_install
assert "manager-install.sh -o manager-install.sh" in manager_bootstrap
assert "sudo bash manager-install.sh [OPTIONS]" in manager_bootstrap
assert "Get-LatestWazuhAgentVersion" in windows_deploy
assert "client.keys" in windows_deploy
assert "latest available 4.x" in readme
print("PASS: two-step interactive installation, in-place Agent updates and confirmed uninstall entry points are present.")
