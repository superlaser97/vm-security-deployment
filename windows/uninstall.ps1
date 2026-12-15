#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([switch]$Yes)
$ErrorActionPreference = "Stop"
$StateRoot = Join-Path $env:ProgramData "VMSecurity"
$OwnershipMarker = Join-Path $StateRoot "wazuh-agent-installed-by-project"
$RemoveAgent = Test-Path -LiteralPath $OwnershipMarker

Write-Host ""
Write-Host "VM Security Deployment - Windows endpoint removal"
Write-Host "The following project-managed items will be removed:"
Write-Host "  - Deployment state and logs under $StateRoot"
if ($RemoveAgent) {
  Write-Host "  - Wazuh Agent (installed by this project)"
} else {
  Write-Host "  - Wazuh Agent will be retained (not recorded as installed by this project)"
}
Write-Host "  - Microsoft Defender, its settings, and Windows security policies will remain unchanged."
Write-Host ""
if (-not $Yes) {
  $answer = Read-Host "Continue? [y/N]"
  if ($answer -notmatch '^(?i:y|yes)$') {
    Write-Host "Cancelled. No changes made."
    exit 0
  }
}

if ($RemoveAgent) {
  $uninstallEntries = @()
  $registryRoots = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
  )
  foreach ($root in $registryRoots) {
    if (Test-Path $root) {
      $uninstallEntries += Get-ChildItem $root | ForEach-Object { Get-ItemProperty $_.PSPath } |
        Where-Object { $_.DisplayName -like "Wazuh Agent*" }
    }
  }
  foreach ($entry in $uninstallEntries) {
    $productCode = $entry.PSChildName
    if ($productCode -notmatch '^\{[0-9A-Fa-f-]{36}\}$') {
      throw "Could not safely identify the Wazuh Agent MSI product code. Use Windows Apps & Features to remove it."
    }
    $process = Start-Process -FilePath "msiexec.exe" -ArgumentList @("/x", $productCode, "/qn", "/norestart") -Wait -PassThru
    if ($process.ExitCode -notin @(0, 1605, 3010)) {
      throw "Wazuh Agent removal failed with exit code $($process.ExitCode)."
    }
    if ($process.ExitCode -eq 3010) { Write-Warning "Windows must be restarted to complete removal." }
  }
  Write-Host "Project-installed Wazuh Agent removal completed."
  Write-Warning "Remove the disconnected endpoint entry from the Wazuh Manager when appropriate."
} else {
  Write-Host "Wazuh Agent retained because it was not recorded as installed by this project."
}

if (Test-Path -LiteralPath $StateRoot) {
  Remove-Item -LiteralPath $StateRoot -Recurse -Force
  Write-Host "Removed project state and logs at $StateRoot."
}
Write-Host "Microsoft Defender Antivirus and its security settings were not changed."
