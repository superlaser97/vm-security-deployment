#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
  [switch]$RemoveWazuhAgent,
  [switch]$RemoveLogs
)
$ErrorActionPreference = "Stop"
$StateRoot = Join-Path $env:ProgramData "VMSecurity"

Write-Host "Removing this project's Windows endpoint files."
if ($RemoveWazuhAgent) {
  $uninstallEntries = @()
  $registryRoots = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
  )
  foreach ($root in $registryRoots) {
    if (Test-Path $root) {
      $uninstallEntries += Get-ChildItem $root | ForEach-Object {
        Get-ItemProperty $_.PSPath
      } | Where-Object { $_.DisplayName -like "Wazuh Agent*" }
    }
  }
  if (-not $uninstallEntries) {
    Write-Host "Wazuh Agent is not registered as an installed application."
  } else {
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
    Write-Host "Wazuh Agent uninstall completed."
    Write-Warning "Remove the disconnected endpoint entry from the Wazuh Manager when appropriate."
  }
} else {
  Write-Host "Wazuh Agent retained. Re-run with -RemoveWazuhAgent to uninstall it."
}

if ($RemoveLogs -and (Test-Path $StateRoot)) {
  Remove-Item -LiteralPath $StateRoot -Recurse -Force
  Write-Host "Removed $StateRoot."
} else {
  Write-Host "Installation logs retained at $StateRoot."
}

Write-Host "Microsoft Defender Antivirus and its security settings were not changed."
