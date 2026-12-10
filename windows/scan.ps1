#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
Starts an on-demand Microsoft Defender Antivirus scan.
Does not install ClamAV or another antivirus. Wazuh receives Defender events
from Microsoft-Windows-Windows Defender/Operational.
#>
[CmdletBinding()]
param(
  [ValidateSet("QuickScan", "FullScan")]
  [string]$ScanType = "QuickScan",
  [switch]$UpdateSignatures
)
$ErrorActionPreference = "Stop"
if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) {
  throw "Microsoft Defender Antivirus is unavailable on this endpoint."
}
$status = Get-MpComputerStatus
if (-not $status.AntivirusEnabled) { throw "Microsoft Defender Antivirus is not enabled." }
if ($UpdateSignatures) { Update-MpSignature }
Write-Host "Starting Microsoft Defender $ScanType on $env:COMPUTERNAME."
Start-MpScan -ScanType $ScanType
Write-Host "Scan request submitted. Review Defender Operational events and Wazuh alerts."
