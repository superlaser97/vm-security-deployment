#Requires -Version 5.1
[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)][string]$Manager,
  [string]$AgentName = $env:COMPUTERNAME,
  [string]$AgentGroup = "windows-servers",
  [string]$Ref = "main",
  [switch]$InstallDefenderFeature,
  [switch]$RefreshDefenderSignatures,
  [switch]$SetDailyQuickScan
)
$ErrorActionPreference = "Stop"
if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Open PowerShell as Administrator and run this installer again."
}
if ($Ref -notmatch '^[A-Za-z0-9._/-]+$' -or $Ref.Contains("..") -or $Ref.StartsWith("/") -or $Ref.EndsWith("/")) {
  throw "Invalid Git reference."
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Uri = "https://raw.githubusercontent.com/superlaser97/vm-security-deployment/$Ref/windows/deploy.ps1"
$TempScript = Join-Path $env:TEMP ("vm-security-deploy-" + [Guid]::NewGuid().ToString("N") + ".ps1")
try {
  Write-Host "Downloading the Windows endpoint installer from the project repository."
  Invoke-WebRequest -Uri $Uri -OutFile $TempScript -UseBasicParsing
  $Arguments = @{
    Manager = $Manager
    AgentName = $AgentName
    AgentGroup = $AgentGroup
  }
  if ($InstallDefenderFeature) { $Arguments.InstallDefenderFeature = $true }
  if ($RefreshDefenderSignatures) { $Arguments.RefreshDefenderSignatures = $true }
  if ($SetDailyQuickScan) { $Arguments.SetDailyQuickScan = $true }
  & $TempScript @Arguments
  if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { throw "Windows endpoint installer failed with exit code $LASTEXITCODE." }
}
finally {
  Remove-Item -LiteralPath $TempScript -Force -ErrorAction SilentlyContinue
}
