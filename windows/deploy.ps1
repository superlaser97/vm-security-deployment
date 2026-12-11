#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
Windows endpoint installer: Microsoft Defender Antivirus + Wazuh Agent.
Does not install ClamAV, Sysmon or a third-party antivirus. Defender policy
remains under GPO/MDM control.
#>
[CmdletBinding()]
param(
  [string]$Manager,
  [string]$AgentName = $env:COMPUTERNAME,
  [string]$AgentGroup = "windows-servers",
  [string]$WazuhAgentVersion = "4.14.11-1",
  [switch]$InstallDefenderFeature,
  [switch]$RefreshDefenderSignatures,
  [switch]$SetDailyQuickScan,
  [ValidatePattern('^\d{2}:\d{2}:\d{2}$')]
  [string]$DailyQuickScanTime = "02:15:00"
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$StateRoot = Join-Path $env:ProgramData "VMSecurity"
$LogRoot = Join-Path $StateRoot "logs"
$LogFile = Join-Path $LogRoot ("deploy-{0}.log" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
$ProgramFilesX86 = [Environment]::GetEnvironmentVariable("ProgramFiles(x86)")
$AgentHome = Join-Path $ProgramFilesX86 "ossec-agent"
$AgentConfig = Join-Path $AgentHome "ossec.conf"
$AgentService = "WazuhSvc"

function Write-Log {
  param([string]$Message)
  $line = "{0} {1}" -f (Get-Date -Format "yyyy-MM-ddTHH:mm:ssK"), $Message
  Write-Host $line
  if (Test-Path $LogRoot) { Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8 }
}
function Test-WindowsServer {
  $osInfo = Get-CimInstance Win32_OperatingSystem
  return ([int]$osInfo.ProductType -ne 1)
}
function Get-DefenderStatus {
  if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) { return $null }
  return Get-MpComputerStatus
}
function Initialize-Defender {
  if ($InstallDefenderFeature) {
    if (-not (Test-WindowsServer)) { throw "-InstallDefenderFeature applies only to Windows Server." }
    if (-not (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue)) {
      throw "Install-WindowsFeature is unavailable. Use a supported Windows Server image with Server Manager tools."
    }
    $feature = Get-WindowsFeature -Name Windows-Defender
    if (-not $feature.Installed) {
      $result = Install-WindowsFeature -Name Windows-Defender
      if (-not $result.Success) { throw "Windows Defender feature installation failed." }
      if ($result.RestartNeeded -eq "Yes") { Write-Warning "Restart Windows to complete Defender feature installation." }
    }
  }
  $status = Get-DefenderStatus
  if (-not $status) {
    throw "Microsoft Defender Antivirus PowerShell module is unavailable. Confirm Defender is installed. This script will not install another antivirus."
  }
  $summary = "Defender: AMServiceEnabled={0}; AntivirusEnabled={1}; RealTimeProtectionEnabled={2}; SignatureLastUpdated={3}" -f @(
    $status.AMServiceEnabled, $status.AntivirusEnabled,
    $status.RealTimeProtectionEnabled, $status.AntivirusSignatureLastUpdated
  )
  Write-Log $summary
  if (-not $status.AMServiceEnabled -or -not $status.AntivirusEnabled -or -not $status.RealTimeProtectionEnabled) {
    Write-Warning "Defender is not fully active. A third-party AV, passive mode or central policy may explain this. No policy will be overridden."
  }
  if ($RefreshDefenderSignatures -and $status.AntivirusEnabled) { Update-MpSignature }
  if ($SetDailyQuickScan) {
    Set-MpPreference -ScanScheduleDay Everyday -ScanScheduleQuickScanTime $DailyQuickScanTime
    Write-Log "Requested daily Defender quick scan at $DailyQuickScanTime local time. Central policy may override this."
  }
}
function Resolve-Manager {
  if ([string]::IsNullOrWhiteSpace($Manager) -and [Environment]::UserInteractive) {
    $script:Manager = Read-Host "Enter Wazuh Manager or load-balancer DNS name/IP"
  }
  if ([string]::IsNullOrWhiteSpace($Manager)) { throw "Pass -Manager <DNS-or-IP>." }
  if ($Manager -notmatch '^[A-Za-z0-9][A-Za-z0-9.:-]*$') {
    throw "Invalid Manager address. Use a DNS name, IPv4 address or unbracketed IPv6 address."
  }
}
function Install-WazuhAgent {
  $service = Get-Service -Name $AgentService -ErrorAction SilentlyContinue
  if ($service) {
    if (-not (Test-Path -LiteralPath $AgentConfig)) { throw "Wazuh service exists but ossec.conf is missing." }
    [xml]$xml = Get-Content -LiteralPath $AgentConfig -Raw
    $addressNode = $xml.SelectSingleNode("/ossec_config/client/server/address")
    if (-not $addressNode) { throw "Existing Wazuh Agent has no Manager address. Inspect and enrol it manually." }
    if ($addressNode.InnerText -ne $Manager) {
      throw "Existing Wazuh Agent points to '$($addressNode.InnerText)', not '$Manager'. This script will not silently repoint or re-enrol it."
    }
    Write-Log "Wazuh Agent already installed; preserving current installation and enrollment."
    if ($service.Status -ne "Running") { Start-Service -Name $AgentService }
    return
  }
  $msiName = "wazuh-agent-$WazuhAgentVersion.msi"
  $msiUri = "https://packages.wazuh.com/4.x/windows/$msiName"
  $msiPath = Join-Path $env:TEMP $msiName
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  Write-Log "Downloading official Wazuh Agent MSI: $msiUri"
  Invoke-WebRequest -Uri $msiUri -OutFile $msiPath -UseBasicParsing
  $signature = Get-AuthenticodeSignature -FilePath $msiPath
  if ($signature.Status -ne "Valid") {
    Remove-Item -LiteralPath $msiPath -Force -ErrorAction SilentlyContinue
    throw "Wazuh MSI signature is not valid ($($signature.Status)); refusing to install."
  }
  try {
    $arguments = @(
      "/i", ('"{0}"' -f $msiPath), "/qn", "/norestart",
      ('WAZUH_MANAGER="{0}"' -f $Manager),
      ('WAZUH_AGENT_GROUP="{0}"' -f $AgentGroup),
      ('WAZUH_AGENT_NAME="{0}"' -f $AgentName)
    )
    $process = Start-Process -FilePath "msiexec.exe" -ArgumentList $arguments -Wait -PassThru
    if ($process.ExitCode -notin @(0, 3010)) { throw "Wazuh MSI installation failed: exit code $($process.ExitCode)." }
    if ($process.ExitCode -eq 3010) { Write-Warning "Windows requires a restart to complete Wazuh Agent installation." }
  }
  finally { Remove-Item -LiteralPath $msiPath -Force -ErrorAction SilentlyContinue }
  $installed = Get-Service -Name $AgentService -ErrorAction SilentlyContinue
  if (-not $installed) { throw "Wazuh Agent service was not created." }
  Set-Service -Name $AgentService -StartupType Automatic
  if ($installed.Status -ne "Running") { Start-Service -Name $AgentService }
  Write-Log "Wazuh Agent service is installed and running."
}

$os = Get-CimInstance Win32_OperatingSystem
if (-not [Environment]::Is64BitOperatingSystem) { throw "64-bit Windows is required." }
if ($os.Caption -notmatch "Windows 10|Windows 11|Windows Server 2016|Windows Server 2019|Windows Server 2022|Windows Server 2025") {
  throw "Unsupported Windows edition: $($os.Caption). Supported: Windows 10/11 and Windows Server 2016 or later."
}
New-Item -ItemType Directory -Path $LogRoot -Force | Out-Null
Write-Log "Starting deployment on $($os.Caption), version $($os.Version)."
Resolve-Manager
if ($AgentGroup -notmatch '^[A-Za-z0-9_.-]{1,128}$' -or $AgentGroup -in @(".", "..")) { throw "Invalid Wazuh Agent group name." }
if ($AgentName -notmatch '^[A-Za-z0-9_.-]{1,128}$') { throw "Invalid Wazuh Agent name." }
if ($WazuhAgentVersion -notmatch '^\d+\.\d+\.\d+-\d+$') { throw "Wazuh Agent version must use form 4.x.y-z." }
Initialize-Defender
Install-WazuhAgent
Write-Log "Deployment completed. Copy wazuh-manager/windows/agent.conf to /var/ossec/etc/shared/$AgentGroup/agent.conf on the Manager."
Write-Log "Check Wazuh log at '$AgentHome\ossec.log'. Use windows/scan.ps1 for an on-demand scan."
