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
function Get-LatestWazuhAgentVersion {
  # The packages.wazuh.com directory index may return HTTP 403. Use Wazuh's
  # published package list instead; it identifies the current Windows MSI.
  $packageListUri = "https://documentation.wazuh.com/current/installation-guide/packages-list.html"
  try {
    $packageList = Invoke-WebRequest -Uri $packageListUri -UseBasicParsing
  }
  catch {
    throw "Could not retrieve the official Wazuh package list ($packageListUri): $($_.Exception.Message)"
  }

  $versionMatches = [regex]::Matches(
    $packageList.Content,
    '(?i)wazuh-agent-(4\.\d+\.\d+-\d+)\.msi'
  )
  $versions = @($versionMatches | ForEach-Object {
    $rawVersion = $_.Groups[1].Value
    [pscustomobject]@{
      Raw = $rawVersion
      Sort = [version](($rawVersion -replace '-', '.'))
    }
  } | Sort-Object -Property Sort -Descending)

  if (-not $versions -or $versions.Count -eq 0) {
    throw "Could not find a Wazuh 4.x Windows Agent MSI in the official package list ($packageListUri)."
  }
  return $versions[0].Raw
}
function Install-WazuhAgent {
  $service = Get-Service -Name $AgentService -ErrorAction SilentlyContinue
  $WazuhAgentVersion = Get-LatestWazuhAgentVersion
  if ($WazuhAgentVersion -notmatch '^4\.\d+\.\d+-\d+$') { throw "Wazuh Agent version must be a Wazuh 4.x version in form 4.x.y-z." }

  $existing = [bool]$service
  $configBackup = $null
  $keysPath = Join-Path $AgentHome "client.keys"
  $keysBackup = $null
  if ($existing) {
    if (-not (Test-Path -LiteralPath $AgentConfig)) { throw "Wazuh service exists but ossec.conf is missing." }
    [xml]$xml = Get-Content -LiteralPath $AgentConfig -Raw
    $addressNode = $xml.SelectSingleNode("/ossec_config/client/server/address")
    if (-not $addressNode) { throw "Existing Wazuh Agent has no Manager address. Inspect and enrol it manually." }
    if ($addressNode.InnerText -ne $Manager) {
      throw "Existing Wazuh Agent points to '$($addressNode.InnerText)', not '$Manager'. This script will not silently repoint or re-enrol it."
    }
    $configBackup = Join-Path $env:TEMP ("ossec-{0}.conf" -f [Guid]::NewGuid().ToString("N"))
    Copy-Item -LiteralPath $AgentConfig -Destination $configBackup
    if (Test-Path -LiteralPath $keysPath) {
      $keysBackup = Join-Path $env:TEMP ("client-{0}.keys" -f [Guid]::NewGuid().ToString("N"))
      Copy-Item -LiteralPath $keysPath -Destination $keysBackup
    }
    Write-Log "Existing Wazuh Agent detected; preserving ossec.conf and client.keys while upgrading."
  }

  $msiName = "wazuh-agent-$WazuhAgentVersion.msi"
  $msiUri = "https://packages.wazuh.com/4.x/windows/$msiName"
  $msiPath = Join-Path $env:TEMP $msiName
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  Write-Log "Downloading official Wazuh Agent MSI: $msiUri"
  try {
    Invoke-WebRequest -Uri $msiUri -OutFile $msiPath -UseBasicParsing
    $signature = Get-AuthenticodeSignature -FilePath $msiPath
    if ($signature.Status -ne "Valid") { throw "Wazuh MSI signature is not valid ($($signature.Status)); refusing to install." }
    $arguments = @("/i", ('"{0}"' -f $msiPath), "/qn", "/norestart")
    if (-not $existing) {
      $arguments += @(
        ('WAZUH_MANAGER="{0}"' -f $Manager),
        ('WAZUH_AGENT_GROUP="{0}"' -f $AgentGroup),
        ('WAZUH_AGENT_NAME="{0}"' -f $AgentName)
      )
    }
    $process = Start-Process -FilePath "msiexec.exe" -ArgumentList $arguments -Wait -PassThru
    if ($process.ExitCode -notin @(0, 3010)) { throw "Wazuh MSI installation/upgrade failed: exit code $($process.ExitCode)." }
    if ($process.ExitCode -eq 3010) { Write-Warning "Windows requires a restart to complete the Wazuh Agent upgrade." }

    if ($existing) {
      if ($configBackup -and (Test-Path $configBackup)) { Copy-Item -LiteralPath $configBackup -Destination $AgentConfig -Force }
      if ($keysBackup -and (Test-Path $keysBackup)) { Copy-Item -LiteralPath $keysBackup -Destination $keysPath -Force }
    } else {
      $ownership = Join-Path $StateRoot "wazuh-agent-installed-by-project"
      New-Item -ItemType File -Path $ownership -Force | Out-Null
    }
  }
  finally {
    Remove-Item -LiteralPath $msiPath -Force -ErrorAction SilentlyContinue
    if ($configBackup) { Remove-Item -LiteralPath $configBackup -Force -ErrorAction SilentlyContinue }
    if ($keysBackup) { Remove-Item -LiteralPath $keysBackup -Force -ErrorAction SilentlyContinue }
  }
  $installed = Get-Service -Name $AgentService -ErrorAction SilentlyContinue
  if (-not $installed) { throw "Wazuh Agent service was not created." }
  Set-Service -Name $AgentService -StartupType Automatic
  if ($installed.Status -ne "Running") { Start-Service -Name $AgentService }
  else { Restart-Service -Name $AgentService -Force }
  Write-Log "Wazuh Agent $WazuhAgentVersion installed/upgraded; service is running."
}

$os = Get-CimInstance Win32_OperatingSystem
if (-not [Environment]::Is64BitOperatingSystem) { throw "64-bit Windows is required." }
if ($os.Caption -notmatch "Windows 10|Windows 11|Windows Server 2016|Windows Server 2019|Windows Server 2022|Windows Server 2025") {
  throw "Unsupported Windows edition: $($os.Caption). Supported: Windows 10/11 and Windows Server 2016 or later."
}
New-Item -ItemType Directory -Path $LogRoot -Force | Out-Null
# Keep this project's deployment logs for 90 days. Only deploy-*.log files
# created by this script are eligible; unrelated files are never removed.
$LogRetentionCutoff = (Get-Date).AddDays(-90)
try {
  Get-ChildItem -LiteralPath $LogRoot -File -Filter "deploy-*.log" -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -lt $LogRetentionCutoff } |
    Remove-Item -Force -ErrorAction Stop
}
catch {
  Write-Warning "Could not prune one or more expired VM Security deployment logs: $($_.Exception.Message)"
}
Write-Log "Starting deployment on $($os.Caption), version $($os.Version)."
Resolve-Manager
if ($AgentGroup -notmatch '^[A-Za-z0-9_.-]{1,128}$' -or $AgentGroup -in @(".", "..")) { throw "Invalid Wazuh Agent group name." }
if ($AgentName -notmatch '^[A-Za-z0-9_.-]{1,128}$') { throw "Invalid Wazuh Agent name." }
Initialize-Defender
Install-WazuhAgent
Write-Log "Deployment completed. Copy wazuh-manager/windows/agent.conf to /var/ossec/etc/shared/$AgentGroup/agent.conf on the Manager."
Write-Log "Check Wazuh log at '$AgentHome\ossec.log'. Use windows/scan.ps1 for an on-demand scan."
