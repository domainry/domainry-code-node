param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^https?://[A-Za-z0-9._:/?=&-]+$')]
    [string]$ControlUrl,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^https?://[A-Za-z0-9._:/?=&-]+$')]
    [string]$GuardEndpoint,
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$GuardServiceTokenFile,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^https?://[A-Za-z0-9._:/?=&-]+$')]
    [string]$ConsoleEndpoint,
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$CodeEventServiceCredentialFile,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^https?://[A-Za-z0-9._:/?=&-]+$')]
    [string]$SecretEndpoint,
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$SecretServiceTokenFile,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^https?://[A-Za-z0-9._:/?=&-]+$')]
    [string]$UsageEndpoint,
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$UsageServiceTokenFile
)

$ErrorActionPreference = 'Stop'
$PackageDir = Split-Path -Parent $PSScriptRoot
$SourceBinary = Join-Path $PackageDir 'bin\domainry-code-node.exe'
$InstallRoot = Join-Path $env:LOCALAPPDATA 'Domainry\CodeNode'
$DataDir = Join-Path $InstallRoot 'data'
$Destination = Join-Path $InstallRoot 'domainry-code-node.exe'
$TemporaryBinary = Join-Path $InstallRoot '.domainry-code-node.installing.exe'
$GuardDestination = Join-Path $DataDir 'runtime-guard.json'
$GuardTokenDestination = Join-Path $DataDir 'guard-service-token'
$NotificationDestination = Join-Path $DataDir 'runtime-notification.json'
$CodeEventCredentialDestination = Join-Path $DataDir 'code-event-service-credential'
$SecretTokenDestination = Join-Path $DataDir 'secret-service-token'
$UsageTokenDestination = Join-Path $DataDir 'usage-service-token'
$TaskName = 'Domainry Code Node'

New-Item -ItemType Directory -Force -Path $InstallRoot, $DataDir | Out-Null
$CurrentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& icacls.exe $InstallRoot /inheritance:r /grant:r "*$CurrentSid`:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' | Out-Null

$ExistingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($null -ne $ExistingTask) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
}

Copy-Item -LiteralPath $SourceBinary -Destination $TemporaryBinary -Force
if (Test-Path -LiteralPath $Destination) {
    Remove-Item -LiteralPath $Destination -Force
}
Move-Item -LiteralPath $TemporaryBinary -Destination $Destination
Copy-Item -LiteralPath $GuardServiceTokenFile -Destination $GuardTokenDestination -Force
Copy-Item -LiteralPath $CodeEventServiceCredentialFile -Destination $CodeEventCredentialDestination -Force
Copy-Item -LiteralPath $SecretServiceTokenFile -Destination $SecretTokenDestination -Force
Copy-Item -LiteralPath $UsageServiceTokenFile -Destination $UsageTokenDestination -Force
@{
    endpoint = $GuardEndpoint
    serviceTokenFile = $GuardTokenDestination
} | ConvertTo-Json | Set-Content -LiteralPath $GuardDestination -Encoding utf8NoBOM
@{
    identityEndpoint = $ConsoleEndpoint.TrimEnd('/')
    eventEndpoint = $ConsoleEndpoint.TrimEnd('/') + '/console-code-events/v1/events'
    applicationKey = 'domainry-runtime'
    audience = 'domainry-console'
    serviceCredentialFile = $CodeEventCredentialDestination
} | ConvertTo-Json | Set-Content -LiteralPath $NotificationDestination -Encoding utf8NoBOM

$Arguments = "--data-dir `"$DataDir`" --control-url `"$ControlUrl`" --runtime-guard-file `"$GuardDestination`" --runtime-notification-file `"$NotificationDestination`" --secret-endpoint `"$SecretEndpoint`" --secret-token-file `"$SecretTokenDestination`" --usage-endpoint `"$UsageEndpoint`" --usage-token-file `"$UsageTokenDestination`""
$Action = New-ScheduledTaskAction -Execute $Destination -Argument $Arguments
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$Principal = New-ScheduledTaskPrincipal -UserId $CurrentSid -LogonType Interactive -RunLevel Limited
$Settings = New-ScheduledTaskSettingsSet -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

Write-Output "Domainry Code Node installed: $Destination"
