param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^https://[A-Za-z0-9._:/?=&-]+$')]
    [string]$ControlUrl,
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$ControlEnrollmentKeyFile,
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$ControlCommandTrustBundleFile,
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$RuntimeAdmissionTrustBundleFile,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^(?:sha256:[0-9a-f]{64}|[A-Za-z0-9._/-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64})$')]
    [string]$RuntimeEgressBrokerImage,
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [ValidateScript({ $_ | ForEach-Object { if ($_ -notmatch '^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$') { throw "Invalid egress hostname: $_" } }; $true })]
    [string[]]$RuntimeEgressDestination
)

$ErrorActionPreference = 'Stop'
$PackageDir = Split-Path -Parent $PSScriptRoot
$SourceBinary = Join-Path $PackageDir 'bin\praxis-node.exe'
$InstallRoot = Join-Path $env:LOCALAPPDATA 'Praxis\Node'
$DataDir = Join-Path $InstallRoot 'data'
$Destination = Join-Path $InstallRoot 'praxis-node.exe'
$TemporaryBinary = Join-Path $InstallRoot '.praxis-node.installing.exe'
$ControlEnrollmentKeyDestination = Join-Path $DataDir 'control-enrollment-key'
$ControlCommandTrustBundleDestination = Join-Path $DataDir 'control-command-trust-bundle.json'
$RuntimeAdmissionTrustBundleDestination = Join-Path $DataDir 'runtime-admission-trust-bundle.json'
$TaskName = 'Praxis Node'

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
Copy-Item -LiteralPath $ControlEnrollmentKeyFile -Destination $ControlEnrollmentKeyDestination -Force
Copy-Item -LiteralPath $ControlCommandTrustBundleFile -Destination $ControlCommandTrustBundleDestination -Force
Copy-Item -LiteralPath $RuntimeAdmissionTrustBundleFile -Destination $RuntimeAdmissionTrustBundleDestination -Force

$EgressArguments = ($RuntimeEgressDestination | ForEach-Object { "--runtime-egress-destination `"$_`"" }) -join ' '
$Arguments = "--data-dir `"$DataDir`" --control-url `"$ControlUrl`" --control-enrollment-key-file `"$ControlEnrollmentKeyDestination`" --control-command-trust-bundle-file `"$ControlCommandTrustBundleDestination`" --runtime-admission-trust-bundle-file `"$RuntimeAdmissionTrustBundleDestination`" --runtime-egress-broker-image `"$RuntimeEgressBrokerImage`" $EgressArguments"
$Action = New-ScheduledTaskAction -Execute $Destination -Argument $Arguments
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$Principal = New-ScheduledTaskPrincipal -UserId $CurrentSid -LogonType Interactive -RunLevel Limited
$Settings = New-ScheduledTaskSettingsSet -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

Write-Output "Praxis Node installed: $Destination"
