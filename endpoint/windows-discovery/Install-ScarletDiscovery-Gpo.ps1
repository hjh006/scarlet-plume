#requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$ExpectedOrigin)

. (Join-Path $PSScriptRoot 'ScarletDiscovery.Common.ps1')
Assert-ScarletDiscoverySession
$privateInbox = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ScarletPlumeEnrollment\discovery-profile.json'
$installedProfile = Join-Path (Get-ScarletDiscoveryRoot) 'profile.dpapi'
$parameters = @{ ExpectedOrigin = $ExpectedOrigin; Schedule = $true }
if ([IO.File]::Exists($privateInbox)) {
  $parameters.ProfilePath = $privateInbox
  $parameters.ConsumeProfile = $true
} elseif (-not [IO.File]::Exists($installedProfile)) {
  Write-Warning 'Discovery enrollment is pending for this Windows user.'
  return
}

try {
  $result = & (Join-Path $PSScriptRoot 'Install-ScarletDiscovery.ps1') @parameters
  if ($result.TaskRegistered -or $result.ProfileChanged) {
    # The initial registration occurs after the logon that launched this script.
    Start-ScheduledTask -TaskName $result.TaskName -TaskPath '\'
  }
} catch {
  Write-Error 'Discovery deployment failed for this Windows user. Check the package, source provisioning, and Task Scheduler permissions.'
}
