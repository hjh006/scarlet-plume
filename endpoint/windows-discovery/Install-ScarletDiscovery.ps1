#requires -Version 5.1
[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)][string]$ExpectedOrigin,
  [string]$ProfilePath,
  [switch]$Schedule,
  [switch]$ReplaceProfile,
  [switch]$ConsumeProfile
)

. (Join-Path $PSScriptRoot 'ScarletDiscovery.Common.ps1')
Assert-ScarletDiscoverySession
$origin = Get-ScarletDiscoveryOrigin $ExpectedOrigin
if ($ConsumeProfile -and -not $ProfilePath) { throw 'Specify the enrollment file to consume.' }
$root = Initialize-ScarletDiscoveryRoot
$lockPath = Join-Path $root 'collection.lock'
$deadline = [DateTime]::UtcNow.AddSeconds(15)
$lock = $null
do {
  try { $lock = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None') }
  catch [IO.IOException] {
    if ([DateTime]::UtcNow -ge $deadline) { throw 'Discovery is running. Retry installation after collection finishes.' }
    Start-Sleep -Milliseconds 250
  }
} until ($lock)

$profile = $null
$enrollment = $null
$registered = $false
$profileChanged = $false
$taskName = Get-ScarletDiscoveryTaskName
try {
  $installed = Join-Path $root 'profile.dpapi'
  if ([IO.File]::Exists($installed)) { $profile = Get-ScarletDiscoveryProfile $root }
  if ($ProfilePath) {
    $ProfilePath = Assert-ScarletDiscoveryLocalPath $ProfilePath
    Assert-ScarletDiscoveryPrivate $ProfilePath -Enrollment
    $enrollment = Read-ScarletDiscoveryBytes $ProfilePath 8192
    $next = ConvertFrom-ScarletDiscoveryProfile $enrollment
    if ($next.origin -cne $origin) { throw 'The enrollment profile uses a different HTTPS origin.' }
    if ($profile -and -not $ReplaceProfile -and
        ($profile.origin -cne $next.origin -or $profile.workspace -cne $next.workspace -or $profile.sourceId -ne $next.sourceId)) {
      throw 'The installed profile belongs to another source. Confirm the replacement explicitly.'
    }
    $profileChanged = -not $profile -or ($profile | ConvertTo-Json -Depth 3 -Compress) -cne ($next | ConvertTo-Json -Depth 3 -Compress)
    $profile = $next
  }
  if (-not $profile) { throw 'An individually provisioned enrollment profile is required for first installation.' }
  if ($profile.origin -cne $origin) { throw 'The installed profile uses a different HTTPS origin.' }

  $agent = Get-ScarletDiscoveryBinaryName
  $files = @('ScarletDiscovery.Common.ps1','Invoke-ScarletDiscovery.ps1','Show-ScarletDiscovery.ps1',$agent)
  foreach ($name in $files) {
    $source = Join-Path $PSScriptRoot $name
    $item = Get-Item -LiteralPath $source
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Discovery package file is invalid.' }
    $target = Join-Path $root $name
    if ([IO.File]::Exists($target)) {
      Assert-ScarletDiscoveryPrivate $target
      if ((Get-FileHash -LiteralPath $source).Hash -eq (Get-FileHash -LiteralPath $target).Hash) { continue }
    }
    $contents = Read-ScarletDiscoveryBytes $source 67108864
    # Preserve the administrator's authorization requirement for public scripts.
    $zone = Get-Item -LiteralPath $source -Stream Zone.Identifier -ErrorAction SilentlyContinue
    $zoneData = if ($zone) { Get-Content -LiteralPath $source -Stream Zone.Identifier -Raw }
    Write-ScarletDiscoveryBytes $target $contents $zoneData
  }
  if ($profileChanged) {
    Save-ScarletDiscoveryProfile $root $profile
    $lastStatus = Join-Path $root 'status.json'
    if ([IO.File]::Exists($lastStatus)) {
      Assert-ScarletDiscoveryPrivate $lastStatus
      [IO.File]::Delete($lastStatus)
    }
  }
  if ($ConsumeProfile) {
    $staged = Read-ScarletDiscoveryBytes $ProfilePath 8192
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
      if ([BitConverter]::ToString($sha256.ComputeHash($staged)) -cne
          [BitConverter]::ToString($sha256.ComputeHash($enrollment))) {
        throw 'The enrollment file changed during installation and was retained.'
      }
      [IO.File]::Delete($ProfilePath)
    } finally {
      $sha256.Dispose()
      [Array]::Clear($staged, 0, $staged.Length)
    }
  }
  $powershell = Join-Path $PSHOME 'powershell.exe'
  $console = Join-Path $root 'Show-ScarletDiscovery.ps1'
  $programs = [Environment]::GetFolderPath('Programs')
  $link = Join-Path $programs 'Scarlet Plume AI Discovery.lnk'
  $shell = New-Object -ComObject WScript.Shell
  $shortcut = $shell.CreateShortcut($link)
  $shortcut.TargetPath = $powershell
  $shortcut.Arguments = '-NoProfile -STA -WindowStyle Hidden -File "' + $console + '"'
  $shortcut.WorkingDirectory = $root
  $shortcut.Description = 'Scarlet Plume endpoint AI discovery'
  $shortcut.Save()

  if ($Schedule) {
    $collection = Join-Path $root 'Invoke-ScarletDiscovery.ps1'
    $arguments = '-NoProfile -NonInteractive -WindowStyle Hidden -File "' + $collection + '"'
    $sid = Get-ScarletDiscoverySid
    $task = Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
    if ($task) {
      if (@($task.Actions).Count -ne 1 -or $task.Actions[0].Execute -ne $powershell -or
          $task.Actions[0].Arguments -ne $arguments) { throw 'An unrelated scheduled task uses the discovery name.' }
    } else {
      $commandXml = [Security.SecurityElement]::Escape($powershell)
      $argumentsXml = [Security.SecurityElement]::Escape($arguments)
      $rootXml = [Security.SecurityElement]::Escape($root)
      $taskXml = @"
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Scarlet Plume per-user AI and Skills discovery</Description></RegistrationInfo>
  <Triggers><LogonTrigger>
    <Repetition><Interval>PT30M</Interval></Repetition>
    <UserId>$sid</UserId>
  </LogonTrigger></Triggers>
  <Principals><Principal id="CurrentUser">
    <UserId>$sid</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel>
  </Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT2M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="CurrentUser"><Exec>
    <Command>$commandXml</Command><Arguments>$argumentsXml</Arguments><WorkingDirectory>$rootXml</WorkingDirectory>
  </Exec></Actions>
</Task>
"@
      Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Xml $taskXml | Out-Null
      $registered = $true
    }
  }
  [pscustomobject]@{ InstallDirectory = $root; TaskName = $taskName; TaskRegistered = $registered; ProfileChanged = $profileChanged }
} finally {
  if ($null -ne $enrollment) { [Array]::Clear($enrollment, 0, $enrollment.Length) }
  $lock.Dispose()
}
