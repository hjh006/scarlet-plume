#requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-ScarletDiscoverySession {
  if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Use Windows PowerShell 5.1.' }
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = [Security.Principal.WindowsPrincipal]::new($identity)
  if ($identity.IsSystem -or -not [Environment]::UserInteractive -or
      [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0 -or
      $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Use the authorized, unelevated Windows user session.'
  }
}

function Get-ScarletDiscoveryRoot {
  Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ScarletPlumeDiscovery'
}

function Get-ScarletDiscoverySid {
  [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
}

function Get-ScarletDiscoveryTaskName { 'ScarletPlumeDiscovery-' + (Get-ScarletDiscoverySid) }

function Assert-ScarletDiscoveryLocalPath([string]$Path) {
  $full = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path))
  if ($full -notmatch '^[A-Za-z]:\\' -or $full.Substring(3).Contains(':') -or
      [IO.DriveInfo]::new($full.Substring(0,3)).DriveType -ne 'Fixed') {
    throw 'Discovery data must use a local fixed drive.'
  }
  for ($part = $full; $part; $part = [IO.Path]::GetDirectoryName($part)) {
    $item = Get-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue
    if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      throw 'Discovery paths cannot use reparse points.'
    }
  }
  return $full
}

function Assert-ScarletDiscoveryPrivate([string]$Path, [switch]$Enrollment) {
  $full = Assert-ScarletDiscoveryLocalPath $Path
  $acl = Get-Acl -LiteralPath $full
  $trusted = @((Get-ScarletDiscoverySid), 'S-1-5-18')
  if ($Enrollment) { $trusted += 'S-1-5-32-544' }
  $sidType = [Security.Principal.SecurityIdentifier]
  if ($acl.GetOwner($sidType).Value -notin $trusted) { throw 'Discovery file or directory ownership is unsafe.' }
  foreach ($rule in $acl.GetAccessRules($true, $true, $sidType)) {
    if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted) {
      throw 'Discovery file or directory permissions are unsafe.'
    }
  }
}

function Initialize-ScarletDiscoveryRoot {
  $root = Assert-ScarletDiscoveryLocalPath (Get-ScarletDiscoveryRoot)
  if (-not [IO.Directory]::Exists($root)) {
    $sid = Get-ScarletDiscoverySid
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm("O:" + $sid + 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;' + $sid + ')')
    [void][IO.Directory]::CreateDirectory($root, $acl)
  }
  Assert-ScarletDiscoveryPrivate $root
  if (-not (Get-Acl -LiteralPath $root).AreAccessRulesProtected) {
    throw 'Discovery directory must have a protected ACL.'
  }
  return $root
}

function Read-ScarletDiscoveryBytes([string]$Path, [int]$Limit, [IO.FileShare]$Share = 'Read') {
  $file = [IO.File]::Open($Path, 'Open', 'Read', $Share)
  try {
    if ($file.Length -lt 1 -or $file.Length -gt $Limit) { throw 'Discovery file exceeds its size limit or is empty.' }
    $reader = [IO.BinaryReader]::new($file)
    return ,$reader.ReadBytes([int]$file.Length)
  } finally { $file.Dispose() }
}

function Write-ScarletDiscoveryBytes([string]$Path, [byte[]]$Bytes, [string]$ZoneData) {
  $temp = Join-Path ([IO.Path]::GetDirectoryName($Path)) ([Guid]::NewGuid().ToString('N') + '.tmp')
  try {
    [IO.File]::WriteAllBytes($temp, $Bytes)
    if ($ZoneData) { Set-Content -LiteralPath $temp -Stream Zone.Identifier -Value $ZoneData -NoNewline }
    if ([IO.File]::Exists($Path)) {
      Assert-ScarletDiscoveryPrivate $Path
      [IO.File]::Replace($temp, $Path, [NullString]::Value)
    } else { [IO.File]::Move($temp, $Path) }
  } finally {
    if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
  }
}

function Get-ScarletDiscoveryOrigin([string]$Value) {
  $uri = $null
  if ($Value -notmatch '^https://[^/?#@"\\\s]+/?$' -or
      -not [Uri]::TryCreate($Value, [UriKind]::Absolute, [ref]$uri) -or
      $uri.Scheme -ne 'https' -or -not $uri.Host -or $uri.UserInfo -or $uri.AbsolutePath -ne '/') {
    throw 'A fixed HTTPS origin is required, for example https://security.example.com.'
  }
  return $uri.GetLeftPart([UriPartial]::Authority)
}

function Get-ScarletDiscoveryEnvironmentNames {
  @('SCARLET_OPERATIONS_TOKEN','SCARLET_ENDPOINT_KEY_HEX','SCARLET_ENDPOINT_SCOPE','SCARLET_ENDPOINT_DEVICE_ID')
}

function ConvertFrom-ScarletDiscoveryProfile([byte[]]$Bytes) {
  try {
    $json = [Text.UTF8Encoding]::new($false, $true).GetString($Bytes).TrimStart([char]0xFEFF).Trim()
    if (-not $json.StartsWith('{')) { throw 'Invalid profile.' }
    $profile = $json | ConvertFrom-Json
    $keys = @('origin','workspace','sourceId','sourceName','environment')
    if ($profile -isnot [pscustomobject] -or @($profile.PSObject.Properties.Name).Count -ne $keys.Count) {
      throw 'Invalid profile.'
    }
    foreach ($key in $keys) {
      if ($key -cnotin @($profile.PSObject.Properties.Name)) { throw 'Invalid profile.' }
    }
    if ($profile.origin -isnot [string] -or
        $profile.workspace -isnot [string] -or $profile.workspace -notmatch '^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$' -or
        ($profile.sourceId -isnot [int] -and $profile.sourceId -isnot [long]) -or $profile.sourceId -lt 1 -or
        $profile.sourceName -isnot [string] -or $profile.sourceName -notmatch '^[^\x00-\x1f\x7f]{1,160}$' -or
        $profile.environment -isnot [pscustomobject]) { throw 'Invalid profile.' }
    $names = @(Get-ScarletDiscoveryEnvironmentNames)
    if (@($profile.environment.PSObject.Properties.Name).Count -ne $names.Count) { throw 'Invalid profile.' }
    foreach ($name in $names) {
      if ($name -cnotin @($profile.environment.PSObject.Properties.Name) -or
          $profile.environment.$name -isnot [string]) { throw 'Invalid profile.' }
    }
    $envValues = $profile.environment
    if ($envValues.SCARLET_OPERATIONS_TOKEN -notmatch '^[\x21-\x7e]{1,1024}$' -or
        $envValues.SCARLET_ENDPOINT_KEY_HEX -notmatch '^[A-Fa-f0-9]{64}$' -or
        $envValues.SCARLET_ENDPOINT_SCOPE -notmatch '^[^\x00-\x1f\x7f]+$' -or
        [Text.Encoding]::UTF8.GetByteCount($envValues.SCARLET_ENDPOINT_SCOPE) -gt 80 -or
        $envValues.SCARLET_ENDPOINT_DEVICE_ID -notmatch '^[^\x00-\x1f\x7f]+$' -or
        [Text.Encoding]::UTF8.GetByteCount($envValues.SCARLET_ENDPOINT_DEVICE_ID) -gt 256) { throw 'Invalid profile.' }
    $profile.origin = Get-ScarletDiscoveryOrigin $profile.origin
    return $profile
  } catch { throw 'Discovery enrollment profile is invalid.' }
}

function Get-ScarletDiscoveryProfile([string]$Root) {
  $path = Join-Path $Root 'profile.dpapi'
  Assert-ScarletDiscoveryPrivate $path
  Add-Type -AssemblyName System.Security
  $plain = $null
  try {
    $protected = Read-ScarletDiscoveryBytes $path 16384
    $plain = [Security.Cryptography.ProtectedData]::Unprotect($protected, $null, 'CurrentUser')
    return ConvertFrom-ScarletDiscoveryProfile $plain
  } catch { throw 'The protected discovery profile cannot be read in this Windows account.' }
  finally { if ($null -ne $plain) { [Array]::Clear($plain, 0, $plain.Length) } }
}

function Save-ScarletDiscoveryProfile([string]$Root, $Profile) {
  Add-Type -AssemblyName System.Security
  $plain = [Text.Encoding]::UTF8.GetBytes(($Profile | ConvertTo-Json -Depth 3 -Compress))
  try {
    $protected = [Security.Cryptography.ProtectedData]::Protect($plain, $null, 'CurrentUser')
    Write-ScarletDiscoveryBytes (Join-Path $Root 'profile.dpapi') $protected
  } finally { [Array]::Clear($plain, 0, $plain.Length) }
}

function Get-ScarletDiscoveryBinaryName {
  $architecture = [Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITEW6432')
  if (-not $architecture) { $architecture = [Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITECTURE') }
  switch ($architecture) {
    AMD64 { return 'scarlet-endpoint-agent-windows-amd64.exe' }
    ARM64 { return 'scarlet-endpoint-agent-windows-arm64.exe' }
    default { throw 'A 64-bit Windows x64 or ARM64 device is required.' }
  }
}

function ConvertFrom-ScarletDiscoverySummary([string]$Json) {
  if ($Json.Length -gt 65536) { throw 'Discovery summary exceeds its size limit.' }
  $report = $Json | ConvertFrom-Json
  $coverage = @('complete', 'partial', 'unavailable')
  if ($report -isnot [pscustomobject] -or $report.tools -isnot [array] -or $report.skills -isnot [array] -or
      $report.skillScans -isnot [array] -or $report.tools.Length -gt 32 -or
      $report.skills.Length -gt 256 -or $report.skillScans.Length -gt 32 -or $report.processScan -cnotin $coverage) {
    throw 'Invalid discovery summary.'
  }
  $tools = @(
    foreach ($tool in $report.tools) {
      if ($tool -isnot [string] -or $tool -cnotmatch '^[a-z][a-z0-9-]{0,31}$') { throw 'Invalid tool name.' }
      $tool
    }
  )
  $skills = @(
    foreach ($skill in $report.skills) {
      if ($skill.runtime -isnot [string] -or $skill.runtime -cnotmatch '^[a-z][a-z0-9-]{0,31}$' -or
          $skill.name -isnot [string] -or $skill.name.Length -gt 64 -or $skill.name -cnotmatch '^[a-z0-9]+(-[a-z0-9]+)*$') {
        throw 'Invalid skill name.'
      }
      [pscustomobject]@{ name = $skill.name; runtime = $skill.runtime }
    }
  )
  $scans = @(
    foreach ($scan in $report.skillScans) {
      if ($scan.runtime -isnot [string] -or $scan.runtime -cnotmatch '^[a-z][a-z0-9-]{0,31}$' -or $scan.status -cnotin $coverage) {
        throw 'Invalid skill coverage.'
      }
      [pscustomobject]@{ runtime = $scan.runtime; status = $scan.status }
    }
  )
  return [pscustomobject]@{ tools = $tools; skills = $skills; processScan = $report.processScan; skillScans = $scans }
}

function ConvertFrom-ScarletDiscoveryStatus([string]$Json, [long]$SourceId) {
  $record = $Json | ConvertFrom-Json
  if ($record.sourceId -ne $SourceId -or $record.result -cnotin @('accepted', 'failed', 'timed-out')) { return }
  $completed = [DateTimeOffset]$record.completedAt
  $success = $null
  if ($record.PSObject.Properties['lastSuccessfulAt']) {
    if ($record.lastSuccessfulAt) { $success = [DateTimeOffset]$record.lastSuccessfulAt }
  } elseif ($record.result -eq 'accepted') { $success = $completed }
  $summary = $null
  if ($success -and $record.PSObject.Properties['summary'] -and $record.summary) {
    $summary = ConvertFrom-ScarletDiscoverySummary ($record.summary | ConvertTo-Json -Compress -Depth 4)
  }
  return [pscustomobject]@{ result = $record.result; completedAt = $completed; lastSuccessfulAt = $success; summary = $summary }
}

function Get-ScarletDiscoveryStatus([string]$Root, [long]$SourceId) {
  $path = Join-Path $Root 'status.json'
  if (-not [IO.File]::Exists($path)) { return }
  Assert-ScarletDiscoveryPrivate $path
  $json = [Text.UTF8Encoding]::new($false, $true).GetString((Read-ScarletDiscoveryBytes $path 65536 'Read,Delete'))
  ConvertFrom-ScarletDiscoveryStatus $json $SourceId
}
