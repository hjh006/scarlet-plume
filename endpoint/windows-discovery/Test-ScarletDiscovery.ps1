#requires -Version 5.1
[CmdletBinding()]
param([switch]$WindowsRoundTrip)

. (Join-Path $PSScriptRoot 'ScarletDiscovery.Common.ps1')
$scripts = Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -File
foreach ($file in $scripts) {
  $tokens = $null
  $issues = $null
  [void][Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$issues)
  if ($issues.Count) { throw ('PowerShell parse failed in ' + $file.Name + ': ' + ($issues.Message -join '; ')) }
}

function Assert-DiscoveryRejects([scriptblock]$Operation, [string]$Label) {
  try { & $Operation | Out-Null }
  catch { return }
  throw ('Unexpectedly accepted: ' + $Label)
}

$profileJson = [ordered]@{
  origin = 'https://security.example.invalid:8443/'
  workspace = 'discovery-fixture'
  sourceId = 11
  sourceName = 'Synthetic fixture'
  environment = [ordered]@{
    SCARLET_OPERATIONS_TOKEN = 'synthetic-fixture-token'
    SCARLET_ENDPOINT_KEY_HEX = 'ab' * 32
    SCARLET_ENDPOINT_SCOPE = 'synthetic-scope'
    SCARLET_ENDPOINT_DEVICE_ID = 'synthetic-device-reference'
  }
}
function Convert-TestProfile {
  ConvertFrom-ScarletDiscoveryProfile ([Text.Encoding]::UTF8.GetBytes(($profileJson | ConvertTo-Json -Depth 3 -Compress)))
}

$profile = Convert-TestProfile
if ($profile.origin -cne 'https://security.example.invalid:8443') {
  throw 'Origin normalization mismatch.'
}
foreach ($badOrigin in @('http://localhost','https://x.invalid/api','https://x.invalid?','https://x.invalid/#','https://user@x.invalid','https://x.invalid\share')) {
  $profileJson.origin = $badOrigin
  Assert-DiscoveryRejects { Convert-TestProfile } $badOrigin
}
$profileJson.origin = $profile.origin
$profileJson.environment.ADDITIONAL = 'unrecognized'
Assert-DiscoveryRejects { Convert-TestProfile } 'extra environment field'
$profileJson.environment.Remove('ADDITIONAL')
$profileJson.environment.SCARLET_ENDPOINT_KEY_HEX = 'short'
Assert-DiscoveryRejects { Convert-TestProfile } 'malformed HMAC key'
$profileJson.environment.SCARLET_ENDPOINT_KEY_HEX = 'ab' * 32
$profileJson.sourceId = '11'
Assert-DiscoveryRejects { Convert-TestProfile } 'string source ID'
$profileJson.sourceId = 0
Assert-DiscoveryRejects { Convert-TestProfile } 'zero source ID'

$summaryJson = '{"tools":["codex"],"skills":[{"name":"fixture-skill","runtime":"codex"}],"processScan":"partial","skillScans":[{"runtime":"codex","status":"complete"},{"runtime":"cursor","status":"unavailable"}]}'
$summary = ConvertFrom-ScarletDiscoverySummary $summaryJson
if ($summary.tools.Count -ne 1 -or $summary.tools[0] -cne 'codex' -or $summary.skills[0].name -cne 'fixture-skill' -or
    $summary.processScan -cne 'partial' -or $summary.skillScans[1].status -cne 'unavailable') {
  throw 'Discovery summary omitted reported names or coverage.'
}
$emptySummary = ConvertFrom-ScarletDiscoverySummary '{"tools":[],"skills":[],"processScan":"unavailable","skillScans":[]}'
if ($emptySummary.tools.Count -or $emptySummary.skills.Count -or $emptySummary.processScan -cne 'unavailable') {
  throw 'Empty results must retain unavailable coverage.'
}
Assert-DiscoveryRejects { ConvertFrom-ScarletDiscoverySummary $summaryJson.Replace('fixture-skill', 'private/nested') } 'skill path'
Assert-DiscoveryRejects { ConvertFrom-ScarletDiscoverySummary $summaryJson.Replace('"codex"', '"codex.exe --flag"') } 'tool command line'
Assert-DiscoveryRejects { ConvertFrom-ScarletDiscoverySummary $summaryJson.Replace('"partial"', '"unknown"') } 'unknown coverage'
$acceptedAt = '2026-01-01T09:30:00+00:00'
$failedAt = '2026-01-01T10:00:00+00:00'
$oldStatus = ConvertFrom-ScarletDiscoveryStatus ('{"sourceId":11,"result":"accepted","completedAt":"' + $acceptedAt + '"}') 11
if ($oldStatus.lastSuccessfulAt -ne [DateTimeOffset]$acceptedAt -or $oldStatus.summary) {
  throw 'Legacy success timestamp was lost or acquired invented detail.'
}
$failedJson = '{"sourceId":11,"result":"failed","completedAt":"' + $failedAt + '","lastSuccessfulAt":"' + $acceptedAt + '","summary":' + $summaryJson + '}'
$failedRecord = ConvertFrom-ScarletDiscoveryStatus $failedJson 11
if ($failedRecord.completedAt -ne [DateTimeOffset]$failedAt -or $failedRecord.lastSuccessfulAt -ne [DateTimeOffset]$acceptedAt -or
    $failedRecord.summary.skills[0].name -cne 'fixture-skill') {
  throw 'A failed attempt must still display the preceding successful report.'
}
if ($null -ne (ConvertFrom-ScarletDiscoveryStatus $failedJson 12)) { throw 'A different source cannot share the local receipt.' }

if ($WindowsRoundTrip) {
  Assert-ScarletDiscoverySession
  $testRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) ('ScarletDiscoveryTest-' + [Guid]::NewGuid().ToString('N'))
  function Get-ScarletDiscoveryRoot { $testRoot }
  try {
    [void](Initialize-ScarletDiscoveryRoot)
    Save-ScarletDiscoveryProfile $testRoot $profile
    $loaded = Get-ScarletDiscoveryProfile $testRoot
    if ($loaded.environment.SCARLET_OPERATIONS_TOKEN -cne $profile.environment.SCARLET_OPERATIONS_TOKEN) {
      throw 'CurrentUser DPAPI round trip failed.'
    }
    $stored = Read-ScarletDiscoveryBytes (Join-Path $testRoot 'profile.dpapi') 16384
    if ([Text.Encoding]::UTF8.GetString($stored).Contains($profile.environment.SCARLET_OPERATIONS_TOKEN)) {
      throw 'Enrollment token was stored as plaintext.'
    }
    Save-ScarletDiscoveryProfile $testRoot $profile
    if ((Get-ScarletDiscoveryProfile $testRoot).sourceId -ne 11) { throw 'Atomic profile replacement failed.' }
  } finally {
    if ([IO.Directory]::Exists($testRoot)) { [IO.Directory]::Delete($testRoot, $true) }
  }
}

Write-Output 'Discovery syntax, profile and employee report validation passed.'
if ($WindowsRoundTrip) { Write-Output 'Windows CurrentUser DPAPI and private-file replacement passed.' }
