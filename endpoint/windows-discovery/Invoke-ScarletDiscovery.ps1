#requires -Version 5.1
[CmdletBinding()]
param()

. (Join-Path $PSScriptRoot 'ScarletDiscovery.Common.ps1')
try {
  Assert-ScarletDiscoverySession
  $root = Initialize-ScarletDiscoveryRoot
  if ($PSScriptRoot -ne $root) { throw 'Run the installed discovery client.' }
  try { $lock = [IO.File]::Open((Join-Path $root 'collection.lock'), 'OpenOrCreate', 'ReadWrite', 'None') }
  catch [IO.IOException] { exit 2 }
  $process = $null
  try {
    $profile = Get-ScarletDiscoveryProfile $root
    $previous = $null
    try { $previous = Get-ScarletDiscoveryStatus $root $profile.sourceId } catch {}
    $status = [ordered]@{
      result = 'failed'
      sourceId = $profile.sourceId
      startedAt = [DateTimeOffset]::UtcNow.ToString('o')
      completedAt = ''
      lastSuccessfulAt = if ($previous -and $previous.lastSuccessfulAt) { $previous.lastSuccessfulAt.ToUniversalTime().ToString('o') } else { '' }
      summary = if ($previous) { $previous.summary } else { $null }
    }
    try {
      $agent = Join-Path $root (Get-ScarletDiscoveryBinaryName)
      Assert-ScarletDiscoveryPrivate $agent
      $start = [Diagnostics.ProcessStartInfo]::new()
      $start.FileName = $agent
      $start.Arguments = '-ai-discovery -ai-discovery-summary -url "' + $profile.origin + '"'
      $start.WorkingDirectory = $root
      $start.UseShellExecute = $false
      $start.CreateNoWindow = $true
      $start.RedirectStandardOutput = $true
      $start.StandardOutputEncoding = [Text.Encoding]::UTF8
      $start.RedirectStandardError = $true
      foreach ($name in Get-ScarletDiscoveryEnvironmentNames) { $start.EnvironmentVariables[$name] = $profile.environment.$name }
      $start.EnvironmentVariables.Remove('SCARLET_ENDPOINT_SUBJECT_ID')
      $process = [Diagnostics.Process]::Start($start)
      $output = $process.StandardOutput.ReadToEndAsync()
      $process.BeginErrorReadLine()
      if (-not $process.WaitForExit(90000)) {
        if (-not $process.HasExited) { $process.Kill() }
        $status.result = 'timed-out'
      } elseif ($process.ExitCode -eq 0) {
        $status.result = 'accepted'
        $status.summary = $null
        try {
          if ($output.Wait(1000)) { $status.summary = ConvertFrom-ScarletDiscoverySummary $output.Result }
        } catch {}
      }
    } finally {
      if ($process) { $process.Dispose() }
      $status.completedAt = [DateTimeOffset]::UtcNow.ToString('o')
      if ($status.result -eq 'accepted') { $status.lastSuccessfulAt = $status.completedAt }
      $statusJson = [Text.Encoding]::UTF8.GetBytes(($status | ConvertTo-Json -Depth 5 -Compress))
      Write-ScarletDiscoveryBytes (Join-Path $root 'status.json') $statusJson
    }
    if ($status.result -ne 'accepted') { exit 1 }
  } finally { $lock.Dispose() }
} catch {
  [Console]::Error.WriteLine('Discovery did not complete. Verify the private profile, approved platform and Windows user session.')
  exit 1
}
