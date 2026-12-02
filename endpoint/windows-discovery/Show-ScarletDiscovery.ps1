#requires -Version 5.1
[CmdletBinding()]
param()

. (Join-Path $PSScriptRoot 'ScarletDiscovery.Common.ps1')
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()

$root = $null
$profile = $null
try {
  Assert-ScarletDiscoverySession
  $root = Get-ScarletDiscoveryRoot
  Assert-ScarletDiscoveryPrivate $root
  $profile = Get-ScarletDiscoveryProfile $root
} catch {}

$form = [Windows.Forms.Form]::new()
$form.Text = '赤翎 · 我的设备采集'
$form.StartPosition = 'CenterScreen'
$form.Font = [Drawing.Font]::new('Microsoft YaHei UI', 10)
$form.AutoScaleDimensions = [Drawing.SizeF]::new(96, 96)
$form.AutoScaleMode = 'Dpi'
$form.ClientSize = [Drawing.Size]::new(640, 599)
$form.MinimumSize = [Drawing.Size]::new(562, 554)
$form.SuspendLayout()

$highContrast = [Windows.Forms.SystemInformation]::HighContrast
$dark = $false
if (-not $highContrast) {
  $appearance = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -Name AppsUseLightTheme -ErrorAction SilentlyContinue
  $dark = $null -ne $appearance -and $appearance.AppsUseLightTheme -eq 0
}
# Keep these colors aligned with desktop-theme.css and console-redesign.css.
$theme = if ($dark) {
  @{
    paper = '#0a1423'; surface = '#101d30'; masthead = '#0b203a'; edge = '#4984ca'; line = '#2b415b'
    ink = '#e8eef8'; muted = '#aebed4'; accent = '#8db9fa'; selected = '#182c45'; primary = '#2458d6'
    hover = '#284bc6'; good = '#6adbb4'; warn = '#e7b365'
  }
} else {
  @{
    paper = '#eef4fc'; surface = '#ffffff'; masthead = '#f1f7ff'; edge = '#467ccc'; line = '#cbd9eb'
    ink = '#15223a'; muted = '#475a77'; accent = '#234caa'; selected = '#e6effe'; primary = '#1c4ed8'
    hover = '#193fb7'; good = '#17694f'; warn = '#83520e'
  }
}
if (-not $highContrast) {
  foreach ($key in @($theme.Keys)) { $theme[$key] = [Drawing.ColorTranslator]::FromHtml($theme[$key]) }
  $form.BackColor = $theme.paper
  $form.ForeColor = $theme.ink
}

function New-DiscoveryCard([int]$Y, [int]$Height, [string]$Edge, [string]$Fill) {
  $frame = [Windows.Forms.Panel]::new()
  $frame.Bounds = [Drawing.Rectangle]::new(22, $Y, 596, $Height)
  $frame.ForeColor = $form.ForeColor
  if (-not $highContrast) {
    $frame.BackColor = $theme[$Edge]
    $leftBorder = if ($Edge -eq 'edge') { 3 } else { 1 }
    $frame.Padding = [Windows.Forms.Padding]::new($leftBorder, 1, 1, 1)
  } else { $frame.BorderStyle = 'FixedSingle' }
  $body = [Windows.Forms.Panel]::new()
  $body.Dock = 'Fill'
  if (-not $highContrast) { $body.BackColor = $theme[$Fill] }
  $frame.Controls.Add($body)
  $form.Controls.Add($frame)
  return $body
}

function New-DiscoveryLabel($Parent, [string]$Text, [int]$Y, [int]$Height, [int]$Width = 555) {
  $control = [Windows.Forms.Label]::new()
  $control.Text = $Text
  $control.Bounds = [Drawing.Rectangle]::new(16, $Y, $Width, $Height)
  $control.Anchor = 'Top,Left,Right'
  $Parent.Controls.Add($control)
  return $control
}

$hero = New-DiscoveryCard 18 176 'edge' 'masthead'
$hero.Parent.Anchor = 'Top,Left,Right'
$title = New-DiscoveryLabel $hero '我的设备采集' 15 31
$title.Font = [Drawing.Font]::new($form.Font.FontFamily, 17, [Drawing.FontStyle]::Bold)
$purpose = New-DiscoveryLabel $hero '检查本机受支持的 AI 工具和 Skills，帮助单位了解工作设备上的 AI 使用。' 52 42
$status = New-DiscoveryLabel $hero '' 100 25
$status.Font = [Drawing.Font]::new($form.Font.FontFamily, 12, [Drawing.FontStyle]::Bold)
$schedule = New-DiscoveryLabel $hero '' 126 21
$attempt = New-DiscoveryLabel $hero '' 148 22

$report = New-DiscoveryCard 206 239 'line' 'surface'
$report.Parent.Anchor = 'Top,Bottom,Left,Right'
$report.Parent.TabIndex = 0
$section = New-DiscoveryLabel $report '最近一次成功报送' 13 24
$section.Font = [Drawing.Font]::new($form.Font.FontFamily, 12, [Drawing.FontStyle]::Bold)
$lastSuccess = New-DiscoveryLabel $report '' 39 22

function New-DiscoveryReportChoice([string]$Text, [int]$X, [int]$TabIndex) {
  $choice = [Windows.Forms.RadioButton]::new()
  $choice.Text = $Text
  $choice.Appearance = 'Button'
  $choice.TextAlign = 'MiddleCenter'
  $choice.Bounds = [Drawing.Rectangle]::new($X, 66, 111, 34)
  $choice.TabIndex = $TabIndex
  if (-not $highContrast) {
    $choice.FlatStyle = 'Flat'
    $choice.FlatAppearance.BorderColor = $theme.line
    $choice.FlatAppearance.CheckedBackColor = $theme.selected
    $choice.FlatAppearance.MouseOverBackColor = $theme.selected
    $choice.ForeColor = $theme.accent
    $choice.BackColor = $theme.surface
  }
  $report.Controls.Add($choice)
  return $choice
}

$toolChoice = New-DiscoveryReportChoice 'AI 工具(&T)' 16 0
$skillChoice = New-DiscoveryReportChoice 'Skills (&S)' 135 1

$detail = [Windows.Forms.TextBox]::new()
$detail.Bounds = [Drawing.Rectangle]::new(16, 109, 558, 113)
$detail.Anchor = 'Top,Bottom,Left,Right'
$detail.Multiline = $true
$detail.ReadOnly = $true
$detail.ScrollBars = 'Vertical'
$detail.TabIndex = 2
$report.Controls.Add($detail)

$scope = New-DiscoveryCard 457 124 'line' 'surface'
$scope.Parent.Anchor = 'Bottom,Left,Right'
$scope.Parent.TabIndex = 1
$scopeTitle = New-DiscoveryLabel $scope '采集范围与帮助' 13 23
$scopeTitle.Font = [Drawing.Font]::new($form.Font.FontFamily, 11, [Drawing.FontStyle]::Bold)
$privacy = New-DiscoveryLabel $scope '报送还包含系统、检查时间、覆盖和本机代号。聊天、提示词、文件内容和浏览记录不在采集范围。' 39 41
$support = New-DiscoveryLabel $scope '有疑问？联系单位 IT 支持。' 90 22 320

$collect = [Windows.Forms.Button]::new()
$collect.Text = '现在检查并报送(&C)'
$collect.Bounds = [Drawing.Rectangle]::new(394, 82, 180, 35)
$collect.Anchor = 'Top,Right'
$collect.TabIndex = 0
$collect.Enabled = $null -ne $profile
$scope.Controls.Add($collect)

if (-not $highContrast) {
  $support.ForeColor = $theme.muted
  $privacy.ForeColor = $theme.muted
  $purpose.ForeColor = $theme.muted
  $schedule.ForeColor = $theme.muted
  $attempt.ForeColor = $theme.muted
  $lastSuccess.ForeColor = $theme.muted
  $detail.BackColor = $theme.surface
  $detail.ForeColor = $theme.ink
  $collect.FlatStyle = 'Flat'
  $collect.FlatAppearance.BorderColor = $theme.primary
  $collect.FlatAppearance.MouseOverBackColor = $theme.hover
  $collect.BackColor = $theme.primary
  $collect.ForeColor = [Drawing.Color]::White
}
$form.ResumeLayout($false)

$script:toolText = ''
$script:skillText = ''
function Update-DiscoveryDetail {
  $text = if ($skillChoice.Checked) { $script:skillText } else { $script:toolText }
  $name = if ($skillChoice.Checked) { '已报送的 Skills' } else { '已报送的 AI 工具' }
  $detail.AccessibleName = $name
  if ($detail.Text -cne $text) { $detail.Text = $text }
}
$toolChoice.Add_CheckedChanged({ if ($toolChoice.Checked) { Update-DiscoveryDetail } })
$skillChoice.Add_CheckedChanged({ if ($skillChoice.Checked) { Update-DiscoveryDetail } })
$toolChoice.Checked = $true

function Set-DiscoveryStatus([string]$Text, [string]$Tone = 'accent') {
  $status.Text = $Text
  if (-not $highContrast) { $status.ForeColor = $theme[$Tone] }
}

$brands = @{
  codex = 'Codex'; claude = 'Claude'; cursor = 'Cursor'; windsurf = 'Windsurf'
  opencode = 'OpenCode'; gemini = 'Gemini CLI'; openclaw = 'OpenClaw'; agents = '共享 Skills'
}
$coverage = @{ complete = '检查完成'; partial = '仅检查到一部分'; unavailable = '未能检查' }

function Format-DiscoveryBrand([string]$Name) {
  if ($brands.ContainsKey($Name)) { return $brands[$Name] }
  return $Name
}

function Update-DiscoverySchedule {
  if (-not $profile) {
    $schedule.Text = '请联系单位 IT 支持开通本机采集。'
    return
  }
  try {
    $task = Get-ScheduledTask -TaskName (Get-ScarletDiscoveryTaskName) -TaskPath '\' -ErrorAction Stop
    $schedule.Text = switch ($task.State) {
      'Disabled' { '自动采集未开启' }
      'Unknown' { '暂时无法确认自动采集状态' }
      default { '自动采集已开启 · 登录时及每 30 分钟' }
    }
  } catch {
    $schedule.Text = if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { '自动采集未开启' } else { '暂时无法确认自动采集状态' }
  }
}

function Update-DiscoveryStatus {
  $record = $null
  $available = $true
  if ($profile) {
    try { $record = Get-ScarletDiscoveryStatus $root $profile.sourceId } catch { $available = $false }
  }
  if (-not $profile) {
    Set-DiscoveryStatus '本机尚未开通采集'
  } elseif (-not $available) {
    Set-DiscoveryStatus '暂时无法查看记录' 'warn'
  } elseif (-not $record) {
    Set-DiscoveryStatus '等待首次报送'
  } else {
    switch ($record.result) {
      accepted { Set-DiscoveryStatus '上次报送成功' 'good' }
      'timed-out' { Set-DiscoveryStatus '上次报送超时' 'warn' }
      default { Set-DiscoveryStatus '上次报送未成功' 'warn' }
    }
  }
  $attempt.Text = if ($record) { '最近一次尝试 · ' + $record.completedAt.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
  $lastSuccess.Text = if ($record -and $record.lastSuccessfulAt) { $record.lastSuccessfulAt.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') } else { '本机暂无成功报送记录' }

  if (-not $record -or -not $record.summary) {
    $text = if ($record -and $record.lastSuccessfulAt) { '这次报送没有可查看的本机明细。下一次成功报送后会更新这里。' } else { '成功报送后可在此查看具体项目。' }
    $script:toolText = $text
    $script:skillText = $text
    Update-DiscoveryDetail
    return
  }

  $summary = $record.summary
  $toolLines = @(
    '检查覆盖 · ' + $coverage[$summary.processScan]
    ''
    if ($summary.tools.Count) { foreach ($tool in $summary.tools) { Format-DiscoveryBrand $tool } }
    elseif ($summary.processScan -eq 'complete') { '本次未发现受支持的 AI 工具在运行。' }
    else { '本次没有报送工具名称，检查覆盖不完整。' }
  )
  $skillLines = @(
    if ($summary.skills.Count) {
      foreach ($skill in $summary.skills) { $skill.name + '  ·  ' + (Format-DiscoveryBrand $skill.runtime) }
    } elseif ($summary.skillScans.Count -and @($summary.skillScans | Where-Object { $_.status -ne 'complete' }).Count -eq 0) {
      '本次未发现受支持的 Skills。'
    } else { '本次没有报送 Skills 名称，检查覆盖不完整。' }
    if ($summary.skillScans.Count) {
      ''
      '检查覆盖'
      foreach ($scan in $summary.skillScans) { (Format-DiscoveryBrand $scan.runtime) + ' · ' + $coverage[$scan.status] }
    }
  )
  $script:toolText = $toolLines -join [Environment]::NewLine
  $script:skillText = $skillLines -join [Environment]::NewLine
  Update-DiscoveryDetail
}

$script:collectionProcess = $null
$script:nextRefresh = [DateTime]::MinValue
$timer = [Windows.Forms.Timer]::new()
$timer.Interval = 500
$timer.Add_Tick({
  if (-not $script:collectionProcess) {
    if ([DateTime]::UtcNow -ge $script:nextRefresh) {
      Update-DiscoveryStatus
      $script:nextRefresh = [DateTime]::UtcNow.AddSeconds(5)
    }
    return
  }
  if (-not $script:collectionProcess.HasExited) { return }
  $exitCode = $script:collectionProcess.ExitCode
  $script:collectionProcess.Dispose()
  $script:collectionProcess = $null
  $collect.Enabled = $true
  Update-DiscoveryStatus
  if ($exitCode -eq 2) {
    Set-DiscoveryStatus '已有一次检查正在进行'
    $script:nextRefresh = [DateTime]::UtcNow.AddSeconds(2)
  } elseif ($exitCode -ne 0) {
    Set-DiscoveryStatus '本次报送未成功 · 可以重试' 'warn'
    $script:nextRefresh = [DateTime]::UtcNow.AddSeconds(12)
  }
})
$collect.Add_Click({
  try {
    $worker = Join-Path $root 'Invoke-ScarletDiscovery.ps1'
    Assert-ScarletDiscoveryPrivate $worker
    $exe = Join-Path $PSHOME 'powershell.exe'
    $arguments = '-NoProfile -NonInteractive -WindowStyle Hidden -File "' + $worker + '"'
    $script:collectionProcess = Start-Process -FilePath $exe -ArgumentList $arguments -WindowStyle Hidden -PassThru
    $collect.Enabled = $false
    Set-DiscoveryStatus '正在检查并报送'
  } catch {
    Set-DiscoveryStatus '无法开始检查 · 请联系单位 IT 支持' 'warn'
    $script:nextRefresh = [DateTime]::UtcNow.AddSeconds(12)
  }
})
try {
  Update-DiscoverySchedule
  Update-DiscoveryStatus
  if ($profile) { $timer.Start() }
  [void]$form.ShowDialog()
} finally {
  if ($script:collectionProcess) { $script:collectionProcess.Dispose() }
  $timer.Dispose()
  $form.Dispose()
}
