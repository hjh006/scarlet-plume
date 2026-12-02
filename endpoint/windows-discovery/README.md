# Windows 端侧 AI 发现

采集器在已授权的 Windows 用户会话内运行，识别支持的 AI 工具进程和当前用户目录中的 Skills 标记。平台的「影子 AI 识别」和「Skills 自动发现」显示来源、设备引用、观测时间和扫描覆盖。采集器与 USB、打印、剪贴板等 Windows 原生安全控制有各自的部署入口。

使用这台电脑的员工可在「我的设备采集」中查看自动采集状态、最新尝试和最近一次成功报送。成功报送明细显示 AI 工具与 Skills 的名称、所属工具和本次检查覆盖。员工也可以主动检查并报送一次。窗口提供采集范围和联系单位 IT 支持的说明，打开时采用 Windows 当前的浅色、深色或高对比度设置。

## 给一台电脑安装

1. 在赤翎工作区为该设备分配专用采集来源，通过企业保护渠道交付对应的登记文件。将文件存到本机固定磁盘上，ACL 限定为目标 Windows 用户、SYSTEM 和管理员，登记文件保留在受控目录内。
2. 下载并解压 `scarlet-windows-ai-discovery.zip`。核对发布方提供的校验信息和包内 `manifest.json`。包包含 Windows x64、ARM64 两个采集器，安装脚本选择当前设备架构。
3. 以需要采集的普通用户登录，打开 **Windows PowerShell 5.1**。把示例 HTTPS 地址和本地登记文件路径替换成管理员提供的值。

   ```powershell
   .\Install-ScarletDiscovery.ps1 -ExpectedOrigin 'https://security.example.com' -ProfilePath 'C:\受控目录\discovery-profile.json' -Schedule
   ```

4. 从开始菜单打开 **Scarlet Plume AI Discovery**，点击「现在检查并报送」，确认显示「上次报送成功」和本机明细。管理员可另在控制台核对该设备的新观测。`-Schedule` 会登记登录触发和每 30 分钟重复执行的任务，可按需要省略。`-ConsumeProfile` 会在成功导入后删除本次指定的明文登记文件。

安装目录是用户的 `%LOCALAPPDATA%\ScarletPlumeDiscovery`。登记凭证用 Windows DPAPI `CurrentUser` 加密存为 `profile.dpapi`。凭证仅在运行时传入采集子进程的环境。权限受限的本地状态文件保留最近一次尝试和最近一次成功报送的明细。账号迁移或更换设备后重新登记。

## 通过域用户登录策略部署

1. 先设小范围试点，将 GPO 链接到目标**用户** OU，或通过目标用户组限定应用范围。使用企业信任的证书签署脚本，并按现有代码签名、Windows 执行策略和平台 TLS 信任流程批准本次发布。
2. 在组策略管理编辑器打开 **用户配置 → 策略 → Windows 设置 → 脚本（登录/注销）→ 登录 → PowerShell 脚本**。通过「显示文件」找到该 GPO 的登录脚本目录，将已核验的公开安装包解压到该处。保留管理员写权限，给予试点用户读取和执行权限。添加 `Install-ScarletDiscovery-Gpo.ps1`，脚本参数填入 `-ExpectedOrigin https://security.example.com`。各脚本和采集器位于同一目录。
3. 使用企业管理平台或其他逐设备的保密交付通道，将对应的登记文件送达目标用户的 `%LOCALAPPDATA%\ScarletPlumeEnrollment\discovery-profile.json`。在交付前收紧本地目录和文件 ACL，使目标用户能够读取和删除该文件，且仅目标用户、SYSTEM 和管理员拥有权限。凭证存放在上述私有交付位置。SYSVOL、域公共文件共享和 GPO 脚本参数仅用于分发公开包和 HTTPS 地址。
4. 下一次目标用户登录时，登录脚本读取私有登记文件并完成安装。成功导入后删除该文件，登记只以用户交互令牌运行的 Windows 任务。第一次登记会通过任务计划程序立即启动一次，后续由登录与 30 分钟调度触发。文件尚未交付时，脚本将登记标记为待完成。GPO 更新时复用已加密的登记配置。
5. 在试点机用 `gpresult /r /scope user` 核对实际用户策略。在任务计划程序中核对 `ScarletPlumeDiscovery-<用户 SID>` 的运行结果。对照后台该来源的观测时间，再等待一个完整周期以确认自动上报。

建议每个获准设备与用户组合使用独立的采集来源。变更既有来源、工作区或 HTTPS 地址时，先下发批准的替换配置，再由目标用户显式使用 `-ReplaceProfile` 安装。停用时先从 GPO 试点范围移除该用户并撤销平台侧采集来源，再卸载该用户的任务和本地安装文件。[Microsoft 用户登录脚本策略](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-scripts)

## 登记文件格式

控制台生成的单设备 JSON 使用以下字段。示例值仅用于理解结构。

```json
{
  "origin": "https://security.example.com",
  "workspace": "example-workspace",
  "sourceId": 11,
  "sourceName": "Endpoint 11",
  "environment": {
    "SCARLET_OPERATIONS_TOKEN": "<source token>",
    "SCARLET_ENDPOINT_KEY_HEX": "<64 hexadecimal characters>",
    "SCARLET_ENDPOINT_SCOPE": "<approved scope>",
    "SCARLET_ENDPOINT_DEVICE_ID": "<stable per-device identifier>"
  }
}
```

## 验收与停用

- `powershell.exe -NoProfile -File .\Test-ScarletDiscovery.ps1 -WindowsRoundTrip` 使用合成配置验证脚本语法、HTTPS 校验和当前用户 DPAPI。它只创建并清理临时测试目录。
- 在试点工作区运行安装两次，确认任务和开始菜单入口各只有一份。通过窗口发起一次采集，核对本机明细与后台观测一致。断开试点机网络后重试，核对失败状态和上次成功明细均可见。下次登录及 30 分钟后分别核对任务「上次结果」和后台接收时间。切换到独立的测试账号，核对未获得登记文件时不会发生上报。
- 关闭客户端窗口不会停止已提交的采集。设备关机、未登录或网络不可达时，平台观测时间可能保持在旧值。恢复登录和连接后可用「现在检查并报送」复核。
- 取消定时任务可在该用户 PowerShell 中计算 `$task = 'ScarletPlumeDiscovery-' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value`，然后执行 `Unregister-ScheduledTask -TaskName $task -TaskPath '\' -Confirm:$false`。卸载时从开始菜单移除 `Scarlet Plume AI Discovery.lnk`，并删除该用户的 `%LOCALAPPDATA%\ScarletPlumeDiscovery` 专用目录。
