# USB、打印与剪贴板接入

Windows 执行器提供 USB、打印与剪贴板相关接入。平台策略、独立审批、设备绑定、回执及导出支持上述三通道；原生观察与显式受控动作分别记录。Windows 二进制交叉编译和合成协议测试不能替代 Windows 设备实测，实际功能和兼容性需在授权设备上验证。

## 执行范围

| 通道 | Windows 原生观察 | 受控动作的检查点 | 已知覆盖边界 |
| --- | --- | --- | --- |
| USB | 可移动卷变化 | `CopyUSB` 写入已验证的可移动卷前 | 插拔不代表文件外发；`DRIVE_REMOVABLE` 不覆盖全部 USB 总线设备或固定型 USB 硬盘。其他应用直接写盘不经过此受控入口。 |
| 打印 | 已有队列任务的有界元数据轮询 | 受控文本调用 GDI `StartDocW` 之前 | 不读取第三方 spool 正文，不删除或暂停第三方任务；提交成功仅证明入队，不能证明纸张打印完成。短任务可能在轮询间隔内遗漏。 |
| 剪贴板 | 监听注册后的新变化，有界 Unicode 文本在源端分类 | `EmptyClipboard` / `SetClipboardData` 之前 | 普通应用的变化通知发生在写入后，不作为预阻断证据；只覆盖当前交互用户窗口站，不能代表其他会话或全部格式。 |

`controlled_operations` 只保护通过执行器/同一 SDK 的显式动作。`observation` 不执行阻断。当前不接受 `native_control` 声明为已支持，不把菜单或能力声明显示为全系统拦截已生效。原生观察 API、边界和官方依据见[原生观察说明](windows-native-endpoint-observation.md)。

## 平台工作流

1. 负责人在“运营与处置”登记独立的安全事件来源。每台终端使用独立来源令牌和固定客户侧 HMAC 设备引用；首次心跳绑定后不可用同一来源换设备/操作系统。
2. 执行器心跳报告编译具备的能力；界面同时列出最近心跳、来源是否有效、观察范围和执行范围。超过5分钟没有新心跳保持离线/未知，不能从最后一次配置推出当前仍在监测。
3. 在“数据外发与事件调查 → USB、打印与剪贴板策略”中选择实际设备/通道。策略支持监测、阻断指定敏感类别、阻断全部受控动作。策略含来源、设备、范围、规则、版本、摘要、有效期和理由。
4. 不同人员独立批准。修改建立新版本；批准新版本后旧版本失效。最长有效期24小时，从申请创建时计算，迟延批准不会延长原有效期。禁用来源、撤销、超时或能力变化不能继续作为当前执行依据。
5. 执行器下载当前有效策略并上报 `policy_loaded` 回执。该回执只证明执行器报告已加载，界面不把它等同实际阻断事件。
6. 每个受控动作先保存本地不可重复的 intent；内容在本机检查。正常动作先完成同步元数据审计，才调用原生接口，再保存完成或失败事件。敏感/未知决定不调用原生接口；阻断期间审计失败也不会放行。
7. 执行后审计离线时保存脱敏 outbox，明确报告“动作完成，最终审计待回传”，不得再次执行打印/复制来重试审计。`replay` 只发原事件，不调用终端动作。历史回传只表示原时点事实，不提升当前部署状态或自动关闭检查。
8. 冻结策略证据，导出 HTML/JSON：策略及独立决定、设备和来源范围、回执、实际事件、预算截断、缺口及快照摘要分别保留。反馈及后续状态不回写冻结快照。

## Windows 执行器

下载路径为 `/downloads/scarlet-endpoint-agent-windows-amd64.exe` 和 `/downloads/scarlet-endpoint-agent-windows-arm64.exe`，由应用镜像从同一源码构建。没有捆绑驱动，不自动注册服务、修改系统策略或安装证书。Windows Defender/系统签名检查仍由终端既有管理规则处理。

执行前在受保护的部署环境中配置以下值；令牌不要放在 URL、命令行参数、源代码或证据文件中。

| 环境变量 | 用途 |
| --- | --- |
| `SCARLET_OPERATIONS_TOKEN` | 平台一次性显示的该设备来源令牌 |
| `SCARLET_ENDPOINT_KEY_HEX` | 客户本地生成并保护的32字节HMAC密钥，64位十六进制 |
| `SCARLET_ENDPOINT_SCOPE` | 固定业务/部署作用域，1–80字符 |
| `SCARLET_ENDPOINT_DEVICE_ID` | 固定源端设备标识，1–256字符，只上传HMAC结果 |
| `SCARLET_ENDPOINT_SUBJECT_ID` | 可选源端主体标识，只上传HMAC结果 |

HMAC密钥、作用域和设备标识应在重启后保持一致；调整这些值需要登记新的来源绑定。平台不会获取这些原值。可以在管理员明确选择的交互会话中运行观察器；不要用Session0服务替代用户桌面剪贴板观察。

## 端侧 AI 发现

在「AI 安全 → 端侧影子 AI 发现」展开「下载端侧采集器」，按设备系统和架构下载，并使用同区的 SHA-256 清单核对文件。云端和客户内网部署共用同一流程。终端需要能访问平台 HTTPS 地址，并信任该服务证书的签发链。

在「安全运营 → 集成来源 → 批量登记端侧设备」，工作区负责人一次可登记最多 20 台并分别下载设备 JSON。每份配置对应一个来源和一套凭证，按台经受控渠道交付。公共分发目录存放安装包和登录脚本。Windows 登录安装与组策略试点见 [AD 部署说明](/downloads/windows-discovery-deployment.md)。

macOS 可将图形版解压到「应用程序」，或由管理员用 `.pkg` 部署到 `/Applications`。IT 在设备用户的登录会话内准备仅该用户可读写（`0600`）的登记文件，调用应用内的登记命令。登记成功后会使用该用户的登录任务，登录时及每 30 分钟检查一次。重复执行同一登记不会更换来源或启动重复任务。

```sh
"/Applications/赤翎端侧采集.app/Contents/MacOS/ScarletEndpointDiscovery" --enroll "$HOME/本机登记.json"
```

员工窗口展示报送目的、范围、时间和最近一次成功报送的工具与 Skills 明细，也可手动检查并报送。报送失败会保留上次成功的明细。明细保存在当前用户的私有应用目录。从旧版更新时，只有新版完成报送后的记录才提供工具与 Skills 明细。构建端用 `endpoint/macos-discovery/build.sh` 生成通用架构的 ZIP 和 PKG，企业分发前按 [Apple 要求完成签名和公证](https://developer.apple.com/documentation/Security/customizing-the-notarization-workflow)。

| 系统 | 下载文件 | 运行方式 |
| --- | --- | --- |
| Windows x64 或 ARM64 | `scarlet-endpoint-agent-windows-amd64.exe` / `scarlet-endpoint-agent-windows-arm64.exe` | 在获准用户的 PowerShell 会话运行。 |
| macOS Apple 芯片或 Intel | `scarlet-endpoint-agent-darwin-arm64.tar.gz` / `scarlet-endpoint-agent-darwin-amd64.tar.gz` | 解压，在获准用户的终端运行。客户分发按企业软件批准流程完成 [Apple 签名和公证](https://developer.apple.com/macos/distribution/)。 |
| Linux x64 或 ARM64 | `scarlet-endpoint-agent-linux-amd64.tar.gz` / `scarlet-endpoint-agent-linux-arm64.tar.gz` | 解压后在目标用户和进程命名空间中运行。容器内采集只反映该容器可见的范围。 |

一次采集复用安全事件来源凭证和设备 HMAC 标识。先按上表和前文的环境变量配置来源，再在获准的用户环境中运行。

```sh
./scarlet-endpoint-agent -url https://platform.example -ai-discovery
```

```powershell
.\scarlet-endpoint-agent-windows-amd64.exe -url https://platform.example -ai-discovery
```

代理检查进程名，匹配内置的 AI 客户端和 CLI 名称。Skills 发现检查当前用户目录下的 `.agents/skills`、`.codex/skills`、`.claude/skills`、`.cursor/skills`、`.gemini/skills` 和 `.config/opencode/skills`，按一级文件夹中普通 `SKILL.md` 文件的存在性列出名称。`-ai-discovery-home` 可指定获准的绝对目录。代理上报设备引用、工具标识、Skill 名称、运行环境和采集状态，文件正文、进程参数、用户名及路径留在采集端。

在「影子 AI 识别」查看进程观测、目录匹配和进程扫描覆盖，在「Skills 自动发现」核对运行环境、Skill 标记和目录扫描覆盖。进程标识与已发布且启用的应用标识严格匹配，其他匹配到的工具展示为未纳管线索，供经办人核对。未发布目录时显示待核对。扫描覆盖内置进程名称及固定 Skills 目录，结果属于单次观察。

获准采集标记指纹时，可在现有命令行采集参数中添加 `-ai-discovery-skill-fingerprints`。该选项默认关闭。代理对允许目录下确切匹配的普通 `SKILL.md` 文件在终端计算 SHA-256，每个文件最多读取 64 KiB，最多处理本次选中的 256 个标记。超限、重定向、读取错误或采集期间变化的文件不产生摘要，目录扫描显示为部分完成。已获确认的标记名称仍可显示。上报中附带的是可选 `markerDigest`，正文、路径及标记内的文字元数据继续留在终端。旧采集器、Mac 和 Windows 员工端的默认名称采集保持兼容。

「Skills 自动发现」按同一来源、设备、运行环境和名称比较两次有效指纹。展开设备观测可查看当前和上一摘要及观测时间，并可筛选标记内容变化。指纹反映的是所读取的标记版本，完整目录、外部脚本及其执行结果需各自取得证据。

当前有效的工具或 Skill 观测可由工作区所有者、操作员登记复核。经办人记录在案，可选择批准、存在风险或临时例外，并填写依据。临时例外最长 90 天。当前没有指纹的 Skill 可登记风险，批准和例外须有对应观测指纹。新指纹与先前复核不符或例外到期时，该观测回到待复核范围。复核保存校验当前来源、观测时间、标记和复核版本，变更冲突时先刷新。复核状态供调查与排队使用，终端执行仍由独立策略及支持的执行点控制。

平台按来源和设备保留最新快照。同一观测重复上报幂等，旧观测无法覆盖新观测。台账返回最近 30 天最多 100 条快照，撤销来源的记录可在历史筛选中核对。部署方可按需定期运行采集命令。

## Windows 执行命令示例

以下命令中的来源令牌和本地HMAC值均由环境提供；将 `https://platform.example` 替换为实际平台 origin，将策略编号替换为界面批准的编号。

```powershell
# 只登记/更新真实心跳，不操作数据
.\scarlet-endpoint-agent-windows-amd64.exe -url https://platform.example -mode heartbeat

# 明确运行原生观察，原内容不写入平台证据
.\scarlet-endpoint-agent-windows-amd64.exe -url https://platform.example -mode watch -state-dir C:\Scarlet\state

# 下载已批准策略并报告加载；不代表已经发生阻断
.\scarlet-endpoint-agent-windows-amd64.exe -url https://platform.example -mode sync -policy 123 -state-dir C:\Scarlet\state

# 显式受控动作：每次使用新的业务操作ID，禁止重用不确定的操作ID
.\scarlet-endpoint-agent-windows-amd64.exe -url https://platform.example -mode usb -policy 123 -operation-id export-20261113-001 -state-dir C:\Scarlet\state -from-root C:\Approved -source contacts.json -usb-root E:\ -destination contacts.json
.\scarlet-endpoint-agent-windows-amd64.exe -url https://platform.example -mode print -policy 124 -operation-id print-20261113-001 -state-dir C:\Scarlet\state -from-root C:\Approved -source notice.txt -printer "Corporate Printer"
.\scarlet-endpoint-agent-windows-amd64.exe -url https://platform.example -mode clipboard -policy 125 -operation-id copy-20261113-001 -state-dir C:\Scarlet\state -from-root C:\Approved -source notice.txt

# 回传待交付的原始脱敏事件；不重新执行终端动作
.\scarlet-endpoint-agent-windows-amd64.exe -url https://platform.example -mode replay -state-dir C:\Scarlet\state
```

客户端与平台仍须保持受支持范围内的时钟同步。下载策略后，以平台签发/批准时点和本地单调经过时间构建回执时间及本地有效期截止点，避免客户慢钟延长策略TTL；首次心跳及超出时钟偏差范围仍保持拒绝，不跳过时间门禁。

`-local`仅允许显式本机回环 HTTP 验收，不关闭TLS校验。HTTP重定向不携带来源令牌继续跳转。原生接口错误不包含来源正文或路径；失败可能已有部分副作用，证据按实际阶段记录，不标记成功或预阻断。

## 内容与证据边界

受控动作输入上限1MiB，使用现有有界TXT/CSV/JSON/JSONL解析；未知格式、截断、非法编码、无法覆盖的保护类别不能在敏感阻断模式下放行。监测模式允许受控动作，但不把未知内容解释成安全。打印使用有界GDI文本分页，不发送任意RAW打印语言；剪贴板只显式写Unicode文本，并设置Windows历史/云剪贴板排除格式。Windows这些格式的定义见[官方Clipboard Formats](https://learn.microsoft.com/en-gb/windows/win32/dataxchg/clipboard-formats)。

平台事件只保留分类、通道、策略摘要、来源内主体/设备/对象/动作引用、执行器和阶段。受控输入内容摘要使用客户侧HMAC；不上传文件正文、原文件名、路径、打印机名称、剪贴板文本、账户名或HMAC密钥。普通观察的缺失、不完整及采样预算不会补零。正常活动不创建风险待办，已阻断/未知/失败的风险证据单独保留，也不被后续允许活动自动清除。

本地state目录只保存元数据outbox及不可重复intent，应由终端管理员限制ACL并按审计保留要求归档。intent存在时不自动重试原动作；先核对真实终端结果，才能用新的业务操作ID申请新的动作。

## 验收状态

验收材料区分三层：平台真实PostgreSQL/HTTP工作流、真实Win32调用源码与交叉编译、真实Windows设备上的最终运行。前两层通过不能替代第三层；实际USB硬件、打印机/虚拟打印机、交互剪贴板和权限失败应在目标Windows环境用合成数据分别验收，不需要采集用户个人内容。
