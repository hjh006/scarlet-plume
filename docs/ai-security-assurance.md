# AI 安全接入与验收

## 知识库与 Agent

私网文件连接器支持已有逐资料授权，也支持由管理员维护的主体映射、群组、继承和拒绝规则。分片读取同时检查原文档的权限及固定版本。用两名测试主体验证正常读取、跨用户拒绝、移除群组后缓存与在途输出的行为。使用客户 IdP 和客户知识库时，分别核对实际主体映射、授权源和撤权传播时间。 [资料源契约](ai-security-source-connector.md)

从已关联的调用审计或运行回执核对发起主体、任务及可追溯的凭据。使用原有任务终止、凭据撤销和独立审批入口。执行结果仍需要相应回执，已发生的外部副作用另行核对。整改后采用更新的实际回执，再进入原有复核与活动报告。 [任务控制](ai-gateway-tasks.md) · [回执与复测](ai-security-runtime-evidence.md)

## 上下文防护与执行回归

在「运行时应用配置」对具体应用选关闭、观察或拦截。发布后由接入执行点检查实际请求、授权后读取的知识资料、实际工具返回和实际模型输出。信号规则 v1 识别受支持的中英文显式指令覆盖表达及 JSON 转义后的形式；检测器只有这一类信号的覆盖。运行回执以 `context_guard_v1_*` 记录检查范围及命中结果。判断和回执服务只保留源类型与结果等元数据。

观察模式保留现有权限判断。拦截模式在模型外发前或响应释放前执行。工具返回被阻止时，工具可能已执行，核对运行回执的执行阶段。现场验收先统计误报、附加延迟和源覆盖，再决定拦截范围。新增 v2 模式、文本脱敏和附件检测见[AI 安全交付与验收](ai-security-market-delivery.md)。

控制台回归门禁依旧用于冻结目录和策略。执行路径另用隔离的资料源、模型与 MCP 响应做真实 HTTP 回归，核对上游收到的请求数、最终是否返回、回执采用的来源和执行结果。仓库的执行测试可运行 `go test ./pkg/aisecurity -run 'Test(ContextProtection|Bedrock)'`，从 `backend` 目录执行。客户发布时按实际模型与工具重复放行、拒绝、撤权和复测。

## 模型、MCP 与 Skills 制品

工作区 Owner 从可信渠道核对发布者公钥，将 32 字节 Ed25519 公钥的 64 位小写十六进制表示登记在共同策略 `artifactProvenance.publishers`。每条 `statements` 记录下列字段。最终的 `signature` 是 64 字节 Ed25519 签名的 128 位小写十六进制表示。签名原文是 UTF-8 的七行，行之间用 LF 分隔，末尾没有换行。

```text
scarlet-artifact-v1
<kind>
<assetId>
<publisherId>
<version>
<sourceRef>
<digest>
```

`kind` 取 `model`、`tool` 或 `skill`。模型和工具的 `assetId` 采用目录标识。Skills 采用 `运行环境:名称`，例如 `codex:approved-skill`，其 `digest` 是实际 `SKILL.md` 的 SHA-256。用 `skillApplications` 将 Skill 标识映射到登记应用标识数组。签名只由发布者在客户侧产生，私钥保留在发布侧。

资产盘点分别显示草稿与已发布版本、签名匹配、版本/来源/摘要是否与目录一致。Skills 的摘要匹配只统计近期且来源有效的设备，依赖端侧授权启用指纹采集。模型和工具的目录匹配证明签名声明与登记字段一致。实际部署的二进制、模型或服务仍由对应执行点和交付验收提供证据。

受管 MCP 工具可启用 v2 制品准入。部署端在处理请求前核对已批准的制品版本和摘要，网关核对实际工具定义与部署回执。完整包取证和发布步骤见 [Skills 与 MCP 制品准入](ai-supply-chain.md)。

## Amazon Bedrock 区域接入

从获准的 AWS 账号导出单一区域的基础模型元数据，使用具有 `bedrock:ListFoundationModels` 权限的身份，以 JSON 输出保存。控制台在「模型目录」读取 `modelSummaries`，选择文本模型加入停用草稿。导入本身不连接云账号。准备发布前用模型卡片确认该模型支持标准 Chat Completions 及所选地域。 [AWS 清单接口](https://docs.aws.amazon.com/cli/latest/reference/bedrock/list-foundation-models.html)

为已审核的区域模型设置 `provider=aws-bedrock`、严格 `openai_chat` 响应和固定基础模型 ID。将网关的固定目标配置为 AWS 对应区域的 `bedrock-runtime` 数据面 `/openai/v1`，将 Bedrock API 密钥通过受保护的网关环境引用传入 Bifrost，控制台只登记端点及密钥引用。发布目录、应用权限和渠道配置后，使用有界文本请求和明确的输出令牌上限核对上游调用、拒绝、执行回执与撤权。该适配采用同一区域的基础模型，不接受推理配置 ARN。 [AWS Chat Completions](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-chat-completions.html)
