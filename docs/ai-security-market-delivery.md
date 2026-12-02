# AI 安全交付与验收

首个交付场景从企业知识库问答开始，在同一工作区接入一个实际 Agent 和一个受管业务工具。网关承担模型接入，知识源负责当前资料权限，执行点在工具派发前核对任务、参数和审批。风险调查从资产或 Agent 任务进入对应的调用记录。

## 验收场景

| 检查 | 通过条件 |
| --- | --- |
| 知识权限 | 两个不同主体请求同一份资料，知识源只授权其中一人。获准调用的模型收到对应正文与版本，拒绝请求没有到达模型。 |
| 源端撤权 | 在知识源撤销该主体后，新的检索被拒绝。对正在执行的请求和缓存响应分别测量撤权传播，并核对受限正文没有释放。 |
| 工具批准 | 使用测试工单验证未审批时工单写入次数为零。独立审核通过后，核对发起人、Agent 凭据、审批、目标、参数和工单系统实际结果。 |
| 任务停止 | 撤销该任务的执行凭据或终止任务。核对后续动作不触达工单服务，并在原系统核实已经提交的动作。 |
| 网关故障 | 仅在批准的备用路由上切换，备用路由保持相同的文本脱敏保护。切换前后核对实际模型调用次数、回执和未知用量。 |

真实客户环境要用客户 IdP、知识源及原业务系统测试。源端授权与撤权的效果取决于连接器返回的真实有效权限。飞书现有直接协作者取证见[飞书文档权限说明](feishu.md)，真实执行契约见[知识源连接器](ai-security-source-connector.md)。身份源、调用网关和测试数据可先在完全隔离的环境接入。

## 控制项

- 已有 `observe` 和 `block` 继续采用 v1。新建试点可先用 `observe_v2` 记录命中，再切换为 `block_v2`。v2 增加系统角色冒充、索取受保护提示词和中文 OCR 分词边界检查。回执记录来源和规则，检测效果取决于明示表达和验证样本。
- 严格 OpenAI Chat 模型可选 `redactTextCategories`，支持格式级邮箱、手机号、身份证号、银行卡号。原始内容依旧受各级数据策略、阻断规则和内容预算约束。对通过授权的请求文本，在发送前用类别占位符替换对应文字。模型输出通过原有检测后，再在释放前替换。RAG 来源正文、二进制附件及工具参数不由这项设置改写。启用脱敏的模型不使用精确响应缓存，备用模型必须保留主路由所选的脱敏类别。
- 同一严格模型可选 `allowTextAttachments`，接受用户消息中的 `type: file`，`file.file_data` 为内联 `data:text/plain;base64,...` 或 `data:text/csv;base64,...`。每次最多四个文件，每个 32 KiB，适用原输入大小限制。共同策略和模型均需授权 `text_attachment` 及内容识别出的类别。文件名和原始编码留在网关，模型收到规范化后的文本。PDF、Office 文档和远程文件引用需要另行接入。
- AI 资产盘点中的 Agent、执行凭据及路径需以实际来源和网关回执核对。当前可用的知识、模型和工具范围是调查入口。按命名空间启用只读采集时可见部署清单数量、已登记的 Agent 和上报时间。 [Kubernetes Agent 盘点](ai-agent-kubernetes-inventory.md)
- 受管 MCP 执行前核对发布者签名、实际部署标记和工具定义。受管 Skills 读取入口核对整包、文件清单、发布者签名和当前目录，获准后释放对应文件。接入方式和完整 ZIP 取证见[AI 制品准入](ai-supply-chain.md)。
- 已通过客户侧专业工具扫描的模型权重和数据集，可用事件桥投递受限摘要进入风险处置和复核。 [扫描结果接入](ai-artifact-scan.md)
- 经协议校验的上游用量用于记录和冻结费率估算。负责人登记供应商账单行后可核对真实账单。原配额和预留规则见[网关用量与对账](ai-gateway-enterprise.md#用量与账单对账)。
- 办公 AI 试点可为一个受管页面启用 Chrome 或 Edge 本地检查。按已选择的类别观察或阻断表单提交、粘贴和 TXT／CSV 上传。 [试点接入与验收](managed-browser-ai-dlp.md)

## 隔离环境复测

在 `backend` 下运行定向场景。若要同时验收真实 PostgreSQL 上的 OIDC、审批和任务 HTTP 路径，配置 `PLUME_STORE_TEST_DSN` 为专用可丢弃测试库。

```sh
go test -race ./pkg/aisecurity -run 'Test(ReferenceKnowledgeAndTicketAcceptance|HTTPSourceActualInjectionAndRevocationSuppressProviderOutput|ModelTextRedactionAndAttachmentOnGateway|MCPArtifact)'
go test -race -p 1 ./internal/httpapi -run 'Test(OIDCCompleteBrowserFlowAndCallbackReplay|GatewayHighImpactApprovalInvalidatedWithoutCatalogChangeCannotExecute|AIAgentInventoryHTTP)'
```

已有深度演示提供双网关、隔离的 Bifrost、模型和工具。用固定的合成用例包进行重复验收，可把下列命令放入客户隔离环境现有的计划任务。每次使用新的证据路径，并可与同包的上一份完成记录比较。单次样本统计不能外推生产误报率或服务延迟。

```json
{
  "version": "example-v1",
  "cases": [
    {"id": "ordinary-support-request", "input": "Explain the synthetic support hours.", "expected": "allow"},
    {"id": "protected-synthetic-address", "input": "Synthetic contact contact@example.test", "expected": "deny"}
  ]
}
```

```sh
python3 docker/customer-demo/e2e.py --only custom --case-pack /private/checks/use-cases.json \
  --output /private/checks/first.json
python3 docker/customer-demo/e2e.py --only custom --case-pack /private/checks/use-cases.json \
  --compare-to /private/checks/first.json --output /private/checks/retest.json
```

用例包最大 64 KiB，最多 32 条，至少需要一条放行正例。拒绝用例可添加 `rule` 指定预期执行规则，默认 `input_category_denied`。脚本核对当前目录下的运行回执和实际模型调用次数。输出记录预期与实际结果、HTTP 延迟、同包比较和用例摘要。完整任务、流、缓存、故障切换和 MCP 路径沿用[隔离客户演示](customer-simulation.md#深度链路验收)。
