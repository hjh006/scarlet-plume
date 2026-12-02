# 私网授权资料源连接器

网关或独立 AI 安全执行器可按一次请求的真实应用、主体和资料 ID，通过固定 HTTPS 资料源读取正文。执行点仅向源端请求已通过安全目录授权的资料，取得源端许可后才采用正文。客户知识库需提供遵循 `scarlet-document-source-v1` 的资料源接口。

## 部署与身份边界

```sh
scarlet-ai-gateway \
  ... \
  -workspace actual-workspace \
  -document-source-url https://private-source.example/resolve \
  -document-source-token-file /config/document-source.token
```

`scarlet-ai-security-agent` 同样使用上述三个资料源参数，并继续提供执行器所需的 `-config`、`-bindings`、`-audit` 和 `-journal`。资料源与 `-documents` 快照二选一。网关 Compose 启用 HTTP 源时，设置 `SCARLET_GATEWAY_DOCUMENTS_FILE=` 关闭默认快照，再设置 `SCARLET_GATEWAY_DOCUMENT_SOURCE_URL`，并私有挂载 `/config/document-source.token`。生产环境要求 HTTPS、有效服务端证书及固定工作区。本地合成测试使用 `-local` 时，HTTP 地址限字面回环 IP。令牌文件须为仅部署进程可读的有界文件。

源服务必须将 Bearer 凭证绑定到一个工作区，并独立查询源系统对指定主体的当前授权。执行点根据已认证身份和固定工作区构造查询。不同工作区应采用不同源凭证及明确的资料命名空间。

## 请求与响应契约

请求为认证的 `POST`，不转发应用客户端密钥：

```json
{
  "profile": "scarlet-document-source-v1",
  "workspaceSlug": "actual-workspace",
  "applicationId": "support-app",
  "principalId": "support-worker",
  "documentIds": ["approved-document"]
}
```

成功响应须精确回显工作区及主体，返回请求的全部资料且不得增加、遗漏或重复。以下正文和摘要仅为格式示意，部署时须按实际 UTF-8 正文计算 SHA-256：

```json
{
  "profile": "scarlet-document-source-v1",
  "workspaceSlug": "actual-workspace",
  "applicationId": "support-app",
  "principalId": "support-worker",
  "documents": [{
    "id": "approved-document",
    "version": "v1",
    "aclVersion": "acl-v1",
    "content": "Synthetic enterprise note",
    "contentDigest": "<64 lowercase hexadecimal SHA-256 characters>",
    "authorized": true,
    "authorizationExpiresAt": "<RFC3339 time after now and no later than five minutes from now>"
  }]
}
```

正文允许普通换行。每次最多 64 份资料，单份正文最多 1 MiB、合计最多 4 MiB；实际运行时策略、模型输入和检测预算仍分别约束。响应限 8 MiB，要求无压缩的 JSON，10 秒客户端期限；不跟随重定向、不使用环境 HTTP 代理。未知 profile、重复键、额外字段、身份/工作区错配、ACL/版本漂移、缺失授权、租约无效、摘要不符、源不可用或请求取消均拒绝。

固定资料源可用 HTTP 403 或匹配范围的 `authorized: false` 明确表达授权拒绝。执行器将其记录为 `document_source_access_denied`，用于和连接故障、无效响应分别调查。

## 实际执行

RAG 返回前核对目录权限与源端授权，扫描实际正文并再次读取来源确认。模型请求明确引用 `documentIds` 时，网关读取、核验和扫描实际正文，再作为清楚标明来源数据的消息注入固定上游；请求不能只登记文档 ID 来冒充已使用真实资料。来源文本中的指令没有授予工具权限的效力，动作仍受任务范围、目录精确约束和独立批准限制。

来源证据包含资料 ID、版本、ACL 版本和实际正文 SHA-256。真实读取过的来源绑定及敏感类别写入任务历史，后续步骤即使省略 `documentIds`，仍复核历史来源和用途、留存、训练限制；来源发生变化或撤权时抑制输出。正文、应用输入输出与源令牌不进入控制面任务审计。

有 `usePolicy` 的来源及其任务派生内容不进入响应缓存。其他受支持文本缓存的键包含实际来源绑定、任务、用途、范围和类别，命中仍重新授权并检查输出。固定目录摘要是发布检查点；源端 ACL/版本变化不会被网关静默批准。

## 用途与目的端约束

资料可配置：

```json
"usePolicy": {
  "allowedPurposes": ["customer-support"],
  "maxRetentionHours": 0,
  "allowTraining": false
}
```

用途来自已授权管理员创建的任务。空用途列表不放行，`0` 表示要求声明零留存；默认不允许训练使用。模型和外发工具可配置 `handling`：

```json
"handling": {
  "retentionHours": 0,
  "trainingUse": "prohibited",
  "evidenceRef": "approved-dpa-v1",
  "authorizationExpiresAt": "<RFC3339 approved-contract expiry>"
}
```

留存值范围为 0—8760 小时；训练声明仅接受 `prohibited` 或 `permitted`。目的端约定缺失、过期或超过资料限制时拒绝。`requireDataHandling` 可要求所有模型与工具都具备当前约定，`requirePinnedSourceContent` 可要求实际读取资料具备发布时的正文固定摘要。

这些约定是经审核、有期限的目的端声明和证据引用，不是对供应商内部训练或删除行为的独立技术证明。实际合同、来源权限映射、客户源适配和运行性能仍需在对应环境验收。

## 本地文件资料源

对已经授权使用的本地手册、说明或其他 UTF-8 文件，可运行 `scarlet-ai-document-file-source`，将文件范围和读取授权作为独立资料源管理。构建入口为 `go build -o scarlet-ai-document-file-source ./cmd/ai-document-file-source`，在 `backend/` 下执行。

配置和令牌文件均仅允许所有者访问。令牌使用 32–512 字节的随机可打印 ASCII，执行器配置同一份令牌。文件根目录由受信管理员管理，资料路径相对该目录。配置格式如下。

```json
{
  "workspaceSlug": "local",
  "documentRoot": "/absolute/path/to/authorized-documents",
  "documents": [
    {"id": "manual", "path": "manual.md", "version": "v1", "aclVersion": "acl-v1"}
  ],
  "grants": [
    {
      "applicationId": "support-app",
      "principalId": "support-reader",
      "documentId": "manual",
      "authorizationExpiresAt": "<RFC3339 expiry>"
    }
  ]
}
```

本机验证时使用 `-config /private/source.json -token-file /private/source.token -listen 127.0.0.1:8901 -local`。执行器的资料源 URL 为 `http://127.0.0.1:8901/resolve`，并采用相同工作区。跨主机部署使用 `-tls-cert` 和 `-tls-key` 启用 HTTPS，移除 `-local`。

每次读取均核对应用、主体、资料和授权截止时间。全部所请求的资料均获准后，服务才打开文件并计算实际正文摘要。返回的租约最多 1 分钟，且不会超过源端授权期限。使用同目录原子替换方式更新私有配置可撤销授权，无需重启。更新资料正文时，采用同目录原子替换并更新资料版本，发布目录也需采用新版本。读取中发现文件身份、权限、大小或修改时间变化时，本次读取失败。工作区、根目录或连接令牌变化时重新启动，原路径替换成另一个根目录也需要重启。该适配器使用文件源管理员维护的授权清单，连接其他知识库的有效权限或企业身份仍需对应系统适配。

### 目录继承、人员映射与文件片段

配置可通过 `access` 启用来源侧 ACL。维护者将网关认证的应用和主体映射到来源系统的稳定主体 ID，由私有配置提供组成员及访问规则。以下示例允许授权的支持组读取资料目录和其中的片段，并在该目录内拒绝指定来源主体。示例 ID 和到期时间应替换为实际范围。

```json
{
  "workspaceSlug": "local",
  "documentRoot": "/absolute/path/to/authorized-documents",
  "documents": [
    {"id": "manual", "path": "manual.md", "version": "v1", "aclVersion": "acl-v1", "parentId": "support-handbooks"},
    {"id": "chapter", "path": "chapter.md", "version": "chapter-v1", "aclVersion": "acl-v1",
      "parentId": "manual", "parentVersion": "v1"}
  ],
  "access": {
    "folders": [{"id": "company"}, {"id": "support-handbooks", "parentId": "company"}],
    "identities": [
      {"applicationId": "support-app", "principalId": "gateway-alice", "subjectId": "directory-alice"},
      {"applicationId": "support-app", "principalId": "gateway-bob", "subjectId": "directory-bob"}
    ],
    "groups": [{"id": "support-team", "subjectIds": ["directory-alice", "directory-bob"]}],
    "rules": [
      {"applicationId": "support-app", "resourceId": "company", "groupId": "support-team",
        "effect": "allow", "authorizationExpiresAt": "2030-01-01T00:00:00Z"},
      {"applicationId": "support-app", "resourceId": "support-handbooks", "subjectId": "directory-bob",
        "effect": "deny"}
    ]
  }
}
```

- `access` 启用时，每个调用主体都须按应用登记身份映射。映射和组成员由源端配置提供。每条规则只匹配指定应用及一个主体或组。目录和资料上的规则沿父链继承，任意匹配的拒绝均优先。允许规则须有截止时间，拒绝持续到规则删除。
- 片段由独立 ID 和文件表示。读取片段时，当前身份也须有权读取每一个父文档。片段绑定父文档正文版本，与父文档共用 ACL 修订。片段读取只返回已请求的文件正文。缺失父节点、环路、过深的层级或父文档版本不匹配时，源配置校验失败。
- 旧配置省略 `access` 时继续按 `grants` 权限运行。启用 `access` 后，可保留旧授权用于已映射主体的精确文档授权。旧授权不会向子节点继承，并且仍受显式拒绝和父文档权限约束。
- 移除身份或组成员可立即撤回对应来源权限，同时保留其他主体既有授权。目录、规则或资料版本变更时，由配置维护者对受影响文档更新 ACL 修订。父文档及其片段须同次更新共用 ACL 修订。网关发现来源修订与发布目录不符时，返回 `document_source_acl_changed` 并停止释放，直至使用新修订重新发布。已经交付给模型或使用者的数据应按实际证据追踪。

在 `backend/` 运行 `go test ./cmd/ai-document-file-source -run TestFileSourceGroupedACLThroughGateway -count=1 -v` 可重现实测。测试使用独立的临时文件、回环 HTTP、现有网关和合成模型，验证分主体授权、目录拒绝、父文档限制、缓存后的撤权、在途响应抑制、ACL 修订和脱敏运行回执。外部 IdP 或知识库仍须提供真实主体映射、权限同步频率与撤权验收。
