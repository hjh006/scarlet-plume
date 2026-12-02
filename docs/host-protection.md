# 赤翎 Linux 主机防护

在「AI 安全 → Linux 主机防护」查看节点、防护证明快照、软件物料清单（SBOM）覆盖和漏洞暴露。节点可以关联知识库连接器、网关、Agent 或 MCP 执行器对应的资产。从节点跳到「安全事件」时，默认按该来源筛选。告警采用现有检查、证据、整改与独立复核流程。

接入包提供赤翎事件桥接器、节点快照导出器、操作员脚本和使用说明。客户侧单独部署兼容的原生运行时及节点验证后端。目标 Linux 内核须支持原生签名加载 ABI，并配备 TPM 2.0。试点的虚拟 TPM 与生产硬件证明应分别验收。兼容版本、运行时来源和许可证见接入包的 `THIRD_PARTY_NOTICES`。

## 登记来源

在「安全运营 → 集成来源」为每个接入的 Linux 节点创建独立的「安全事件集成」来源。由负责该节点的采集进程通过受保护的环境提供 `SCARLET_OPERATIONS_TOKEN`。集成令牌确定工作区和来源，节点快照首次接收后绑定该来源的节点密钥摘要。更换节点时创建新的来源。可选资产必须属于同一工作区。 [安全运营来源](security-operations.md#来源与事件)

## 节点状态和漏洞暴露

在已部署的节点验证后端，使用 ClickHouse TLS 客户端配置，以只读权限访问节点状态与漏洞快照表。具体接口见接入包的 `THIRD_PARTY_NOTICES`。「Linux 主机防护 → 接入工具」提供 x86-64 和 ARM64 接入包及校验清单。解压后将 `scarlet-event-bridge` 放到采集用户的可执行路径。定时运行导出器时，用下列参数指定客户端配置、节点登记的 AK 名称、平台 HTTPS 地址和可选的资产 ID。

```sh
./export-fleet.sh "$HOST_CLICKHOUSE_CONFIG" "$HOST_AK_NAME" https://scarlet.example 123
```

导出器按 AK 匹配节点，对漏洞明细按验证后端的暴露等级降序读取，最多上报 64 行并标记截断。接收接口为每个来源保存最近一份快照。控制台分别显示节点健康、密钥登记、验证后端收到证明的时间、软件清单绑定与防护操作进度。证据时效按源端时点计算。来源撤销或超过十分钟未观察到新证据时按历史结果显示。「无已知暴露」「缺少数据」「软件清单过期」分别呈现。源端的 AK 原值、TPM 报文、系统路径、凭据和原始日志均留在客户环境。

## 接入主机告警

将 `HOST_STATUS_BINARY` 指向客户侧安装的可信原生运行时。从同一节点采集状态，加上采集时间后交给桥接器。采集服务保留待发送的原始时间，重试复用同一份输入。样例中的资产 ID 可省略，此时安全运营使用该来源关联的资产。

```sh
"$HOST_STATUS_BINARY" status --json |
  jq -c --arg stamp "$(date -u +%FT%TZ)" '{observedAt:$stamp,status:.}' |
  scarlet-event-bridge -url https://scarlet.example -format host_status -asset-id 123
```

`tampered`、`lsm-off` 和 `degraded` 分别形成严重、高、中等级事件。`kernel-obs` 的 `priv` 与 `file` 采集支持原生解码器每次输出的一行 JSON，分别投影凭据异常和受关注文件的写入打开请求。归档和重试使用客户侧受保护的目录。将已导出的单行交给桥接器，可以复用现有采集结果。

```sh
scarlet-event-bridge -url https://scarlet.example -format host_telemetry -asset-id 123 < recorded-map-line.json
```

告警只保存时间、规则、等级、计数、窗口和资产范围。文件打开属于观测信号。先前检查仍按同范围复测证据提交独立复核。原生格式参考见接入包的 `THIRD_PARTY_NOTICES`。

## 原生防护能力

| 能力 | 集成位置 |
| --- | --- |
| 内核 eBPF 观测、沙箱和防护 | 由授权 Linux 节点运行原生签名组件。控制台接收告警摘要和节点状态。 |
| 镜像和签名加载器、启动集成和内核升级 | 按原生运行时的发行与启动流程操作。控制台展示节点验证结果。 |
| TPM 证明、挑战应答及登记 | 在验证后端登记 AK 并核对预期测量。控制台展示证明状态和时效。 |
| SBOM 扫描、CVE 关联及覆盖 | 由客户侧验证后端生成。控制台展示暴露、临时防护、下发或撤回进度、绑定可信度与过期状态。 |
| BPF 和 Java 临时防护、配置和制品分发 | 由授权操作员使用原生工具核签并交付。Java 专用防护需在对应 JVM 和应用版本上验收。 |

### 加载或撤回单个签名 BPF 防护

接入包包含操作员工具 `operate-shield.sh`。在已初始化、启用签名加载和 TPM 的目标 Linux 节点，用现有原生操作员权限运行。目标须提供 `/usr/bin/python3`。工具优先采用受保护的原生运行时镜像，动态链接镜像可使用受保护的系统启动器。将待加载签名制品和配套的签名撤回制品分别登记，并留存评审后的文件摘要、载荷摘要、目标版本与预期起始 TPM 链。

```sh
./operate-shield.sh apply "$REVIEWED_LOAD_ARTIFACT" "$LOAD_SHA256" \
  "$TARGET_VERSION_ID" "$START_CHAIN" "$SHIELD_NAME" "$PAYLOAD_SHA256"
./operate-shield.sh withdraw "$REVIEWED_UNLOAD_ARTIFACT" "$UNLOAD_SHA256" \
  "$TARGET_VERSION_ID" "$CURRENT_CHAIN" "$SHIELD_NAME" "$PAYLOAD_SHA256"
```

每次运行只执行一项已核对的原生操作。成功输出 `locally_confirmed`，表示原生回执、目标测量链与加载状态一致。退出码 1 表示操作前拒绝或预检失败，2 表示已尝试但结果待核查。结果待核查时先在目标复核当前状态。对外部证明应另用已登记 AK、独立挑战与预期测量值验证，随后通过接入采集更新控制台。

接入包的 `THIRD_PARTY_NOTICES` 列出原生发行、部署和证明参考。可通过平台收到的告警发起检查，登记执行证据，并提交独立复核。
