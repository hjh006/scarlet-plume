# 模型权重与数据集扫描结果接入

客户侧扫描器完成扫描后，事件桥可将制品发现发送到赤翎的 **运营与处置 → 安全事件**。正信号创建或更新现有 G03 检查，进入责任团队、证据、整改和独立复核流程。扫描工作在客户环境中由已批准的第三方工具完成。

## 准备输入

从已批准的模型或数据集登记记录取得制品类型、完整 SHA-256 和扫描器标识。命令中的这些值用于独立比对，应从登记记录读取。模型分片和数据集目录可用客户约定的确定性清单摘要，扫描侧与登记侧使用同一摘要口径。

在客户侧把扫描器输出映射为以下 JSON。保留实际扫描时间，并为每次报告和每条规则提供稳定的标识。标识为 1–80 位字母、数字或 `_.:-`，首位为字母或数字。每份报告最多 64 KiB、32 条发现。扫描时间须在过去七天至未来五分钟内。

```json
{
  "version": "scarlet-artifact-scan-report-v1",
  "scannerId": "approved-scanner",
  "reportId": "scan-20261202-001",
  "artifactKind": "model_weights",
  "artifactSha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
  "observedAt": "2026-12-02T04:20:00Z",
  "findings": [
    {"ruleId": "serialization-policy", "class": "unsafe_serialization", "severity": "high", "count": 1}
  ]
}
```

等级可选 `low`、`medium`、`high`、`critical`，计数为 1 至 10 亿之间的整数。类型与分类如下。

| 制品类型 | 支持分类 |
| --- | --- |
| `model_weights` 模型权重 | `unsafe_serialization`、`embedded_malware`、`integrity_violation`、`provenance_violation`、`known_vulnerability` |
| `dataset` 数据集 | `sensitive_data`、`poisoning_indicator`、`embedded_malware`、`integrity_violation`、`provenance_violation`、`known_vulnerability` |

报告标识、规则标识和扫描器标识经过摘要处理。发送内容包含制品摘要、类型、分类、等级、计数、扫描时间及可选工作区资产 ID。原始报告、扫描日志、路径、凭据、模型权重和数据集行留在客户侧。

## 预览与发送

先离线检查将发送的每条规范化事件。命令参数使用实际登记值，输入文件只包含上述扫描摘要。

```sh
scarlet-event-bridge -format ai_artifact_scan -project-only \
  -artifact-kind model_weights -artifact-sha256 "$APPROVED_ARTIFACT_SHA256" \
  -scanner-id approved-scanner -file normalized-scan-report.json
```

正式发送时，工作空间负责人先为该扫描器在安全运营创建独立 `security_events` 来源。由客户运行环境注入 `SCARLET_OPERATIONS_TOKEN`。配置固定 HTTPS 地址，并在已确认制品关联时传入现有工作区资产的数字 ID。

```sh
scarlet-event-bridge -format ai_artifact_scan -url 'https://scarlet.example' \
  -artifact-kind model_weights -artifact-sha256 "$APPROVED_ARTIFACT_SHA256" \
  -scanner-id approved-scanner -asset-id 42 -file normalized-scan-report.json
```

整份输入通过校验后，事件按发现逐条提交。遇到部分投递时，在有效时限内用相同报告、同一来源和同一资产重试，重复事件保持幂等。制品摘要参与核对范围，同一规则作用于不同制品时分别建证。空发现清单产生零条事件，已有检查继续按来源复测和独立复核要求处理。

平台的来源鉴权验证提交方。制品摘要比对基于登记记录及报告声明，扫描器签名、真实覆盖面和商业工具字段映射需在客户联调中核实。原始厂商报告与通用 CycloneDX 文件需在客户侧映射为此版本的摘要格式。
