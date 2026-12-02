# Kubernetes Agent 盘点

在「AI 安全 → AI 资产盘点 → Agent 资产与授权」为每个获准的集群与命名空间设置独立来源。工作区负责人填写来源名称与命名空间，创建采集凭据。令牌只在签发时显示，由负责该命名空间的采集任务保管。已撤销来源仍保留最后观察，显示为历史。

采集账号只需在该命名空间对 `apps` API 组的 `deployments` 拥有 `list` 权限。使用受控的 kubeconfig 和显式上下文。仅当 Deployment 的 `metadata.labels` 包含 `scarletplume.io/ai-agent: "true"` 时登记。支持以下 `metadata.annotations`。

| 字段 | 用途 |
| --- | --- |
| `scarletplume.io/environment` | 必填，部署环境标识，最多 80 个字母、数字、点、下划线、冒号或连字符 |
| `scarletplume.io/owner` | 可选，责任团队简称 |
| `scarletplume.io/application-id` | 可选，控制台发布目录里的应用标识 |

部署 ID 来自 Kubernetes Deployment UID。采集只读取指定命名空间的 Deployment 清单，上报登记字段、观察时间与实际检查的 Deployment 数量。镜像、Pod 配置、环境变量、命令、完整注解和原始清单留在本地。标签覆盖由集群负责人确认。平台同时展示目录授权和执行点回执，可用来复核清单中引用的应用。

在 `backend` 目录构建采集器，分发至受管任务主机。

```sh
go build -o scarlet-ai-agent-inventory ./cmd/ai-agent-inventory
```

通过任务运行环境注入 `SCARLET_AGENT_INVENTORY_TOKEN`。下例使用 Bash，确保 `kubectl` 失败时任务报错。按现场约定把上下文、命名空间、采集器路径和平台 HTTPS 地址替换成获准值。

```bash
#!/usr/bin/env bash
set -euo pipefail

kubectl --context customer-agent-pilot --request-timeout=30s \
  get --raw /apis/apps/v1/namespaces/ai-pilot/deployments |
  /opt/scarlet/scarlet-ai-agent-inventory -namespace ai-pilot -origin https://security.example.com
```

先在获准环境执行一次，再按现场调度器配置每日执行与失败告警。界面中核对来源时间、范围内 Deployment 数和标记条目数。撤销时在控制台撤销该来源，从调度器移除任务和令牌。无上报、过期或撤销保留不同的来源状态。

采集器拒绝分页未结束、超过 16 MiB、超过 1000 个 Deployment、超过 100 个标记 Agent、跨命名空间及错误类型的输入。失败时保留此前的快照与观察时点。仓库使用隔离 PostgreSQL 和 Kubernetes 格式样本验收采集、命名空间绑定、重放、权限隔离与撤销。现场需要额外核对实际 kubeconfig 权限、标签覆盖和调度状态。
