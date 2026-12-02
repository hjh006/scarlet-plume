export type AIWorkflowKind = 'security' | 'data'

interface ActivityScope {
  activityId: string
  assetId: string
}

export type AIWorkflowEvidenceScope = ActivityScope & (
  { status: 'current'; href: string } | { status: 'checking' | 'historical' | 'unavailable' }
)

export function workflowEvidenceScope(context: ActivityScope, evidence: AIWorkflowEvidenceScope | null) {
  if (!context.activityId && !context.assetId) return { status: 'workspace' as const }
  if (!context.activityId || !context.assetId || !evidence ||
      evidence.activityId !== context.activityId || evidence.assetId !== context.assetId) {
    return { status: 'unavailable' as const }
  }
  return evidence
}

export interface AIWorkflowLink {
  path: string
  label: string
  keywords?: string
}

export interface AIWorkflowSection {
  id: string
  title: string
  description: string
  icon: string
  actions: AIWorkflowLink[]
  related?: AIWorkflowLink[]
}

export interface AIWorkflow {
  title: string
  description: string
  sections: AIWorkflowSection[]
}

export const aiWorkflows: Record<AIWorkflowKind, AIWorkflow> = {
  security: {
    title: 'AI 安全',
    description: '盘点 AI 应用和端侧工具，限制模型与 Agent 权限，按实际运行证据处理风险。',
    sections: [
      {
        id: 'application-access',
        title: '盘点 AI 应用与端侧工具',
        description: '识别应用、模型、工具、影子 AI 和端侧 Skills，再核对安全执行点的覆盖。',
        icon: 'integrations',
        actions: [
          { path: 'ai-security/inventory', label: '盘点 AI 应用和工具', keywords: 'AI 资产盘点 Agent MCP 模型 运行覆盖 发布目录' },
          { path: 'ai-security/inventory?tab=endpoints', label: '核对端侧影子 AI 和 Skills', keywords: '终端 AI 工具 客户端 进程 技能 资产发现' },
        ],
        related: [
          { path: 'ai-security?tab=deploy', label: '部署客户侧安全执行点' },
          { path: 'ai-security/host-protection', label: '核对 Linux 主机防护', keywords: 'Linux eBPF TPM SBOM 漏洞 暴露' },
        ],
      },
      {
        id: 'runtime-and-agent',
        title: '验证模型运行与 Agent 权限',
        description: '为应用限定模型和工具动作权限，验证策略后再发布。',
        icon: 'shield',
        actions: [
          { path: 'ai-gateway?tab=applications', label: '配置应用授权与预算', keywords: 'AI 网关 Bifrost 应用接入 工作负载' },
          { path: 'ai-security?section=tools', label: '配置工具动作权限', keywords: 'Agent MCP 动作 目标 参数 授权' },
          { path: 'ai-security?tab=evaluations', label: '运行回归与发布策略', keywords: '回归门禁 评测 版本 独立审核' },
        ],
        related: [
          { path: 'ai-security?tab=agent', label: '评估 Agent 工具请求' },
          { path: 'ai-security?tab=approvals', label: '独立审批高影响动作' },
          { path: 'ai-gateway?tab=tasks', label: '管理 Agent 任务与委托', keywords: '授权租约 子任务 撤销 步数' },
        ],
      },
      {
        id: 'application-interfaces',
        title: '核对应用接口与运行风险',
        description: '按 AI 应用核对已登记的 API 契约和实际来源观测，确认保护覆盖。',
        icon: 'api-security',
        actions: [
          { path: 'api-security?scene=incident', label: '查看 API 契约与检测发现', keywords: 'API 安全 OpenAPI 接口扫描' },
          { path: 'api-security/runtime?scene=ai', label: '查看应用接口运行观测' },
        ],
        related: [
          { path: 'security-platform?tab=risks', label: '核对数据风险与来源证据', keywords: '网络 应用关联 变更 证据快照' },
        ],
      },
      {
        id: 'incident-response',
        title: '处置风险与复测',
        description: '用运行回执和来源事件定位风险，跟踪处置、整改和独立复核。',
        icon: 'warning',
        actions: [
          { path: 'ai-security?tab=evidence', label: '核对 AI 运行时回执', keywords: '决策 执行 来源 策略版本' },
          { path: 'operations?tab=events&scene=incident', label: '查看告警与安全事件' },
          { path: 'scenarios/incident', label: '开展风险检查与复测' },
        ],
        related: [
          { path: 'operations?tab=controls&scene=incident', label: '查看处置动作与执行回执' },
          { path: 'checks?scene=incident', label: '核对关联检查与复核' },
          { path: 'capabilities?tab=reports&scene=incident', label: '生成运营调查报告' },
        ],
      },
    ],
  },
  data: {
    title: 'AI 数据安全',
    description: '限定 AI 可用的数据，验证知识库授权和模型防护，调查实际数据流向。',
    sections: [
      {
        id: 'knowledge-access',
        title: '授权知识库与检索',
        description: '按应用、可信身份、资料与权限版本，验证知识库放行、拒绝和撤权。',
        icon: 'assets',
        actions: [
          { path: 'ai-security?section=documents', label: '配置知识资料与权限', keywords: 'RAG ACL 文档 资料源 知识库' },
          { path: 'ai-security?tab=rag', label: '评估知识检索授权' },
        ],
        related: [
          { path: 'ai-security?section=principals', label: '核对调用主体与租约' },
          { path: 'scenarios/ai/data', label: '检查 AI 输入与知识库' },
        ],
      },
      {
        id: 'protect-model-data',
        title: '防护模型输入、输出与媒体',
        description: '限定数据类别和处理地域，评估文本策略及已接入的图片、音频防护。',
        icon: 'shield',
        actions: [
          { path: 'ai-security?section=policy', label: '配置输入输出数据策略' },
          { path: 'ai-security?tab=runtime', label: '评估模型输入与输出' },
        ],
        related: [
          { path: 'ai-security?tab=evidence', label: '查看输入输出实际执行记录' },
          { path: 'ai-security?tab=deploy', label: '核对多模态扫描接入', keywords: 'OCR ASR 图片 音频 媒体 发布' },
        ],
      },
      {
        id: 'data-egress',
        title: '调查数据流向与外发',
        description: '核对来源、AI 目的地与数据通道，按实际证据调查外发事件。',
        icon: 'data-flows',
        actions: [
          { path: 'capabilities?tab=data-security&scene=ai', label: '调查外发事件与终端通道', keywords: 'AI 外发 数据库审计 USB 打印 剪贴板 Windows 终端' },
          { path: 'data-flows?scene=ai', label: '核对数据流向与历史关系' },
        ],
        related: [
          { path: 'capabilities?tab=value-search&scene=incident', label: '按数据指纹溯源' },
          { path: 'security-platform?tab=risks', label: '查看数据风险与证据', keywords: 'DSPM 敏感数据 来源缺口' },
          { path: 'capabilities?tab=delivery', label: '配置安全事件 Webhook' },
        ],
      },
      {
        id: 'data-use-assurance',
        title: '核验 AI 数据使用依据',
        description: '选择具体的 AI 处理活动，核对数据来源、类别、用途与保留期限。',
        icon: 'checks',
        actions: [
          { path: 'activities?kind=ai&scene=ai', label: '核对 AI 数据处理活动' },
          { path: 'scenarios/ai', label: '开展 AI 数据安全专项检查' },
        ],
        related: [
          { path: 'discovery', label: '核对数据来源与发现', keywords: '数据库 目录 分类 采集' },
          { path: 'classification?scene=ai', label: '核对数据分类分级' },
          { path: 'capabilities?tab=files', label: '接入授权文件识别' },
        ],
      },
    ],
  },
}
