export const productNavigation = [
  { path: 'overview', label: '工作区概览', icon: 'overview', group: '概览', keywords: '首页 工作台 知识库问答' },
  { path: 'ai-security/workflows', label: 'AI 安全工作台', icon: 'shield', group: 'AI 安全', keywords: 'AI 运行时安全 模型防护 策略回归 Agent MCP' },
  { path: 'ai-data-security', label: 'AI 数据安全工作台', icon: 'classification', group: 'AI 数据安全', keywords: '知识库 RAG 授权 ACL 撤权 敏感数据 输入 输出 数据防护' },
  { path: 'ai-gateway', label: '接入概览', icon: 'integrations', group: 'AI 网关', keywords: '网关概览 应用与接入 中转 渠道 供应商 Base URL API Key 企业身份 模型 拦截 策略' },
] as const

export const auditNavigation = { path: 'ai-gateway?tab=audit', label: '调用审计', icon: 'audit', group: 'AI 网关', keywords: '调用记录 审计证据 导出' } as const

export const aiWorkflowPaths = { security: 'ai-security/workflows', data: 'ai-data-security' } as const

export const toolGroups = [
  { label: '工作区概况', items: [
    { id: 'overview', label: '工作区概览', icon: 'overview', description: '查看 AI 安全和 AI 数据安全的工作区概况。' },
  ] },
  { label: '数据与 AI 安全', items: [
    { id: 'security-platform', label: '数据风险与证据', icon: 'shield', description: '核对来源风险、业务关联和证据快照。' },
    { id: 'ai-security', label: 'AI 运行时安全', icon: 'shield', description: '配置知识检索授权、模型数据外发和 Agent 工具动作，查看策略评估与回归证据。' },
    { id: 'ai-gateway', label: 'AI 网关', icon: 'integrations', description: '管理网关接入、模型应用授权、预算限流、节点健康、企业身份与调用审计。' },
  ] },
  { label: 'AI 数据安全', items: [
    { id: 'assets', label: '数据资产', icon: 'assets', description: '查看资产台账、来源引用和数据库字段与权限。' },
    { id: 'asset-catalog', label: '业务资产目录', icon: 'assets', description: '核对业务目录、责任信息与来源确认记录。' },
    { id: 'classification', label: '分类分级', icon: 'classification', description: '查看分类结果、采用标准、认定依据和历史。' },
    { id: 'data-flows', label: '数据流转', icon: 'data-flows', description: '调查有来源依据的节点、关系和历史快照。' },
    { id: 'activities', label: '处理活动', icon: 'activities', description: '登记业务用途、处理范围及相关变更。' },
  ] },
  { label: '安全运营与核验', items: [
    { id: 'operations', label: '运营与处置', icon: 'shield', description: '核实事件、申请处置并检查执行与复测回执。' },
    { id: 'api-security', label: 'API 安全', icon: 'api-security', description: '核对接口契约、运行时观测与检测发现。' },
    { id: 'runtime-policies', label: '运行时检测策略', icon: 'templates', description: '维护检测策略参数、修订与采用版本。' },
  ] },
  { label: '安全取证与复核', items: [
    { id: 'governance-ops', label: 'AI 事件报告', icon: 'activities', description: '从处理活动或安全检查追溯 AI 事件的报告、处置与执行证据。' },
    { id: 'checks', label: '安全检查', icon: 'checks', description: '开展取证、整改、复测和独立复核。' },
    { id: 'assessments', label: 'AI 使用评估', icon: 'checks', description: '对登记的 AI 使用场景采集实际证据并开展评估。' },
    { id: 'reports', label: 'AI 活动报告', icon: 'reports', description: '核对当前 AI 处理活动的风险、检查、处置和运行证据。' },
    { id: 'audit', label: '平台操作审计', icon: 'audit', description: '查看平台配置、授权和处置操作。' },
  ] },
  { label: '技术接入与配置', items: [
    { id: 'capabilities', label: '接入与调查工具', icon: 'classification', description: '授权文件识别、指纹溯源、外发调查、事件投递和调查报告。' },
    { id: 'discovery', label: '多源自动发现', icon: 'integrations', description: '配置发现来源与任务，核对运行和识别规则。' },
    { id: 'automation', label: '自动采集', icon: 'automation', description: '配置采集来源与周期，查看运行及归档。' },
  ] },
] as const

export type ToolPage = (typeof toolGroups)[number]['items'][number]
export const toolPages = toolGroups.flatMap<ToolPage>(group => group.items)
import type { AIWorkflowKind } from './ai-workflows.ts'
import { productScenarios } from './scenario-navigation.ts'


export interface NavigationEntry {
  path: string
  destination?: string
  label: string
  group: string
  icon: string
  keywords: string
  workflow?: AIWorkflowKind
  roles?: readonly string[]
}
export interface WorkspaceNavBranch {
  id: string
  label: string
  icon: string
  children: NavigationEntry[]
}
type MenuItem = Omit<NavigationEntry, 'group' | 'workflow'>
type MenuBranch = Omit<WorkspaceNavBranch, 'children'> & { children: MenuItem[] }
export interface WorkspaceNavGroup {
  id: string
  label: string
  icon: string
  items: (NavigationEntry | WorkspaceNavBranch)[]
}

function nav(path: string, label: string, icon: string, keywords = '', roles?: readonly string[]): MenuItem {
  return { path, label, icon, keywords, roles }
}
function navBranch(label: string, icon: string, landing: MenuItem, children: MenuItem[]): MenuBranch {
  return { id: landing.path, label, icon, children: [{ ...landing, keywords: `${label} ${landing.keywords}` }, ...children] }
}

function navGroup(id: string, label: string, icon: string, items: (MenuItem | MenuBranch)[], workflow?: AIWorkflowKind): WorkspaceNavGroup {
  return { id, label, icon, items: items.map(item => 'children' in item
    ? { ...item, children: item.children.map(child => ({ ...child, group: `${label} · ${item.label}`, workflow })) }
    : { ...item, group: label, workflow }) }
}

const scenarioOverviews: Partial<Record<string, readonly [label: string, icon: string]>> = {
  ai: ['AI 检查概览', 'api-security'],
  incident: ['风险处置概览', 'warning'],
}

const scenarioMenu = productScenarios.map(scene => {
  const path = `scenarios/${scene.id}`
  const label = scene.id === 'ai' ? 'AI 数据安全检查' : scene.label
  const [overviewLabel, overviewIcon] = scenarioOverviews[scene.id] ?? [`${label}概览`, scene.icon]
  const overview = nav(path, overviewLabel, overviewIcon, scene.description)
  if (!scene.tasks.length) return { ...overview, label }
  return navBranch(label, scene.icon, overview, scene.tasks.map(task => {
    const taskPath = `${path}/${task.id}`
    const entry = nav(taskPath, task.label, scene.icon, task.summary)
    if (task.canonicalPath && task.canonicalPath !== taskPath) {
      return { ...entry, destination: `${task.canonicalPath}?navScenario=${scene.id}` }
    }
    return entry
  }))
})

export const workspaceNavigationGroups: WorkspaceNavGroup[] = [
  navGroup('workspace', '概览', 'overview', [
    productNavigation[0],
  ]),
  navGroup('security', 'AI 安全', 'shield', [
    productNavigation[1],
    navBranch('AI 资产盘点', 'ai',
      nav('ai-security/inventory', 'AI 应用资产', 'ai', '应用资产 运行覆盖'), [
        nav('ai-security/inventory?section=agents', 'Agent 资产与授权', 'shield', '主体 权限 数据 模型 MCP 委托 执行回执', ['owner', 'operator', 'reviewer']),
        nav('ai-security/inventory?section=models', 'AI 模型资产', 'ai', '模型盘点 提供方'),
        nav('ai-security/inventory?section=tools', '工具与 MCP 资产', 'integrations', '工具盘点 Agent MCP'),
      ]),
    navBranch('端侧影子 AI 发现', 'ai',
      nav('ai-security/inventory?tab=endpoints', '影子 AI 识别', 'search', '端侧发现 影子 AI 终端 客户端 进程'), [
        nav('ai-security/inventory?tab=endpoints&section=skills', 'Skills 自动发现', 'ai', '端侧 Skills 发现 终端 端侧技能 发现 能力'),
      ]),
    nav('ai-security?section=applications', '运行时应用配置', 'integrations', '安全目录 应用授权'),
    nav('ai-security?tab=evidence', '运行回执', 'audit', '客户侧执行 请求证据核对'),
    nav('ai-security?tab=deploy', '安全执行点部署', 'integrations', '运行来源 接入 凭证'),
    nav('ai-security/host-protection', 'Linux 主机防护', 'host-protection', 'Linux eBPF TPM SBOM 临时防护 漏洞暴露'),
    nav('assessments?kind=ai', 'AI 使用评估', 'checks', 'AI 场景评估 事实采集 风险'),
  ], 'security'),
  navGroup('data', 'AI 数据安全', 'classification', [
    productNavigation[2],
    nav('ai-security?section=documents', '知识资料与 ACL', 'classification', '知识库 资料授权 来源撤权'),
    nav('ai-security?section=principals', '调用主体与租约', 'user', '用户 工作负载 授权租约'),
    nav('ai-security?tab=rag', '知识检索授权评估', 'checks', 'RAG 正反验证'),
    navBranch('数据资产与分类', 'assets',
      nav('assets', '数据资产', 'assets', '字段 数据库权限'), [
        nav('asset-catalog', '业务资产目录', 'assets', '业务归属 责任 来源'),
        nav('classification', '分类分级', 'classification', '数据标准 分类候选 分级结果'),
        nav('classification?kind=file', '文件分类结果', 'classification', '内容识别 文件'),
        nav('classification/standards', '分类分级标准库', 'templates', '标准版本 分类规则'),
      ]),
    navBranch('数据来源与采集', 'automation',
      nav('discovery', '多源自动发现', 'integrations', '数据库 来源 任务 识别规则'), [
        nav('automation', '自动采集', 'automation', '采集周期 运行结果'),
        nav('capabilities?tab=files', '文件接入', 'integrations', '授权文件 识别证据 文件内容'),
      ]),
    nav('data-flows', '数据流转', 'data-flows', '数据流向 变更对比 任务调查'),
    nav('activities', '处理活动', 'activities', '处理活动登记 AI 数据范围'),
    nav('security-platform?tab=risks', '数据风险与证据', 'warning', 'DSPM 态势 权限暴露 网络关联 变更 证据快照'),
    ...scenarioMenu.filter(item => ('id' in item ? item.id : item.path) === 'scenarios/ai'),
  ], 'data'),
  navGroup('gateway', 'AI 网关', 'integrations', [
    productNavigation[3],
    nav('ai-gateway?tab=providers', '渠道管理', 'ai', '模型与提供方 供应商 Bifrost 上游 Base URL'),
    nav('ai-security?section=models', '模型目录', 'ai', '固定模型目标 上游映射 处理地域'),
    nav('ai-gateway?tab=applications', '应用授权与额度', 'integrations', '应用预算 限流 RPM TPM 模型范围'),
    nav('ai-gateway?tab=credentials', 'API 密钥', 'shield', '应用凭证 API Key Token 工作负载'),
    nav('ai-gateway?tab=connect', '接入与验证', 'external', '网关地址 Base URL 测试 调用示例'),
    navBranch('网关拦截策略', 'shield',
      nav('ai-security?section=policy', '拦截策略配置', 'templates', '模型输入输出保护 DLP 敏感内容 脱敏 阻断'), [
        nav('ai-security?tab=runtime', '模型请求评估', 'checks', '模型安全 本地策略仿真'),
        nav('ai-security?section=tools', 'Agent/MCP 工具权限', 'shield', '工具动作 参数 目标'),
        nav('ai-security?tab=agent', 'Agent 请求评估', 'checks', '工具调用 请求评估'),
        nav('ai-security?tab=approvals', '高影响动作审批', 'checks', '独立审批 高风险工具'),
        nav('ai-security?tab=evaluations', '回归评测与发布', 'templates', '策略试验 版本 发布门禁'),
      ]),
    nav('ai-gateway?tab=nodes', '节点与健康', 'api-security', '运行健康 节点版本'),
    nav('ai-gateway?tab=audit', '调用审计', 'audit', '网关调用 导出 运行证据'),
    nav('ai-gateway?tab=tasks', 'Agent 任务与委托', 'activities', '租约 授权 停止 子任务'),
    nav('ai-gateway?tab=identity', '企业身份', 'user', 'OIDC SCIM SSO 单点登录', ['owner']),
  ]),
  navGroup('operations', '安全运营', 'audit', [
    navBranch('事件与处置', 'shield',
      nav('operations', '事件与处置概览', 'reports', '安全运营 告警 事件 处置动作 集成来源'), [
        nav('operations?tab=events', '告警与安全事件', 'warning', '事件 告警 风险'),
        nav('operations?tab=controls', '受控处置与执行回执', 'checks', '隔离 回滚 审批 复测'),
        nav('operations?tab=sources', '事件和执行来源', 'integrations', '安全运营 事件来源 执行来源'),
        nav('capabilities?tab=data-security', '数据外发与调查', 'shield', '处置 证据调查 DLP'),
        nav('capabilities?tab=value-search', '数据指纹溯源', 'data-flows', '敏感值 来源路径'),
        nav('capabilities?tab=delivery', '事件与结果投递', 'integrations', 'Webhook 事件订阅 分类结果 回执'),
        nav('capabilities?tab=reports', '运营报告', 'reports', '调查报告 周期报告'),
      ]),
    navBranch('应用 API 防护', 'api-security',
      nav('api-security', 'API 契约扫描', 'api-security', 'API 安全 OpenAPI 扫描结果'), [
        nav('api-security/runtime', 'API 运行时观测', 'api-security', '检测发现 行为异常'),
        nav('runtime-policies', '运行时检测策略', 'templates', '策略修订 检测规则'),
      ]),
    nav('checks', '安全检查', 'checks', '取证 整改 复测 审核'),
    nav('audit/actions', '平台操作审计', 'audit', '审计中心 操作审计'),
    ...scenarioMenu.filter(item => ('id' in item ? item.id : item.path) === 'scenarios/incident'),
  ], 'security'),
]

export function workspaceNavigationEntries(group: WorkspaceNavGroup) {
  return group.items.flatMap(item => 'children' in item ? item.children : [item])
}

export function canOpenNavigationEntry(item: NavigationEntry, role: string): boolean {
  return !item.roles || item.roles.includes(role)
}

export function mergeNavigationEntries(entries: NavigationEntry[]): NavigationEntry[] {
  const merged = new Map<string, NavigationEntry>()
  for (const item of entries) {
    const destination = item.destination ?? item.path
    if (workspaceProductPath(destination) !== destination) continue
    const { path, modes } = menuRoute(destination)
    for (const key of ['scene', 'workflow', 'navScenario']) modes.delete(key)
    modes.sort()
    const key = `${path}?${modes}`
    const existing = merged.get(key)
    merged.set(key, existing ? { ...existing, keywords: `${existing.keywords} ${item.label} ${item.keywords}` } : item)
  }
  return [...merged.values()]
}

export function workspaceProductPath(value: string) {
  const [path = '', query = ''] = value.split('?')
  if (path === 'ai-security/shirudo') return 'ai-security/host-protection' + (query ? '?' + query : '')
  const [page, record, task] = path.split('/')
  const parameters = new URLSearchParams(query)
  const activity = parameters.get('activityId') || ''
  const kind = parameters.get('kind')
  const tab = parameters.get('tab') || ''
  if (path === 'ai-security' && tab === 'agents') {
    parameters.delete('tab')
    parameters.set('section', 'agents')
    return `ai-security/inventory?${parameters}`
  }
  const concreteID = /^[1-9]\d*$/
  if (page === 'overview' && record === 'governance') return 'overview'
  if (page === 'templates') return 'checks'
  if (page === 'integrations') return 'discovery'
  if (page === 'api-lifecycle') return 'api-security/runtime'
  if (page === 'validation') return 'ai-security?tab=evaluations'
  if (page === 'audit' && record !== 'actions' && parameters.get('scene') !== 'incident') return 'ai-gateway?tab=audit'
  if (page === 'security-platform' && !['risks','network','changes','snapshots'].includes(tab)) {
    parameters.set('tab', 'risks')
    return `security-platform?${parameters}`
  }
  if (page === 'capabilities') {
    if (tab === 'knowledge' || tab === 'training') return 'classification'
    if (!['files','value-search','data-security','reports','delivery'].includes(tab) &&
        !(tab === 'browser' && parameters.get('annotation'))) {
      parameters.delete('annotation')
      parameters.set('tab', 'files')
      return `capabilities?${parameters}`
    }
  }
  if (page === 'governance-ops' && (kind !== 'incident' || !concreteID.test(activity))) return 'operations?tab=events'
  if (page === 'reports') {
    if (record === 'archives' || parameters.get('reportScope') === 'workspace') return 'activities'
    const scope = record || activity
    if (!concreteID.test(scope)) return 'activities'
    parameters.set('activityId', scope)
    parameters.delete('reportScope')
    return `reports/${scope}?${parameters}`
  }
  if (page === 'assessments') {
    if (kind && kind !== 'ai') return 'assessments?kind=ai'
    if (!kind) {
      parameters.set('kind', 'ai')
      return `${path}?${parameters}`
    }
  }
  if (page === 'scenarios') {
    const scene = productScenarios.find(item => item.id === record)
    if (!scene) return 'scenarios/ai'
    if (task && !scene.tasks.some(item => item.id === task)) return `scenarios/${record}`
  }
  return value
}

function menuRoute(value: string) {
  const [path = '', query = ''] = value.split('?')
  const modes = new URLSearchParams(query)
  if (path === 'ai-security') {
    const tab = modes.get('tab') || 'configuration'
    modes.set('tab', tab === 'evaluate' ? 'rag' : tab)
    if (tab === 'configuration' && !modes.has('section')) modes.set('section', 'applications')
  } else if (path === 'ai-gateway') {
    const tab = modes.get('tab') || 'overview'
    modes.set('tab', tab === 'models' ? 'providers' : tab)
  } else if (path === 'security-platform') {
    modes.set('tab', 'risks')
  }
  return { path: path === 'tools' ? 'ai-data-security' : path, modes }
}

export function activeWorkspaceNavigation(path: string, role: string) {
  const current = menuRoute(workspaceProductPath(path))
  let best: { group: WorkspaceNavGroup; item: NavigationEntry; parent?: WorkspaceNavBranch; exact: boolean } | undefined
  let bestScore = -1
  for (const group of workspaceNavigationGroups) {
    for (const item of workspaceNavigationEntries(group)) {
      if (!canOpenNavigationEntry(item, role)) continue
      for (const candidate of item.destination ? [item.path, item.destination] : [item.path]) {
        const target = menuRoute(candidate)
        const exact = current.path === target.path
        if (!exact && !current.path.startsWith(target.path + '/')) continue
        const modes = [...target.modes].filter(([key]) => ['tab', 'kind', 'section', 'navScenario'].includes(key))
        if (modes.some(([key, value]) => current.modes.get(key) !== value)) continue
        const score = (exact ? 100 : 0) + target.path.split('/').length * 10 + modes.length
        if (score > bestScore) {
          const parent = group.items.find((entry): entry is WorkspaceNavBranch => 'children' in entry && entry.children.includes(item))
          best = { group, item, parent, exact }
          bestScore = score
        }
      }
    }
  }
  return best
}
