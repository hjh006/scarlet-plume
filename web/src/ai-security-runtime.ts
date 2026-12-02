import type { AIRecord } from './ai-security-editor'
import type { CheckDetail } from './workflow'
import type { GatewayResponseTarget } from './ai-gateway-response'

export interface RuntimeSource { id:number; name:string; applicationId:string; catalogDigest:string; createdAt:string; revokedAt?:string; lastSeen?:string; receiptCount:number; current:boolean; tokenVersion:number }
export interface RuntimeEvent { id:number; sourceId:number; eventId:string; applicationId:string; catalogDigest:string; requestDigest:string; kind:string; outcome:string; executionStatus:string; occurredAt:string; receivedAt:string; stage:string; current:boolean; runtimeCompatibility?:string; record?:AIRecord }
export interface RuntimeEvidencePage { sources:RuntimeSource[]; events:RuntimeEvent[]; requests?:AIRecord[]; limit:number; coverage?:string[]; hasMore:boolean; nextCursor:string }
export interface RuntimeInvestigation { receiptId:number; request:AIRecord; events:RuntimeEvent[]; truncated:boolean; legacy:boolean; responseTarget?:GatewayResponseTarget }
export interface RuntimeFilters { sourceId:string; kind:string; outcome:string }

export interface RuntimeApplicationScope { applicationId: string; catalogDigest: string }
export interface RuntimeCheckIntent extends RuntimeApplicationScope { assetId: number; activityId: number; receiptId: number }
export interface RuntimeActivityBinding {
  activityId: number
  assetId: number
  activityRevision: number
  catalogDigest: string
  binding: { applicationId: string; catalogDigest: string; activityRevision: number; revision: number; current: boolean } | null
}

export class RuntimeEvidenceScopeError extends Error {}

export const runtimeStageLabels:Record<string,string>={decision:'策略决策',prepared:'执行前准备',completed:'执行后回执'}
export const runtimeChainLabels:Record<string,string>={
  reported_succeeded:'来源已报告执行完成',reported_failed:'来源报告执行失败',reported_unknown:'上游执行结果未知',
  reported_blocked_output:'上游返回后输出被阻止',reported_not_attempted:'准备后未执行',
  policy_deny:'在策略决策阶段拒绝',policy_approval_required:'等待独立批准，未进入执行',policy_unknown:'策略决策未知，未进入执行',
  incomplete:'阶段不完整，结果待核对',inconsistent:'回执相互矛盾，需调查',attempts_ambiguous:'旧回执无法区分多次尝试，需核对',
}
export const runtimeIssueLabels:Record<string,string>={
  identity_or_kind_conflict:'同一请求的身份或动作类型不一致',runtime_profile_conflict:'请求阶段采用的执行器或检测版本不一致',
  phase_result_conflict:'同一阶段存在矛盾的决策或执行结果',invalid_phase_claim:'阶段与执行结果不一致',
  execution_after_denial:'拒绝决策之后出现准备或执行报告',source_timestamps_out_of_order:'来源报告的阶段时点顺序异常',
  task_context_changed_between_phases:'各阶段报告的任务或用途范围不一致',
}
export const runtimeCompatibilityLabels:Record<string,string>={
  supported_profile:'来源声明匹配当前支持版本',unsupported:'来源声明的版本尚不受支持',unversioned:'缺少执行器或检测版本',
}
export function runtimeStringList(value:unknown):string[] {
  return Array.isArray(value) ? value.filter((item):item is string=>typeof item==='string') : []
}

export function matchesRuntimeInvestigation(anchor:RuntimeEvent, value:RuntimeInvestigation):boolean {
  const requestId=anchor.record?.requestId
  const attempt=anchor.record?.attemptId || ''
  const matches=(item:AIRecord|RuntimeEvent)=>
    item.sourceId===anchor.sourceId && item.applicationId===anchor.applicationId &&
    item.catalogDigest===anchor.catalogDigest && item.requestDigest===anchor.requestDigest
  return Boolean(value && value.receiptId===anchor.id && typeof requestId==='string' && requestId &&
    value.legacy===(attempt==='') && typeof value.truncated==='boolean' && value.request && matches(value.request) &&
    value.request.requestId===requestId && (value.request.attemptId || '')===attempt &&
    Array.isArray(value.events) && value.events.some(event=>event.id===anchor.id && event.eventId===anchor.eventId) &&
    value.events.every(event=>matches(event) && event.record?.requestId===requestId && (event.record.attemptId || '')===attempt))
}

export function currentRuntimeBinding(state: RuntimeActivityBinding, activityId: number, assetId: number) {
  if (state?.activityId !== activityId || state.assetId !== assetId) {
    throw new RuntimeEvidenceScopeError('返回的应用关联与当前活动或资产不一致。')
  }
  const binding = state.binding
  if (binding?.current !== true || binding.activityRevision !== state.activityRevision ||
      !binding.catalogDigest || binding.catalogDigest !== state.catalogDigest) {
    throw new RuntimeEvidenceScopeError('请先在关联活动中确认当前发布版本的应用关联。')
  }
  return binding
}

export function readRuntimeCheckIntent(raw: string): RuntimeCheckIntent | null {
  const query = new URLSearchParams(raw)
  if (!query.has('receiptId')) return null
  function readId(key: string) {
    const values = query.getAll(key)
    const value = values[0] ?? ''
    return values.length === 1 && /^[1-9]\d*$/.test(value) && Number.isSafeInteger(Number(value)) ? Number(value) : 0
  }
  const assetId = readId('assetId')
  const activityId = readId('activityId')
  const receiptId = readId('receiptId')
  try {
    const scope = runtimeApplicationScope(new URLSearchParams([...query].filter(([key]) =>
      key === 'applicationId' || key === 'catalogDigest')).toString())
    return assetId && activityId && receiptId && scope?.catalogDigest ? { ...scope, assetId, activityId, receiptId } : null
  } catch { return null }
}

export function runtimeCheckIntentQuery(intent: RuntimeCheckIntent) {
  return new URLSearchParams({
    assetId: String(intent.assetId), activityId: String(intent.activityId), receiptId: String(intent.receiptId),
    applicationId: intent.applicationId, catalogDigest: intent.catalogDigest,
  }).toString()
}

export function isRuntimeDenialReceipt(event: RuntimeEvent, scope: RuntimeApplicationScope) {
  return Boolean(scope.catalogDigest) && event.applicationId === scope.applicationId && event.catalogDigest === scope.catalogDigest &&
    Number.isSafeInteger(event.id) && event.id > 0 && Number.isSafeInteger(event.sourceId) && event.sourceId > 0 &&
    Boolean(event.eventId) && /^[a-f0-9]{64}$/.test(event.requestDigest) && event.outcome === 'deny' &&
    ['decision', 'prepared', 'completed'].includes(event.stage)
}

function timestampAfter(value: string, minimum: string) {
  const milliseconds = Date.parse(value)
  const threshold = Date.parse(minimum)
  if (milliseconds !== threshold) return milliseconds > threshold
  const fraction = (timestamp: string) => (timestamp.match(/\.(\d{1,9})(?:Z|[+-]\d{2}:\d{2})$/)?.[1] ?? '').padEnd(9, '0')
  return fraction(value) > fraction(minimum)
}

export function canCiteRuntimeRetest(check: CheckDetail, event: RuntimeEvent) {
  if (check.status !== 'needs_work' || check.feishuTargetDigest || check.runtimeFinding || !event.current) return false
  const completed = event.stage === 'completed' && ['succeeded', 'failed', 'blocked_output'].includes(event.executionStatus)
  if (!completed && !(event.stage === 'decision' && event.outcome === 'deny')) return false
  const change = check.events.filter(entry => entry.action === 'changes').sort((a, b) => b.id - a.id)[0]
  if (!change) return false
  const remediation = check.evidence.filter(entry => entry.kind === 'remediation' &&
    timestampAfter(entry.observedAt, change.createdAt) && timestampAfter(entry.createdAt, change.createdAt))
    .sort((a, b) => b.id - a.id)[0]
  if (!remediation) return false
  const cutoff = timestampAfter(remediation.observedAt, remediation.createdAt) ? remediation.observedAt : remediation.createdAt
  return timestampAfter(event.occurredAt, cutoff) && timestampAfter(event.receivedAt, cutoff)
}

export function runtimeApplicationScope(raw: string): RuntimeApplicationScope | null {
  const query = new URLSearchParams(raw)
  if (!query.size) return null
  const applications = query.getAll('applicationId')
  const catalogs = query.getAll('catalogDigest')
  if (applications.length !== 1 || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$/.test(applications[0]!) ||
      catalogs.length > 1 || (catalogs.length === 1 && !/^[0-9a-f]{64}$/.test(catalogs[0]!))) {
    throw new Error('应用或发布目录范围不完整，请从处理活动重新打开回执。')
  }
  return { applicationId: applications[0]!, catalogDigest: catalogs[0] ?? '' }
}

export function matchesRuntimeApplicationScope(scope: RuntimeApplicationScope, page: RuntimeEvidencePage): boolean {
  return [...page.sources, ...page.events, ...(page.requests ?? [])].every(item =>
    item.applicationId === scope.applicationId && (!scope.catalogDigest || item.catalogDigest === scope.catalogDigest),
  )
}

export function runtimeEvidenceQuery(filters:RuntimeFilters,before='',scope:RuntimeApplicationScope|null=null):string {
  const query=new URLSearchParams({limit:'100'})
  if (scope) {
    query.set('applicationId', scope.applicationId)
    if (scope.catalogDigest) query.set('catalogDigest', scope.catalogDigest)
  }
  if(before) {
    query.set('before',before)
  }
  if(filters.sourceId.trim()) {
    const sourceId=filters.sourceId.trim()
    if(!/^[1-9]\d*$/.test(sourceId) || !Number.isSafeInteger(Number(sourceId)))throw new Error('来源编号应为正整数。')
    query.set('sourceId',sourceId)
  }
  if(filters.kind) {
    if(!['rag','model','tool','output'].includes(filters.kind))throw new Error('请选择受支持的回执类型。')
    query.set('kind',filters.kind)
  }
  if(filters.outcome) {
    if(!['allow','deny','approval_required','unknown'].includes(filters.outcome))throw new Error('请选择受支持的回执决策。')
    query.set('outcome',filters.outcome)
  }
  return query.toString()
}
