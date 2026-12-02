<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import type { Activity } from './activity'
import { ApiError, describeError, formatDate, request, workspacePath, type Workspace } from './api'
import { checkStatusLabels, evidenceKindLabels, eventLabels, type Check, type CheckEvent, type Evidence } from './workflow'
import { postgresAssessmentLabels, postgresAssessmentReasons, postgresPublicSelect, type PostgresEvidence } from './postgresql'
import type { ReportCounts, ReportOperations, ReportGovernanceReferences, ReportAIRuntimeReceipt } from './reports'
import Icon from './Icon.vue'
import Brand from './Brand.vue'
import RuntimeDetectionFacts from './RuntimeDetectionFacts.vue'
import { controlKindLabels, controlStatusLabels, controlResultLabel, controlEventLabels, securityEventCategoryLabels, securityEventOutcomeLabels, securityEventRuleLabel, operationsSeverityLabels } from './security-operations'
import { runtimeRuleLabels, type RuntimeFinding } from './runtime-findings'
import ClassificationEvaluation from './ClassificationEvaluation.vue'
import type { ClassificationRecord } from './classification-standards'
import { governanceStatuses } from './governance-operations'
import { useScenarioContext } from './scenario-context'
import { aiDecisionLabel } from './ai-security'

interface ComplianceReport {
  generatedAt: string
  scope: { activityId: number; activityName: string; activity?: Activity }
  counts: ReportCounts
  operations?: ReportOperations
  governanceReferences?: ReportGovernanceReferences
  checks: { check: Check; evidence: Evidence[]; events: CheckEvent[]; automaticEvaluation?: PostgresEvidence; classification?: ClassificationRecord; runtimeFinding?: RuntimeFinding; aiRuntimeReceipts?: ReportAIRuntimeReceipt[] }[]
}

const props = defineProps<{ workspace: Workspace; activityContext?: string }>()
const emit = defineEmits<{ sessionExpired: [] }>()
const { href } = useScenarioContext(props.workspace.slug)
const reportUrl = workspacePath(props.workspace.slug) + '/reports/compliance'
const activityContext = props.activityContext ?? ''
const activityId = Number(activityContext)
const validActivity = /^[1-9]\d*$/.test(activityContext) && Number.isSafeInteger(activityId)
const report = ref<ComplianceReport | null>(null)
const loading = ref(true)
const errorMessage = ref('')
const active = new AbortController()
const counts = [
  { key: 'total', label: '检查总数' },
  { key: 'draft', label: checkStatusLabels.draft },
  { key: 'inReview', label: checkStatusLabels.in_review },
  { key: 'needsWork', label: checkStatusLabels.needs_work },
  { key: 'verified', label: checkStatusLabels.verified },
] as const

const activeSection=ref('report-scope-title')
const chapters=computed(()=>[
 {id:'report-scope-title',label:'范围与采用依据',available:true},
 {id:'report-operations-title',label:'整改与来源复测',available:!!report.value?.operations},
 {id:'report-runtime-facts-title',label:'运行时来源事实',available:reportChecks.value.some(entry=>entry.runtimeFinding?.detection)},
 {id:'report-results-title',label:'检查与独立复核',available:!!report.value},
 {id:'report-ai-incident-title',label:'AI 事件处置与复测',available:!!report.value},
])
const reportChecks = computed(() => report.value?.checks.map(entry => ({
  ...entry, postgresEvidence: entry.evidence.find(evidence => evidence.postgres)?.postgres,
  evaluation: entry.evidence.find(evidence => evidence.postgres?.assessment)?.postgres,
  automaticSnapshot: entry.automaticEvaluation?.classification ?? entry.classification?.automatic ??
    entry.evidence.find(evidence => evidence.postgres?.classification)?.postgres?.classification,
})) ?? [])
const aiIncidentChecks = computed(() => reportChecks.value.filter(entry => entry.aiRuntimeReceipts?.length))
const aiIncidents = computed(() => report.value?.governanceReferences?.items.filter(entry => entry.kind === 'incident') ?? [])
const receiptStage: Record<string, string> = { decision:'策略决策', prepared:'执行准备', completed:'执行结束' }
const receiptExecution: Record<string, string> = {
  not_attempted:'未发起执行', succeeded:'来源报告执行成功', failed:'来源报告执行失败',
  blocked_output:'输出已阻止', unknown:'执行状态未知',
}

// A page margin belongs to the printed document, so keep its stylesheet in
// this report component and derive every repeated label from the loaded report.
function printContent(value: string) {
  return '"' + value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/[\r\n\f]/g, ' ') + '"'
}
const printMarginStyles = computed(() => {
  if (!report.value) return ''
  const scope = report.value.scope
  const name = scope.activityName || '活动 #' + scope.activityId
  const generated = new Date(report.value.generatedAt)
  const generatedAt = Number.isFinite(generated.valueOf())
    ? generated.toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }) + '（北京时间）'
    : '未知'
  const heading = 'AI 活动报告 · ' + props.workspace.name + ' / ' + name
  const timestamp = '本次预览生成于 ' + generatedAt
  return `@media print { @page {
    size: A4; margin: 19mm 12mm 18mm;
    @top-left { content: ${printContent(heading)}; width: 186mm; font-family: "Source Han Sans SC", "Noto Sans CJK SC", sans-serif; font-size: 8pt; line-height: 1.35; color: #536780; text-align: left; vertical-align: bottom; padding-bottom: 4mm; }
    @bottom-left { content: ${printContent(timestamp)}; width: 153mm; font-family: "Source Han Sans SC", "Noto Sans CJK SC", sans-serif; font-size: 8pt; color: #536780; vertical-align: top; padding-top: 4mm; border-top: .2mm solid #dce5f0; }
    @bottom-right { content: "第 " counter(page) " / " counter(pages) " 页"; width: 33mm; font-family: "Source Han Sans SC", "Noto Sans CJK SC", sans-serif; font-size: 8pt; color: #536780; text-align: right; vertical-align: top; padding-top: 4mm; border-top: .2mm solid #dce5f0; }
  } }`
})

// Deployment CSP rejects inline <style> elements. Keep the report's dynamic
// page metadata in a native stylesheet and remove it when leaving this view.
const printStyleSheet = new CSSStyleSheet()
watch(printMarginStyles, css => printStyleSheet.replaceSync(css), { immediate: true })

function errorText(error: unknown) {
  if (active.signal.aborted) return ''
  if (error instanceof ApiError && error.status === 401) {
    emit('sessionExpired')
    return ''
  }
  return describeError(error)
}

async function loadReport() {
  loading.value = true
  errorMessage.value = ''
  report.value = null
  activeSection.value = 'report-scope-title'
  try {
    if (!validActivity) {
      errorMessage.value = '请从具体的处理活动进入报告。'
      return
    }
    const result = await request<ComplianceReport>(reportUrl + '?' + new URLSearchParams({
      activityId: activityContext,
    }), { signal: active.signal })
    if (active.signal.aborted) return
    if (result.scope?.activityId !== activityId || result.scope.activity?.id !== activityId) {
      errorMessage.value = '无法核对报告返回的处理活动，请返回活动后重新进入。'
      return
    }
    report.value = result
  } catch (error) {
    errorMessage.value = errorText(error)
  } finally {
    loading.value = false
  }
}

async function scrollSection(id: string) {
  activeSection.value = id
  await nextTick()
  const heading = document.getElementById(id)
  if (!heading) return
  heading.tabIndex = -1
  heading.focus({ preventScroll: true })
  heading.scrollIntoView({ block: 'start', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'instant' : 'smooth' })
}
function printReport() { window.print() }

function relatedHref(page: string, activity: number | string | undefined, asset?: number | string) {
  return href(page, { activityId: activity ? String(activity) : '', assetId: asset ? String(asset) : '' })
}
function receiptHref(receipt: ReportAIRuntimeReceipt) {
  const scope = report.value?.scope
  if (!scope || !receipt.applicationId || !receipt.catalogDigest) return undefined
  const query = new URLSearchParams({
    tab: 'evidence', applicationId: receipt.applicationId, catalogDigest: receipt.catalogDigest,
  })
  return relatedHref('ai-security?' + query, scope.activityId, scope.activity?.assetId)
}
function latestDecision(events: CheckEvent[]) {
  return events.find(event => event.action === 'verified' || event.action === 'changes')
}

onMounted(() => {
  document.adoptedStyleSheets = [...document.adoptedStyleSheets, printStyleSheet]
  void loadReport()
})
onBeforeUnmount(() => {
  active.abort()
  document.adoptedStyleSheets = document.adoptedStyleSheets.filter(sheet => sheet !== printStyleSheet)
})
</script>

<template>
  <header class="page-header">
    <div>
      <h1>AI 活动报告</h1>
      <p>汇总本活动关联的 AI 事件、检查证据、整改复测和运行回执。</p>
    </div>
    <div class="page-actions">
      <a v-if="report" class="button button-secondary" :href="relatedHref('activities/'+report.scope.activityId, report.scope.activityId, report.scope.activity?.assetId)">查看处理活动</a>
      <button type="button" class="button button-secondary" :disabled="loading || !validActivity" @click="loadReport">刷新报告</button>
    </div>
  </header>
  <div class="report-workbench">
    <nav class="panel report-contents" aria-label="报告目录"><strong><Icon name="reports"/>报告目录</strong><button v-for="chapter in chapters.filter(c=>c.available)" :key="chapter.id" type="button" :class="{active:activeSection===chapter.id}" :aria-current="activeSection===chapter.id?'page':undefined" @click="scrollSection(chapter.id)"><Icon name="reports"/>{{chapter.label}}</button></nav>
    <article class="report-document"><header class="report-document-header"><div class="report-print-brand"><Brand /></div><h2>AI 活动报告</h2><p>{{report?.scope.activityName || (validActivity ? '活动 #'+activityId : '请选择处理活动')}}<template v-if="report"> · {{formatDate(report.generatedAt)}}</template></p></header>
  <section class="panel report-scope" aria-labelledby="report-scope-title" :class="{'report-chapter-active':activeSection==='report-scope-title'}" :aria-busy="loading">
    <div class="panel-heading">
      <div>
        <h2 id="report-scope-title">报告范围</h2>
        <p>按本活动已创建的检查汇总。已验证的检查已通过独立复核。</p>
      </div>
    </div>
    <p v-if="errorMessage" class="message message-error report-feedback" role="alert">{{ errorMessage }}</p>
    <p v-else-if="loading" class="empty-state" role="status">正在汇总检查结果…</p>
    <template v-else-if="report">
      <dl class="report-counts">
        <div v-for="entry in counts" :key="entry.key"><dt>{{ entry.label }}</dt><dd>{{ report.counts[entry.key] }}</dd></div>
      </dl>
      <p class="report-timestamp">
        {{ report.counts.templated }} 项关联模板 · {{ report.counts.evidence }} 条证据 · {{ report.counts.remediations }} 条整改 ·
        {{ report.counts.retests }} 条复测 · {{ report.counts.reviews }} 次复核
      </p>
      <p class="report-timestamp">
        生成于 <time :datetime="report.generatedAt">{{ formatDate(report.generatedAt) }}</time>。
      </p>
    </template>
  </section>
  <section v-if="report" class="panel report-results" aria-labelledby="report-ai-incident-title" :class="{'report-chapter-active':activeSection==='report-ai-incident-title'}">
    <div class="panel-heading">
      <div><h2 id="report-ai-incident-title">AI 事件处置与复测</h2><p>核对事件报告、整改复测与其关联的运行回执。</p></div>
      <a class="table-link" :href="relatedHref('governance-ops?kind=incident', report.scope.activityId, report.scope.activity?.assetId)">查看事件报告</a>
    </div>
    <p v-if="report.governanceReferences?.truncated" class="message">关联记录达到报告读取上限。完整事件列表见本活动的事件报告。</p>
    <p v-if="!aiIncidents.length && !aiIncidentChecks.length" class="empty-state">当前报告暂无关联的事件或运行回执。</p>
    <article v-for="incident in aiIncidents" :key="'incident-'+incident.id">
      <h3><a class="table-link" :href="relatedHref('governance-ops/'+incident.id+'?kind=incident', report.scope.activityId, report.scope.activity?.assetId)">事件报告 #{{ incident.id }} · {{ incident.title }}</a></h3>
      <p>{{ governanceStatuses[incident.status] || incident.status }} · 修订 v{{ incident.revision }}</p>
      <p v-if="!incident.checks?.length" class="table-secondary">尚未关联检查。</p>
      <ul v-else class="report-closure-links">
        <li v-for="check in incident.checks" :key="check.id">
          <a :href="relatedHref('checks/'+check.id, report.scope.activityId, report.scope.activity?.assetId)">关联检查 #{{ check.id }} · {{ check.code }}</a> · {{ checkStatusLabels[check.status] }}
        </li>
      </ul>
    </article>
    <article v-for="entry in aiIncidentChecks" :key="'check-'+entry.check.id">
      <h3><a class="table-link" :href="relatedHref('checks/'+entry.check.id, report.scope.activityId, report.scope.activity?.assetId)">检查 #{{ entry.check.id }} · {{ entry.check.requirement.code }}</a></h3>
      <p>{{ checkStatusLabels[entry.check.status] }} · {{ entry.evidence.filter(item=>item.kind==='remediation').length }} 条整改 · {{ entry.evidence.filter(item=>item.kind==='retest').length }} 条复测</p>
      <p v-if="latestDecision(entry.events)" class="table-secondary">{{ eventLabels[latestDecision(entry.events)!.action] }} · {{ latestDecision(entry.events)!.actor }} · {{ formatDate(latestDecision(entry.events)!.createdAt) }}</p>
      <ul class="report-closure-links">
        <li v-for="receipt in entry.aiRuntimeReceipts" :key="receipt.evidenceId">
          运行回执 #{{ receipt.id }} · {{ evidenceKindLabels[receipt.evidenceKind] }} · 证据 #{{ receipt.evidenceId }}
          <span class="table-secondary">{{ receiptStage[receipt.stage] || receipt.stage }} · {{ aiDecisionLabel({outcome:receipt.outcome}) }} · {{ receiptExecution[receipt.executionStatus] || receipt.executionStatus }}</span>
          <span v-if="receipt.stoppedGatewayTaskId" class="table-secondary">网关任务 {{ receipt.stoppedGatewayTaskId }} 已停止 · {{ formatDate(receipt.gatewayTaskStoppedAt || '', true) }}</span>
          <span v-if="receipt.gatewayCredentialId" class="table-secondary">网关凭据 #{{ receipt.gatewayCredentialId }} 已撤销 · {{ formatDate(receipt.gatewayCredentialRevokedAt || '', true) }}</span>
          <a v-if="receiptHref(receipt)" :href="receiptHref(receipt)">查看此应用版本的运行回执</a>
        </li>
      </ul>
    </article>
  </section>
  <section v-if="report?.operations" class="panel report-results" aria-labelledby="report-operations-title" :class="{'report-chapter-active':activeSection==='report-operations-title'}">
    <div class="panel-heading"><div><h2 id="report-operations-title">关联安全运营与处置回执</h2><p>{{report.operations.scope}}</p></div><span>{{formatDate(report.operations.capturedAt)}}</span></div>
    <article v-for="action in report.operations.controls" :key="action.id"><h3><a class="table-link" :href="relatedHref('operations/'+action.id, report.scope.activityId, report.scope.activity?.assetId)">处置 #{{action.id}}</a> · {{controlKindLabels[action.kind]}} · {{controlStatusLabels[action.status]||action.status}}</h3><p>检查 #{{action.checkId}} · 修订 v{{action.revision}} · 申请人 {{action.actor}} · 审批人 {{action.approvedBy||'尚未审批'}} · 到期 {{formatDate(action.expiresAt)}}</p><p>{{action.spec.service}} {{action.spec.method}} {{action.spec.route}}<span v-if="action.spec.database">{{action.spec.database}} / {{action.spec.schema}} / {{action.spec.table}} / {{action.spec.role}}</span></p><p>{{action.reason}}</p><p v-if="action.result">执行回执：{{controlResultLabel(action.result.code)}} · {{action.result.success?'来源报告成功':'来源报告失败'}} · {{formatDate(action.result.observedAt)}}</p><ul v-if="action.events?.length"><li v-for="(event,index) in action.events" :key="index">{{controlEventLabels[event.action]||event.action}} · {{event.actor}} · {{formatDate(event.createdAt)}} · {{event.note}}</li></ul></article>
    <div v-if="report.operations.securityEvents.length" class="table-scroll" role="region" tabindex="0" aria-label="报告采用的安全事件"><table class="data-table"><thead><tr><th scope="col">关联检查 / 来源</th><th scope="col">类别 / 规则</th><th scope="col">来源结果</th><th scope="col">来源窗口统计</th></tr></thead><tbody><tr v-for="event in report.operations.securityEvents" :key="event.id"><td><a class="table-link" :href="relatedHref('checks/'+event.checkId, report.scope.activityId, report.scope.activity?.assetId)">检查 #{{event.checkId}}</a> · {{event.source}}</td><td>{{securityEventCategoryLabels[event.category]||event.category}} · {{securityEventRuleLabel(event.rule)}} · {{operationsSeverityLabels[event.severity]||event.severity}}</td><td>{{securityEventOutcomeLabels[event.outcome]||event.outcome}} · {{formatDate(event.observedAt)}}</td><td>{{event.count}} 次 / {{event.windowSeconds}} 秒（来源统计口径）</td></tr></tbody></table></div>
  </section>

  <section v-if="reportChecks.some(entry=>entry.runtimeFinding?.detection)" class="panel report-results" aria-labelledby="report-runtime-facts-title" :class="{'report-chapter-active':activeSection==='report-runtime-facts-title'}">
    <div class="panel-heading"><div><h2 id="report-runtime-facts-title">运行时规则与实际观测依据</h2><p>策略版本、来源内统计窗口与可观察分母随本报告冻结；模式命中需结合独立核验。</p></div></div>
    <template v-for="entry in reportChecks" :key="'runtime-'+entry.check.id"><article v-if="entry.runtimeFinding?.detection"><h3>检查 #{{entry.check.id}} · {{runtimeRuleLabels[entry.runtimeFinding.rule]}}</h3><p>{{entry.runtimeFinding.service}} · {{entry.runtimeFinding.method}} {{entry.runtimeFinding.route}}</p><RuntimeDetectionFacts :detection="entry.runtimeFinding.detection"/></article></template>
  </section>

  <section v-if="report" class="panel report-results" aria-labelledby="report-results-title" :class="{'report-chapter-active':activeSection==='report-results-title'}">
    <div class="panel-heading">
      <div><h2 id="report-results-title">检查明细</h2><p>打开检查查看实际证据、整改和复测记录。</p></div>
    </div>
    <div v-if="report.checks.length" class="table-scroll" role="region" tabindex="0" aria-labelledby="report-results-title">
      <table class="data-table check-table report-table">
        <thead>
          <tr><th scope="col">检查与资产</th><th scope="col">状态</th><th scope="col">证据数</th><th scope="col">最近复核</th></tr>
        </thead>
        <tbody>
          <tr v-for="entry in reportChecks" :key="entry.check.id">
            <th scope="row">
              <a class="table-link" :href="relatedHref('checks/' + entry.check.id, report.scope.activityId, report.scope.activity?.assetId)">{{ entry.check.template?.item.title || entry.check.requirement.title }}</a>
              <span class="table-secondary">{{ entry.check.requirement.code }} · {{ entry.check.assetName }}</span>
              <span v-if="entry.check.template" class="table-secondary">{{ entry.check.template.title }} · 版本 {{ entry.check.template.version }}</span>
            </th>
            <td>
              <span class="badge status" :class="'status-' + entry.check.status">{{ checkStatusLabels[entry.check.status] }}</span>
              <template v-if="entry.evaluation?.assessment">
                <span class="table-secondary">自动检查 · {{ postgresAssessmentLabels[entry.evaluation.assessment] }}</span>
                <span v-if="entry.evaluation.assessmentReasons?.length" class="table-secondary">
                  {{ postgresAssessmentReasons(entry.evaluation.assessmentReasons) }}
                </span>
              </template>
            </td>
            <td>
              {{ entry.evidence.length }}
              <template v-if="entry.postgresEvidence">
                <span class="table-secondary">PostgreSQL 自动采集</span>
                <span class="table-secondary">{{ entry.postgresEvidence.columnCount }} 个字段 · {{ entry.postgresEvidence.sensitiveCandidateCount }} 个疑似敏感</span>
                <span class="table-secondary">{{ postgresPublicSelect(entry.postgresEvidence.publicSelect, entry.postgresEvidence.publicSelectColumnCount) }}</span>
              </template>
              <span v-if="entry.classification?.revision" class="table-secondary">
                {{ entry.classification.origin === 'automatic' ? '自动识别' : '人工确认' }} · 分类版本 {{ entry.classification.revision }}
              </span>
              <details v-if="entry.automaticSnapshot" class="report-classification-snapshot">
                <summary class="table-link">查看自动判定快照</summary>
                <ClassificationEvaluation :automatic="entry.automaticSnapshot" compact />
              </details>
            </td>
            <td>
              <template v-if="latestDecision(entry.events)">
                {{ eventLabels[latestDecision(entry.events)!.action] }}
                <span class="table-secondary">{{ latestDecision(entry.events)!.actor }}</span>
              </template>
              <template v-else>暂无复核结果</template>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <div v-else class="empty-state"><strong>此范围暂无检查</strong><p>新建与本活动关联的检查后，可在此核对检查记录及后续操作。</p></div>
  </section>    <footer class="report-print-footer">赤翎 / SCARLET PLUME · 采用来源、版本、证据与独立复核分别列示</footer>
    </article>
    <aside class="report-actions-rail">
      <section class="panel report-adoption-inspector">
        <div class="panel-heading"><h2>报告采用范围</h2></div>
        <dl class="report-context">
          <div><dt>工作区</dt><dd>{{ workspace.name }}</dd></div>
          <div><dt>处理活动</dt><dd>{{ report ? report.scope.activityName || '活动 #'+report.scope.activityId : loading ? '正在读取' : '未取得记录' }}</dd></div>
          <div v-if="report"><dt>活动编号</dt><dd>#{{ report.scope.activityId }}</dd></div>
          <div v-if="report?.scope.activity?.assetId"><dt>关联资产</dt><dd>#{{ report.scope.activity.assetId }}</dd></div>
          <div v-if="report"><dt>生成时间</dt><dd>{{ formatDate(report.generatedAt) }}</dd></div>
        </dl>
      </section>
      <section class="panel">
        <div class="panel-heading"><h2>报告操作</h2></div>
        <div class="report-export-actions">
          <button type="button" class="button button-secondary" :disabled="!report || loading" @click="printReport">打印报告</button>
        </div>
      </section>
    </aside>
  </div>
</template>

<style scoped>
.report-classification-snapshot { min-width: 0; }
.report-classification-snapshot > summary { min-height: 2.5rem; padding-block: .5rem; cursor: pointer; }
.report-classification-snapshot[open] { min-width: min(37rem, 100%); }
.report-closure-links { display: grid; gap: 6px; margin-block: 10px 0; padding-inline-start: 1.25rem; overflow-wrap: anywhere; }
.report-closure-links a { color: var(--accent); }

.report-workbench{display:grid;grid-template-columns:170px minmax(0,1fr) 260px;gap:16px;align-items:start}.report-contents{display:grid;padding:16px 0;position:sticky;top:16px;gap:4px}.report-contents>strong{padding:0 16px 12px;font-size:13px}.report-contents button{border:0;background:none;color:var(--accent);padding:12px 16px;text-align:left;font-size:12px;border-left:2px solid transparent}.report-contents button:hover,.report-contents button:focus-visible{background:var(--accent-soft);border-left-color:var(--accent)}.report-document{min-width:0;background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:26px}.report-document-header{padding-bottom:20px;border-bottom:1px solid var(--line);margin-bottom:12px}.report-document-header h2{font-size:22px}.report-document-header p{font-size:12px;color:var(--secondary);margin-top:10px}.report-document>.panel{border:0;border-radius:0;margin:0 0 20px!important;box-shadow:none;background:transparent;overflow:visible}.report-document .panel-heading{padding:18px 0 12px!important;min-height:0;border-bottom:1px solid var(--line)}.report-document .panel-heading h2{font-size:16px}.report-document .panel-heading p{font-size:12px}.report-document .report-results article{border:1px solid var(--line);border-radius:8px;padding:14px;margin:13px 0;font-size:12px}.report-document .report-results article h3{font-size:12px}.report-document .report-results>p,.report-document .report-results>ul{font-size:12px;padding:10px 0}.report-document .table-scroll{max-width:100%;min-width:0}.report-document .data-table{min-width:0!important;font-size:12px!important}.report-document .data-table :is(th,td){padding:11px 10px!important;overflow-wrap:anywhere}.report-document .report-counts{gap:12px;padding:14px 0}.report-document .report-counts dd{font-size:22px}.report-document .filter-bar{padding:12px 0!important;border-bottom:1px solid var(--line);background:transparent;flex-wrap:wrap}.report-document .filter-bar select{max-width:100%;min-width:0}.report-context{margin:0;padding:8px 18px;font-size:12px}.report-context>div{display:grid;grid-template-columns:90px minmax(0,1fr);gap:10px;border-bottom:1px solid var(--line);padding:11px 0}.report-context dt{color:var(--secondary)}.report-context dd{margin:0;overflow-wrap:anywhere}.report-actions-rail{position:sticky;top:16px;display:grid;gap:16px}.report-export-actions{padding:18px;display:grid;gap:12px}.report-export-actions .button{width:100%}.report-scope-note{font-size:12px;color:var(--secondary);background:var(--surface-subtle);border:1px solid var(--line);border-radius:6px;padding:12px;margin:15px}.report-print-brand,.report-print-footer{display:none}.report-document [id]{scroll-margin-top:20px}@media(max-width:1320px){.report-workbench{grid-template-columns:145px minmax(0,1fr) 225px;gap:14px}.report-document{padding:20px}.report-contents button{padding:11px 12px}}
@media print{@page{size:A4;margin:19mm 12mm 18mm}.report-contents,.report-actions-rail,.page-header,.back-link,.report-document .filter-bar,.report-workbench .button{display:none!important}:global(.app-shell){display:block!important}:global(.app-shell .sidebar),:global(.topbar),:global(.skip-link){display:none!important}:global(.main-content){padding:0!important;width:auto!important;max-width:none!important}:global(body){background:white!important;color:#15233d!important}.report-workbench{display:block}.report-document{border:0;padding:0;border-radius:0}.report-document .table-scroll{overflow:visible}.report-document .data-table{font-size:9pt!important}.report-document .data-table :is(td,th){padding:7px 6px!important}.report-document .panel,.report-document article{break-inside:auto}.report-document article,.report-document tr{break-inside:avoid}.report-print-brand{display:block;margin-bottom:24px}.report-print-brand :deep(.brand){color:#15233d!important}.report-print-brand :deep(.brand small){color:#15233d!important}.report-print-footer{display:block;border-top:1px solid #dce5f0;padding-top:12px;font-size:9px;color:#64748d}.report-document .report-classification-snapshot[open]{min-width:0}.report-document .report-counts{display:flex;flex-wrap:wrap}.report-document .report-counts>div{flex:1;min-width:70px}thead{display:table-header-group}}
</style>

<style scoped>.report-workbench{grid-template-columns:215px minmax(0,1fr) 290px;gap:16px}.report-contents{padding:16px 10px;gap:7px}.report-contents>strong{display:flex;align-items:center;gap:10px;padding:0 6px 15px;font-size:17px;border-bottom:1px solid var(--line)}.report-contents button{display:flex;align-items:flex-start;gap:10px;border:1px solid transparent;border-bottom-color:var(--line);border-radius:5px;padding:14px 8px;color:var(--ink);font-size:13px;line-height:1.7}.report-contents button.active{background:var(--primary);border-color:var(--primary);color:var(--primary-ink);font-weight:700}.report-contents button.active .icon{color:currentColor}.report-contents .icon{flex:none;color:var(--accent);width:20px;height:20px}.report-document{padding:22px;border-radius:4px;box-shadow:0 8px 22px rgb(0 0 0 / 12%);min-height:560px}.report-document-header{margin-bottom:10px;padding-bottom:18px}.report-document-header h2{font-size:24px;line-height:1.5}.report-document-header .report-print-brand{display:block;margin-bottom:14px}.report-document-header .report-print-brand :deep(.brand){color:var(--ink)}.report-document-header .report-print-brand :deep(.brand small){color:var(--secondary)}.report-document-header .report-print-brand :deep(.brand img){width:32px;height:32px}.report-document>.panel:not(.report-chapter-active){display:none}.report-document>.report-chapter-active{display:block;min-height:330px}.report-document .report-counts{display:flex;flex-wrap:wrap;gap:0;border:1px solid var(--line);border-radius:6px;overflow:hidden;padding:0;margin:18px 0}.report-document .report-counts>div{flex:1;min-width:95px;padding:12px 10px;background:var(--surface-subtle);border-right:1px solid var(--line)}.report-document .report-counts dt{font-size:12px}.report-document .report-counts dd{font-size:23px;margin-top:7px}.report-adoption-inspector .panel-heading h2{display:flex;align-items:center;gap:10px;font-size:18px}.report-adoption-kind{display:flex;border-radius:6px;overflow:hidden;margin:16px 15px 5px;background:var(--surface-subtle);font-size:12px;text-align:center}.report-adoption-kind>*{flex:1;padding:9px 5px}.report-adoption-kind strong{background:var(--accent-soft);color:var(--accent)}.report-adoption-inspector .report-context{font-size:13px;padding:4px 16px}.report-adoption-inspector .report-context>div{grid-template-columns:75px minmax(0,1fr);gap:10px}.report-actions-rail{position:static}.report-export-actions{gap:9px;padding:16px}.report-document .panel-heading h2{font-size:19px}@media(max-width:1350px){.report-workbench{grid-template-columns:175px minmax(0,1fr) 250px;gap:13px}.report-document{padding:18px}.report-document-header h2{font-size:21px}}@media(max-width:1050px){.report-workbench{grid-template-columns:175px minmax(0,1fr)}.report-actions-rail{grid-column:1/-1;grid-template-columns:repeat(2,minmax(0,1fr));display:grid}.report-adoption-inspector{grid-row:span 2}}@media(max-width:720px){.report-workbench{grid-template-columns:1fr}.report-contents{position:static;display:flex;flex-wrap:wrap}.report-contents>strong{display:none}.report-contents button{flex:1 1 145px;min-width:0;min-height:44px;align-items:center}.report-actions-rail{grid-template-columns:1fr}.report-adoption-inspector{grid-row:auto}}@media print{.report-document>.panel:not(.report-chapter-active){display:block!important}.report-document>.report-chapter-active{min-height:0}.report-document{min-height:0;box-shadow:none}}
</style>

<style scoped>
@media screen {
  .report-document .report-document-header h2,
  .report-document .panel-heading h2 { font-size: var(--type-section-title); }
  .report-document .panel-heading p { font-size: var(--type-meta); }
  .report-document .report-results article h3 { font-size: var(--type-card-title); }
}
@media print {
  .report-workbench {
    color-scheme: light;
    --paper: #fff;
    --surface: #fff;
    --surface-subtle: #f3f6fa;
    --ink: #15233d;
    --secondary: #43566e;
    --muted: #43566e;
    --line: #cdd7e3;
    --input-line: #cdd7e3;
    --accent: #1758a2;
    --accent-soft: #edf4fc;
    --success: #176144;
    --success-soft: #e9f7ef;
    --warning: #80500d;
    --warning-soft: #fff2da;
    --danger: #962d25;
    --danger-soft: #feeeeb;
    --state-good: var(--success);
    --state-good-bg: var(--success-soft);
    --state-warn: var(--warning);
    --state-warn-bg: var(--warning-soft);
    --state-bad: var(--danger);
    --state-bad-bg: var(--danger-soft);
    --state-info: var(--accent);
    --state-info-bg: var(--accent-soft);
    color: var(--ink);
    background: var(--paper);
  }
}
</style>
