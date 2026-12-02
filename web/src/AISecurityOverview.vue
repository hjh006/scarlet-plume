<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { ApiError, describeError, formatDate, request, workspacePath } from './api'
import OverviewTrend from './OverviewTrend.vue'

interface SecuritySnapshot {
  generatedAt: string
  windowDays: number
  timezone: string
  counts: {
    checks: number
    verifiedChecks: number
    pendingClassification: number
    openRuntimeFindings: number
    pendingApprovals: number
    appliedControls: number
    overdueRisks: number
    aiApplications: number
    aiModels: number
    aiTools: number
    aiDocuments: number
    publishedRevision: number
    activeRuntimeSources: number
    endpointReports: number
    freshEndpointReports?: number
    allowed: number
    denied: number
    otherDecisions: number
    events: number
  }
  aiCoverage?: {
    windowDays: number
    publishedApps: number
    authorizedApps: number
    reportingApps: number
    executionApps: number
    outputHeldApps: number
  }
  trend: { day: string; allowed: number; denied: number; otherDecisions: number; events: number }[]
}

const props = defineProps<{ workspaceSlug: string }>()
const emit = defineEmits<{ sessionExpired: [] }>()
const periods = [7, 30] as const
const days = ref<(typeof periods)[number]>(7)
const result = ref<SecuritySnapshot>()
const pending = ref(false)
const error = ref('')
let controller: AbortController | undefined

const counts = computed(() => result.value?.counts)
const coverage = computed(() => result.value?.aiCoverage)
const totalDecisions = computed(() => counts.value ? counts.value.allowed + counts.value.denied + counts.value.otherDecisions : 0)
const runtimeTrend = computed(() => result.value?.trend.map(({ day, allowed, denied, otherDecisions }) => ({ day, primary: allowed, secondary: denied, remaining: otherDecisions })) ?? [])
const eventTrend = computed(() => result.value?.trend.map(({ day, events }) => ({ day, primary: events })) ?? [])
const rangeLabel = computed(() => {
  const first = result.value?.trend[0]?.day
  const last = result.value?.trend.at(-1)?.day
  return first && last ? `${first} 至 ${last} · ${result.value?.timezone}` : ''
})
const verifiedShare = computed(() => counts.value?.checks ? counts.value.verifiedChecks / counts.value.checks * 100 : 0)
const formatNumber = new Intl.NumberFormat('zh-CN')

const workItems = [
  { field: 'openRuntimeFindings', label: '待处置 API 运行发现', path: 'api-security/runtime' },
  { field: 'pendingApprovals', label: '待审批处置动作', path: 'operations?tab=controls' },
  { field: 'overdueRisks', label: '逾期运行风险', path: 'api-security/runtime' },
  { field: 'pendingClassification', label: '待确认分类', path: 'classification' },
] as const
const assets = [
  { field: 'aiApplications', label: '应用', path: 'ai-security/inventory' },
  { field: 'aiModels', label: '模型', path: 'ai-security/inventory?section=models' },
  { field: 'aiTools', label: '工具与 MCP', path: 'ai-security/inventory?section=tools' },
  { field: 'aiDocuments', label: '知识资料', path: 'ai-security?section=documents' },
] as const

const evidence = 'ai-security?tab=evidence&evidenceScope=workspace'
const events = 'operations?tab=events'
const coverageMetrics = [
  { field: 'authorizedApps', label: '已有授权来源', path: 'ai-security?tab=deploy' },
  { field: 'reportingApps', label: '收到近期上报', path: 'ai-security/inventory' },
  { field: 'executionApps', label: '有执行结果回执', path: evidence },
  { field: 'outputHeldApps', label: '有输出拦截回执', path: evidence },
] as const
function workspaceHref(page: string) {
  const [path, query] = page.split('?')
  const scope = new URLSearchParams(query)
  scope.set('assetId', '')
  scope.set('activityId', '')
  return `#/${encodeURIComponent(props.workspaceSlug)}/${path}?${scope}`
}

async function load() {
  controller?.abort()
  const current = new AbortController()
  controller = current
  const requestedDays = days.value
  if (result.value?.windowDays !== requestedDays) result.value = undefined
  error.value = ''
  pending.value = true
  try {
    const data = await request<SecuritySnapshot>(`${workspacePath(props.workspaceSlug)}/security-overview?days=${requestedDays}`, { signal: current.signal })
    if (!current.signal.aborted) result.value = data
  } catch (cause) {
    if (current.signal.aborted) return
    if (cause instanceof ApiError && cause.status === 401) emit('sessionExpired')
    error.value = cause instanceof DOMException && cause.name === 'TimeoutError'
      ? '读取安全统计超时，请刷新后重试。'
      : describeError(cause)
  } finally {
    if (!current.signal.aborted) pending.value = false
  }
}

watch(days, load, { immediate: true })
onBeforeUnmount(() => controller?.abort())
</script>

<template>
  <section class="security-posture" aria-labelledby="security-posture-title">
    <header class="posture-heading">
      <div>
        <h2 id="security-posture-title">安全现状</h2>
        <p>当前工作区 · 已上报的运行与事件，以及当前治理记录</p>
      </div>
      <div class="posture-actions">
        <div role="group" aria-label="统计周期" class="posture-period">
          <button v-for="period in periods" :key="period" type="button" :aria-pressed="period === days" @click="days = period">近 {{ period }} 天</button>
        </div>
        <button class="button button-secondary posture-refresh" type="button" :disabled="pending" @click="load">刷新</button>
      </div>
    </header>

    <div class="posture-meta" role="status">
      <span v-if="pending">正在读取安全统计…</span>
      <template v-else-if="result">
        <span>{{ rangeLabel }}</span>
        <span>{{ error ? '上次成功更新' : '数据更新于' }} <time :datetime="result.generatedAt">{{ formatDate(result.generatedAt, true) }}</time></span>
      </template>
    </div>
    <p v-if="error" class="message message-error posture-error" role="alert">安全统计加载失败。{{ error }}</p>

    <template v-if="counts && result">
      <div class="posture-kpis">
        <a class="posture-kpi" :href="workspaceHref(evidence)">
          <span>AI 运行决策</span>
          <strong>{{ formatNumber.format(totalDecisions) }}</strong>
          <small>统计期内 · 去重</small>
        </a>
        <a class="posture-kpi posture-kpi-denied" :href="workspaceHref(evidence)">
          <span>拒绝决策</span>
          <strong>{{ formatNumber.format(counts.denied) }}</strong>
          <small>统计期内 · 去重</small>
        </a>
        <a class="posture-kpi posture-kpi-event" :href="workspaceHref(events)">
          <span>安全事件</span>
          <strong>{{ formatNumber.format(counts.events) }}</strong>
          <small>统计期内 · 已上报</small>
        </a>
        <a class="posture-kpi posture-kpi-assets" :href="workspaceHref('ai-security/inventory')">
          <span>已登记 AI 应用</span>
          <strong>{{ formatNumber.format(counts.aiApplications) }}</strong>
          <small>当前 · AI 安全目录</small>
        </a>
      </div>

      <section v-if="coverage" class="posture-panel posture-coverage" aria-labelledby="posture-app-coverage-title">
        <header class="panel-heading">
          <div>
            <h3 id="posture-app-coverage-title">AI 应用运行覆盖</h3>
            <p v-if="coverage.publishedApps">范围为已发布且启用的 {{ formatNumber.format(coverage.publishedApps) }} 个应用。上报与回执按平台近 {{ coverage.windowDays }} 天的接收时间统计。</p>
            <p v-else>暂无已发布且启用的应用。发布后可核对接入、上报与执行结果。</p>
          </div>
          <a :href="workspaceHref('ai-security/inventory')">核对应用 <span aria-hidden="true">↗</span></a>
        </header>
        <ul v-if="coverage.publishedApps" class="coverage-metrics">
          <li v-for="metric in coverageMetrics" :key="metric.field">
            <a :href="workspaceHref(metric.path)">
              <span>{{ metric.label }}</span>
              <strong>{{ formatNumber.format(coverage[metric.field]) }} / {{ formatNumber.format(coverage.publishedApps) }}</strong>
              <span class="coverage-track" aria-hidden="true"><i :style="{ width: `${coverage[metric.field] / coverage.publishedApps * 100}%` }"></i></span>
            </a>
          </li>
        </ul>
        <p v-if="coverage.publishedApps" class="coverage-note">一次回执仅覆盖该次执行。各项可能重叠，未上报的流量覆盖仍待核对。</p>
      </section>

      <div class="posture-trends">
        <section class="posture-panel" aria-labelledby="runtime-trend-title">
          <header class="panel-heading">
            <div>
              <h3 id="runtime-trend-title">AI 运行决策趋势</h3>
              <p>按决策回执接收日统计，同次尝试去重</p>
            </div>
            <a :href="workspaceHref(evidence)">查看回执 <span aria-hidden="true">↗</span></a>
          </header>
          <div class="plot-legend">
            <span><i class="allow-swatch"></i>放行 <b>{{ formatNumber.format(counts.allowed) }}</b></span>
            <span><i class="deny-swatch"></i>拒绝 <b>{{ formatNumber.format(counts.denied) }}</b></span>
            <span title="包括需审批及无法归入放行或拒绝的决策"><i class="other-swatch"></i>其他 <b>{{ formatNumber.format(counts.otherDecisions) }}</b></span>
          </div>
          <OverviewTrend :values="runtimeTrend" empty="所选周期内暂无已上报的决策" />
        </section>

        <section class="posture-panel" aria-labelledby="event-trend-title">
          <header class="panel-heading">
            <div>
              <h3 id="event-trend-title">安全事件趋势</h3>
              <p>按事件入库日统计</p>
            </div>
            <a :href="workspaceHref(events)">查看事件 <span aria-hidden="true">↗</span></a>
          </header>
          <div class="plot-legend">
            <span><i class="event-swatch"></i>已上报 <b>{{ formatNumber.format(counts.events) }}</b></span>
          </div>
          <OverviewTrend :values="eventTrend" empty="所选周期内暂无已上报的事件" events />
        </section>
      </div>

      <details class="posture-daily">
        <summary>查看每日统计</summary>
        <div class="table-scroll" role="region" aria-label="每日安全统计表" tabindex="0">
          <table :aria-label="`每日安全统计 · ${rangeLabel}`">
          <thead><tr><th scope="col">日期</th><th scope="col" class="table-number">放行</th><th scope="col" class="table-number">拒绝</th><th scope="col" class="table-number">其他</th><th scope="col" class="table-number">事件</th></tr></thead>
          <tbody>
            <tr v-for="row in result.trend" :key="row.day">
              <th scope="row"><time :datetime="row.day">{{ row.day }}</time></th>
              <td class="table-number">{{ formatNumber.format(row.allowed) }}</td>
              <td class="table-number">{{ formatNumber.format(row.denied) }}</td>
              <td class="table-number">{{ formatNumber.format(row.otherDecisions) }}</td>
              <td class="table-number">{{ formatNumber.format(row.events) }}</td>
            </tr>
          </tbody>
          </table>
        </div>
      </details>

      <div class="posture-summary">
        <section class="posture-panel" aria-labelledby="posture-work-title">
          <header class="panel-heading">
            <div>
              <h3 id="posture-work-title">当前待处理</h3>
              <p>当前存量 · 各项独立统计</p>
            </div>
          </header>
          <ul class="posture-worklist">
            <li v-for="item in workItems" :key="item.field">
              <a :href="workspaceHref(item.path)"><span>{{ item.label }}</span><strong :class="{ 'work-attention': counts[item.field] > 0 }">{{ formatNumber.format(counts[item.field]) }}</strong></a>
            </li>
          </ul>
          <a class="check-progress" :href="workspaceHref('checks')">
            <span>检查已核验</span>
            <strong>{{ formatNumber.format(counts.verifiedChecks) }} / {{ formatNumber.format(counts.checks) }}</strong>
            <span class="check-track" aria-hidden="true"><i :style="{ width: `${verifiedShare}%` }"></i></span>
          </a>
          <div class="coverage-links">
            <a :href="workspaceHref('operations?tab=controls')">已应用处置 <strong>{{ formatNumber.format(counts.appliedControls) }}</strong></a>
          </div>
        </section>

        <section class="posture-panel" aria-labelledby="posture-assets-title">
          <header class="panel-heading">
            <div>
              <h3 id="posture-assets-title">已登记的 AI 资产</h3>
              <p>当前安全目录与已接入来源</p>
            </div>
            <a :href="workspaceHref('ai-security/inventory')">查看资产 <span aria-hidden="true">↗</span></a>
          </header>
          <ul class="posture-assets">
            <li v-for="item in assets" :key="item.field">
              <a :href="workspaceHref(item.path)"><span>{{ item.label }}</span><strong>{{ formatNumber.format(counts[item.field]) }}</strong></a>
            </li>
          </ul>
          <div class="coverage-links">
            <a :href="workspaceHref('ai-security?tab=deploy')">发布目录版本 <strong>{{ counts.publishedRevision ? `v${counts.publishedRevision}` : '未发布' }}</strong></a>
            <a :href="workspaceHref('ai-security?tab=deploy')">启用的回执来源 <strong>{{ formatNumber.format(counts.activeRuntimeSources) }}</strong></a>
            <a v-if="counts.freshEndpointReports !== undefined" :href="workspaceHref('ai-security/inventory?tab=endpoints')">近 24 小时有效端侧报告 <strong>{{ formatNumber.format(counts.freshEndpointReports) }}</strong></a>
            <a v-else :href="workspaceHref('ai-security/inventory?tab=endpoints')">近 30 天端侧报告 <strong>{{ formatNumber.format(counts.endpointReports) }}</strong></a>
          </div>
        </section>
      </div>
    </template>
  </section>
</template>

<style scoped>
.security-posture {
  --posture-allow: var(--nav-marker);
  --posture-deny: var(--coral);
  --posture-deny-pattern: color-mix(in srgb, var(--coral) 72%, var(--surface));
  --posture-events: var(--teal);
  --posture-other: var(--violet);
  display: grid;
  gap: 12px;
  min-width: 0;
}
.posture-heading, .panel-heading {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px 16px;
}
.posture-heading { align-items: center; flex-wrap: wrap; }
.posture-heading h2, .panel-heading h3, .posture-heading p, .panel-heading p { margin: 0; }
.posture-heading h2 { font-size: var(--type-section-title); line-height: 1.3; }
.posture-heading p, .panel-heading p { color: var(--secondary); font-size: var(--type-meta); margin-top: 3px; }
.posture-actions { display: flex; gap: 8px; flex-wrap: wrap; }
.posture-period {
  display: flex;
  gap: 2px;
  padding: 3px;
  border: 1px solid var(--line);
  border-radius: 9px;
  background: var(--surface);
}
.posture-period button {
  border: 0;
  border-radius: 5px;
  min-height: 36px;
  padding: 5px 9px;
  color: var(--secondary);
  background: transparent;
  font: inherit;
  font-size: var(--type-meta);
  font-weight: 650;
  white-space: nowrap;
  cursor: pointer;
}
.posture-period button:hover, .posture-period [aria-pressed="true"] {
  color: var(--accent);
  background: var(--accent-soft);
}
.posture-period [aria-pressed="true"] { box-shadow: inset 0 -2px var(--posture-allow); }
.posture-refresh { min-height: 44px; padding-inline: 13px; font-size: var(--type-meta); }
.posture-meta {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 3px 14px;
  color: var(--secondary);
  font-size: var(--type-caption);
}
.posture-meta:empty { display: none; }
.posture-error { margin: 0; }
.posture-kpis {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
}
.posture-kpi {
  --metric-accent: var(--posture-allow);
  display: grid;
  align-content: start;
  gap: 5px;
  min-width: 0;
  padding: 12px var(--card-inline);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  border-block-start: 2px solid var(--metric-accent);
  color: var(--ink);
  background: linear-gradient(155deg, color-mix(in srgb, var(--metric-accent) 8%, var(--surface)), var(--surface) 72%);
  text-decoration: none;
  line-height: 1.45;
  box-shadow: var(--card-shadow);
  transition: border-color 140ms;
}
.posture-kpi:hover { border-color: var(--metric-accent); }
.posture-kpi-denied { --metric-accent: var(--posture-deny); }
.posture-kpi-event { --metric-accent: var(--posture-events); }
.posture-kpi-assets { --metric-accent: var(--violet); }
.posture-kpi span { font-size: var(--type-meta); font-weight: 650; }
.posture-kpi strong {
  font-size: var(--type-metric);
  line-height: 1.2;
  letter-spacing: -.02em;
  font-variant-numeric: tabular-nums;
  overflow-wrap: anywhere;
}
.posture-kpi small { color: var(--secondary); font-size: var(--type-caption); }
.posture-trends, .posture-summary { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.posture-trends { grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr); }
.posture-panel { min-width: 0; padding: var(--card-block) var(--card-inline); border: 1px solid var(--card-border); border-radius: var(--radius); background: var(--surface); box-shadow: var(--card-shadow); }
.security-posture .posture-panel > .panel-heading { min-height: 0; padding: 0 0 10px; }
.panel-heading h3 { color: var(--ink); font-size: var(--type-card-title); }
.panel-heading a { flex: 0 0 auto; color: var(--accent); font-size: var(--type-caption); text-underline-offset: 3px; }
.coverage-metrics {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
  margin: 0;
  padding: 0;
  list-style: none;
}
.coverage-metrics a {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: baseline;
  gap: 5px 9px;
  padding: 8px 10px;
  border: 1px solid var(--line);
  border-radius: 7px;
  color: var(--secondary);
  background: var(--surface-subtle);
  font-size: var(--type-caption);
  text-decoration: none;
}
.coverage-metrics a:hover { border-color: var(--control-hover); color: var(--accent); }
.coverage-metrics strong { color: var(--ink); font-variant-numeric: tabular-nums; white-space: nowrap; }
.coverage-track { grid-column: 1 / -1; background: var(--line); height: 4px; border-radius: 4px; overflow: hidden; }
.coverage-track i { display: block; height: 100%; background: var(--posture-allow); }
.coverage-note { margin: 8px 0 0; color: var(--secondary); font-size: var(--type-caption); }
.plot-legend { display: flex; flex-wrap: wrap; align-items: center; gap: 3px 16px; padding-top: 11px; color: var(--secondary); font-size: var(--type-caption); }
.plot-legend span { display: inline-flex; align-items: center; gap: 5px; }
.plot-legend i { width: 9px; height: 9px; border-radius: 2px; }
.plot-legend b { color: var(--ink); font-variant-numeric: tabular-nums; }
.allow-swatch { background: var(--posture-allow); }
.deny-swatch { background: repeating-linear-gradient(-45deg, var(--posture-deny), var(--posture-deny) 3px, var(--posture-deny-pattern) 3px, var(--posture-deny-pattern) 5px); }
.event-swatch { background: var(--posture-events); }
.other-swatch { background: var(--posture-other); }
.posture-daily { min-width: 0; padding: 0 12px; border: 1px solid var(--line); border-radius: 8px; background: var(--surface); }
.posture-daily summary { min-height: 40px; padding: 8px 0; color: var(--accent); cursor: pointer; font-weight: 650; }
.posture-daily table { width: 100%; min-width: 340px; margin: 0 0 8px; border-collapse: collapse; font-size: var(--type-caption); font-variant-numeric: tabular-nums; }
.posture-daily :is(th, td) { padding: 5px 6px; text-align: start; border-top: 1px solid var(--line); overflow-wrap: anywhere; }
.posture-daily tbody th { font-weight: normal; }
.posture-daily time { white-space: nowrap; }
.posture-worklist, .posture-assets { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 7px; list-style: none; padding: 0; margin: 11px 0; }
.posture-worklist a, .posture-assets a, .coverage-links a, .check-progress { min-width: 0; color: var(--ink); text-decoration: none; }
.posture-worklist a, .posture-assets a {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 5px;
  min-height: 39px;
  padding: 7px 8px;
  border: 1px solid var(--line);
  border-radius: 7px;
  color: var(--secondary);
  background: color-mix(in srgb, var(--surface-subtle) 62%, var(--surface));
  font-size: var(--type-caption);
}
.posture-worklist strong, .posture-assets strong, .coverage-links strong, .check-progress strong { color: var(--ink); font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.posture-worklist strong.work-attention { color: var(--warning); }
.posture-worklist a:hover, .posture-assets a:hover { border-color: var(--masthead-edge); color: var(--accent); }
.coverage-links a:hover, .check-progress:hover { color: var(--accent); text-decoration: underline; text-underline-offset: 3px; }
.coverage-links { display: flex; flex-wrap: wrap; gap: 5px 15px; padding-top: 8px; border-top: 1px solid var(--line); }
.coverage-links a { display: inline-flex; align-items: center; min-height: 31px; gap: 5px; font-size: var(--type-caption); color: var(--secondary); }
.check-progress + .coverage-links { margin-top: 8px; }
.check-progress { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: 4px 10px; min-height: 40px; font-size: var(--type-caption); color: var(--secondary); }
.check-track { display: block; grid-column: 1 / -1; height: 5px; overflow: hidden; border-radius: 5px; background: var(--surface-subtle); }
.check-track i { display: block; height: 100%; border-radius: inherit; background: var(--posture-allow); }
@container (max-width: 650px) {
  .posture-kpis, .coverage-metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .posture-trends, .posture-summary { grid-template-columns: minmax(0, 1fr); }
}
@container (max-width: 300px) {
  .posture-worklist, .coverage-metrics { grid-template-columns: minmax(0, 1fr); }
}
</style>
