<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { ApiError, describeError, formatDate, request, workspacePath, type Workspace } from './api'
import Icon from './Icon.vue'
import AIArtifactProvenance from './AIArtifactProvenance.vue'
import { useScenarioContext, withAIWorkflow } from './scenario-context'

type ScanStatus = 'complete' | 'partial' | 'unavailable'
type Management = 'registered' | 'unmanaged' | 'unverified'
type ReviewStatus = 'approved' | 'risk' | 'exception'
interface EndpointReview {
  revision: number
  status: ReviewStatus
  reason: string
  owner: string
  reviewedAt: string
  exceptionUntil?: string
  staleReason?: 'marker_changed' | 'exception_expired'
}
interface ToolObservation { id: string; name?: string; management: Management; review?: EndpointReview }
interface SkillObservation {
  runtime: string
  name: string
  markerDigest?: string
  change?: { previousDigest: string; changedAt: string }
  review?: EndpointReview
}
interface EndpointObservation {
  sourceId: number
  sourceName: string
  deviceRef: string
  os: string
  observedAt: string
  receivedAt: string
  sourceActive: boolean
  fresh: boolean
  processScan: ScanStatus
  skillScans: { runtime: string; status: ScanStatus }[]
  tools: ToolObservation[]
  skills: SkillObservation[]
}
interface EndpointInventory {
  items: EndpointObservation[]
  publishedCatalog: boolean
  canReview?: boolean
  hasMore: boolean
  limit: number
}

const props = defineProps<{ workspace: Workspace; view: 'tools' | 'skills' }>()
const emit = defineEmits<{ sessionExpired: [] }>()
const { href } = useScenarioContext(props.workspace.slug)
const toolsHref = href(withAIWorkflow('ai-security/inventory?tab=endpoints', 'security'))
const skillsHref = href(withAIWorkflow('ai-security/inventory?tab=endpoints&section=skills', 'security'))
const sourcesHref = href(withAIWorkflow('operations?tab=sources', 'security'))
const inventoryPath = workspacePath(props.workspace.slug) + '/ai-security/endpoint-inventory'
const isSkills = computed(() => props.view === 'skills')
const macApp = ref(false)
const macInstaller = ref(false)
const controller = new AbortController()
const data = ref<EndpointInventory>()
const loading = ref(true)
const error = ref('')
const management = ref<Management | ''>('')
const runtime = ref('')
const reviewFilter = ref<'' | 'pending' | ReviewStatus | 'changed' | 'changes_pending'>('')
const reviewForm = ref<HTMLFormElement>()
const reviewDraft = ref<{
  item: EndpointObservation
  kind: 'tool' | 'skill'
  key: string
  label: string
  markerDigest?: string
  expectedRevision: number
  status: ReviewStatus
  reason: string
  expiry: string
}>()
const savingReview = ref(false)
const reviewError = ref('')
const reviewNotice = ref('')
const query = ref('')
const includeHistory = ref(false)
const skillPageSize = 24
const skillLimit = ref(skillPageSize)
const endpointDownloads = [
  { platform: 'Windows', target: 'windows', suffix: '.exe', builds: [['amd64', 'x64'], ['arm64', 'ARM64']] },
  { platform: 'macOS', target: 'darwin', suffix: '.tar.gz', builds: [['arm64', 'Apple 芯片'], ['amd64', 'Intel']] },
  { platform: 'Linux', target: 'linux', suffix: '.tar.gz', builds: [['amd64', 'x64'], ['arm64', 'ARM64']] },
]
const managementLabels: Record<Management, string> = {
  registered: '目录已登记', unmanaged: '未纳管线索', unverified: '待核对目录',
}
const managementStyles: Record<Management, string> = {
  registered: 'status-verified', unmanaged: 'status-needs_work', unverified: 'status-draft',
}
const reviewLabels: Record<ReviewStatus, string> = { approved: '已批准', risk: '存在风险', exception: '临时例外' }
const reviewStyles: Record<ReviewStatus, string> = { approved: 'status-verified', risk: 'status-critical', exception: 'status-needs_work' }
const scanLabels: Record<ScanStatus, string> = { complete: '完成', partial: '部分完成', unavailable: '无法采集' }
const runtimes: Record<string, string> = {
  agents: '共享 Skills', codex: 'Codex', claude: 'Claude Code', cursor: 'Cursor', gemini: 'Gemini CLI', opencode: 'OpenCode',
}
const osLabels: Record<string, string> = { darwin: 'macOS', linux: 'Linux', windows: 'Windows', other: '其他系统' }
const items = computed(() => data.value?.items ?? [])
const current = computed(() => items.value.filter(item => item.sourceActive && item.fresh))
const considered = computed(() => includeHistory.value ? items.value : current.value)
const search = computed(() => query.value.trim().toLowerCase())
const hasFilter = computed(() => Boolean(search.value || reviewFilter.value || (isSkills.value ? runtime.value : management.value)))

function matches(item: EndpointObservation, ...fields: string[]) {
  return !search.value || [item.sourceName, item.deviceRef, ...fields].some(field => field.toLowerCase().includes(search.value))
}
function reportKey(item: EndpointObservation) { return item.sourceId + '/' + item.deviceRef }
function isCurrent(item: EndpointObservation) { return item.sourceActive && item.fresh }
function sourceStatus(item: EndpointObservation) {
  if (!item.sourceActive) return '来源已失效'
  return item.fresh ? '近期扫描' : '历史扫描'
}
function skillKey(skill: EndpointObservation['skills'][number]) { return skill.runtime + '/' + skill.name }
function reviewLabel(review?: EndpointReview) {
  if (review?.staleReason === 'marker_changed') return '版本待复核'
  if (review?.staleReason === 'exception_expired') return '例外已到期'
  return review ? reviewLabels[review.status] : '待复核'
}
function reviewClass(review?: EndpointReview) {
  return review && !review.staleReason ? reviewStyles[review.status] : 'status-draft'
}
function matchesReview(review?: EndpointReview, changed = false) {
  if (!reviewFilter.value) return true
  if (reviewFilter.value === 'changed') return changed
  if (reviewFilter.value === 'changes_pending') return changed && (!review || !!review.staleReason)
  if (reviewFilter.value === 'pending') return !review || !!review.staleReason
  return !review?.staleReason && review?.status === reviewFilter.value
}

const toolCount = computed(() => current.value.reduce((total, item) => total + item.tools.length, 0))
const clueCount = computed(() => current.value.reduce((total, item) =>
  total + item.tools.filter(tool => tool.management === 'unmanaged').length, 0))
const processScanCount = computed(() => current.value.filter(item => item.processScan !== 'unavailable').length)
const toolRows = computed(() => considered.value.map(item => ({
  item,
  tools: item.tools.filter(tool => (!management.value || tool.management === management.value) &&
    matchesReview(tool.review) && matches(item, tool.id, tool.name ?? '')),
})).filter(row => row.tools.length))

const currentSkills = computed(() => current.value.flatMap(item => item.skills ?? []))
const pendingSkillChanges = computed(() =>
  currentSkills.value.filter(skill => skill.change && (!skill.review || !!skill.review.staleReason)).length)
function focusSkillChanges() {
  query.value = ''
  runtime.value = ''
  includeHistory.value = false
  reviewFilter.value = 'changes_pending'
  skillLimit.value = skillPageSize
}
const uniqueSkillCount = computed(() => new Set(currentSkills.value.map(skillKey)).size)
const recognizedRuntimes = computed(() => new Set(currentSkills.value.map(skill => skill.runtime)).size)
const skillScanCount = computed(() => current.value.filter(item =>
  item.skillScans?.some(scan => scan.status !== 'unavailable')).length)
const runtimeOptions = computed(() => [...new Set(considered.value.flatMap(item =>
  [...(item.skillScans ?? []), ...(item.skills ?? [])].map(entry => entry.runtime)))].sort())
const skillCoverage = computed(() => considered.value.map(item => ({
  item, scans: (item.skillScans ?? []).filter(scan => !runtime.value || scan.runtime === runtime.value),
})).filter(row => row.scans.length))

const skillRows = computed(() => {
  const bySkill = new Map<string, { key: string; name: string; runtime: string; observations: { item: EndpointObservation; skill: SkillObservation }[] }>()
  for (const item of considered.value) {
    for (const skill of item.skills ?? []) {
      if (runtime.value && runtime.value !== skill.runtime) continue
      if (!matches(item, skill.name, skill.runtime, runtimes[skill.runtime] ?? '')) continue
      if (!matchesReview(skill.review, Boolean(skill.change))) continue
      const key = skillKey(skill)
      const row = bySkill.get(key)
      const observation = { item, skill }
      if (row) row.observations.push(observation)
      else bySkill.set(key, { key, runtime: skill.runtime, name: skill.name, observations: [observation] })
    }
  }
  return [...bySkill.values()].sort((a, b) => a.name.localeCompare(b.name) || a.runtime.localeCompare(b.runtime))
})

async function load() {
  loading.value = true
  error.value = ''
  try {
    data.value = await request<EndpointInventory>(inventoryPath, { signal: controller.signal })
    if (runtime.value && !runtimeOptions.value.includes(runtime.value)) runtime.value = ''
  } catch (cause) {
    if (controller.signal.aborted) return
    if (cause instanceof ApiError && cause.status === 401) emit('sessionExpired')
    else error.value = describeError(cause)
  } finally { loading.value = false }
}

async function startReview(item: EndpointObservation, kind: 'tool' | 'skill', key: string, label: string, review?: EndpointReview, markerDigest?: string) {
  if (savingReview.value) return
  reviewError.value = ''
  reviewNotice.value = ''
  reviewDraft.value = {
    item, kind, key, label, markerDigest, expectedRevision: review?.revision ?? 0,
    status: kind === 'skill' && !markerDigest ? 'risk' : 'approved', reason: '', expiry: '',
  }
  await nextTick()
  reviewForm.value?.scrollIntoView({ block: 'nearest' })
  reviewForm.value?.querySelector('select')?.focus({ preventScroll: true })
}
async function saveReview() {
  const draft = reviewDraft.value
  if (!draft || savingReview.value) return
  savingReview.value = true
  reviewError.value = ''
  try {
    await request<void>(inventoryPath + '/review', {
      method: 'PUT',
      signal: controller.signal,
      body: JSON.stringify({
        sourceId: draft.item.sourceId, deviceRef: draft.item.deviceRef, observedAt: draft.item.observedAt,
        kind: draft.kind, itemKey: draft.key, markerDigest: draft.markerDigest, expectedRevision: draft.expectedRevision,
        status: draft.status, reason: draft.reason,
        exceptionUntil: draft.status === 'exception' ? new Date(draft.expiry).toISOString() : undefined,
      }),
    })
    reviewDraft.value = undefined
    reviewNotice.value = '复核结果已保存。'
    await load()
  } catch (cause) {
    if (controller.signal.aborted) return
    if (cause instanceof ApiError && cause.status === 401) emit('sessionExpired')
    else if (cause instanceof ApiError && cause.status === 409) {
      reviewDraft.value = undefined
      reviewError.value = '观测或复核结果已更新，请核对最新记录后重新提交。'
      await load()
    } else reviewError.value = describeError(cause)
  } finally { savingReview.value = false }
}

function changeSkillScope() {
  if (runtime.value && !runtimeOptions.value.includes(runtime.value)) runtime.value = ''
  skillLimit.value = skillPageSize
}

onMounted(() => {
  void load()
  for (const [artifact, available] of [['zip', macApp], ['pkg', macInstaller]] as const) {
    void fetch('/downloads/scarlet-macos-discovery.' + artifact, { method: 'HEAD', signal: controller.signal })
      .then(response => { available.value = response.ok && !response.headers.get('Content-Type')?.includes('text/html') })
      .catch(() => { available.value = false })
  }
})
onBeforeUnmount(() => controller.abort())
</script>

<template>
  <div class="endpoint-discovery" :data-view="view">
    <header class="page-header endpoint-hero">
      <div v-if="isSkills">
        <h1>Skills 自动发现</h1>
        <p>盘点端侧上报的本地 Skill 标记。按运行环境核对已识别条目、来源设备和扫描覆盖。</p>
      </div>
      <div v-else>
        <h1>影子 AI 识别</h1>
        <p>查看端侧扫描观测到的已知 AI 工具，对照已发布应用目录定位未纳管线索。</p>
      </div>
      <button type="button" class="button button-secondary" :disabled="loading" @click="load">
        {{ isSkills ? '刷新 Skills' : '刷新 AI 识别' }}
      </button>
    </header>

    <AIArtifactProvenance v-if="isSkills" :workspace="workspace" kind="skill" @session-expired="emit('sessionExpired')" />
    <details class="panel endpoint-setup">
      <summary>下载端侧采集器</summary>
      <div class="endpoint-setup-content">
        <p>按设备系统和架构下载，在获准的用户会话中采集。云端或客户内网部署都使用工作区的安全事件来源。</p>
        <dl class="endpoint-downloads">
          <div v-for="{platform, target, suffix, builds} in endpointDownloads" :key="target">
            <dt>{{ platform }}</dt>
            <dd v-for="[arch, label] in builds" :key="arch">
              <a class="table-link" :href="'/downloads/scarlet-endpoint-agent-' + target + '-' + arch + suffix" download :aria-label="'下载 ' + platform + ' ' + label + ' 采集器'">{{ label }}</a>
            </dd>
          </div>
        </dl>
        <div class="endpoint-setup-links">
          <a v-if="macApp" class="table-link" href="/downloads/scarlet-macos-discovery.zip" download>下载 Mac 员工端</a>
          <a v-if="macInstaller" class="table-link" href="/downloads/scarlet-macos-discovery.pkg" download>下载 Mac 部署包（PKG）</a>
          <a class="table-link" href="/downloads/scarlet-windows-ai-discovery.zip" download>下载 Windows 员工端与 AD 部署包</a>
          <a class="table-link" :href="sourcesHref">查看安全事件来源</a>
          <a class="table-link" href="/downloads/endpoint-channel-enforcement.md" download>采集接入说明</a>
          <a class="table-link" href="/downloads/endpoint-agent-sha256.txt" download>下载 SHA-256 校验清单</a>
        </div>
      </div>
    </details>
    <p v-if="loading" class="message" role="status">{{ isSkills ? '正在读取 Skills 扫描…' : '正在读取 AI 进程扫描…' }}</p>
    <p v-if="error" class="message message-error" role="alert">{{ error }}<span v-if="data"> 下方保留上次读取结果。</span></p>
    <section v-if="data" class="panel endpoint-inventory" :aria-busy="loading" aria-labelledby="endpoint-inventory-title">
      <div class="panel-heading">
        <div>
          <h2 id="endpoint-inventory-title">{{ isSkills ? '已发现的 Skills' : 'AI 工具观测' }}</h2>
          <p v-if="isSkills">按运行环境和名称汇总。同一记录可追溯至多个采集来源。</p>
          <p v-else-if="data.publishedCatalog">按设备和来源核对进程观测、应用目录匹配及采集时间。</p>
          <p v-else>当前工作区尚无已发布的应用目录，工具观测标记为待核对。</p>
        </div>
      </div>
      <div v-if="!items.length" class="endpoint-empty">
        <span class="endpoint-empty-icon"><Icon :name="isSkills ? 'ai' : 'search'" /></span>
        <div v-if="isSkills">
          <strong>暂无 Skills 目录扫描</strong>
          <p>端点代理向已启用的安全事件来源上报 Skill 标记和运行环境后，此处会显示技能清单与扫描覆盖。</p>
        </div>
        <div v-else>
          <strong>暂无 AI 进程扫描</strong>
          <p>端点代理向已启用的安全事件来源上报进程扫描后，此处会显示观测到的工具和目录匹配结果。</p>
        </div>
        <a class="table-link" :href="sourcesHref">查看安全事件来源</a>
      </div>
      <template v-else>
        <div v-if="isSkills && pendingSkillChanges" class="message message-warning endpoint-review-message" role="status">
          <span>{{ pendingSkillChanges }} 条近期 Skills 版本变化等待复核。</span>
          <button class="button button-secondary" type="button" @click="focusSkillChanges">查看待复核变更</button>
        </div>
        <dl v-if="isSkills" class="endpoint-metrics" aria-label="近期 Skills 发现统计">
          <div><dt>已识别 Skills</dt><dd>{{ uniqueSkillCount }}</dd></div>
          <div><dt>识别运行环境</dt><dd>{{ recognizedRuntimes }}</dd></div>
          <div><dt>近期目录扫描</dt><dd>{{ skillScanCount }}</dd></div>
        </dl>
        <dl v-else class="endpoint-metrics" aria-label="近期影子 AI 识别统计">
          <div><dt>AI 工具观测</dt><dd>{{ toolCount }}</dd></div>
          <div><dt>未纳管线索</dt><dd>{{ clueCount }}</dd></div>
          <div><dt>近期进程扫描</dt><dd>{{ processScanCount }}</dd></div>
        </dl>
        <div class="endpoint-controls">
          <label class="field endpoint-search">{{ isSkills ? '搜索 Skills' : '搜索 AI 工具' }}
            <input v-model="query" type="search" :placeholder="isSkills ? '名称、运行环境、来源或设备' : '工具名称、标识、来源或设备'" @input="skillLimit = skillPageSize">
          </label>
          <label v-if="isSkills" class="field">运行环境
            <select v-model="runtime" @change="skillLimit = skillPageSize">
              <option value="">全部环境</option>
              <option v-for="key in runtimeOptions" :key="key" :value="key">{{ runtimes[key] || key }}</option>
            </select>
          </label>
          <label v-else class="field">目录匹配
            <select v-model="management"><option value="">全部状态</option><option v-for="(label, state) in managementLabels" :key="state" :value="state">{{ label }}</option></select>
          </label>
          <label class="field">复核与变更
            <select v-model="reviewFilter" @change="skillLimit = skillPageSize">
              <option value="">全部记录</option>
              <option value="pending">待复核</option>
              <option v-if="isSkills" value="changed">标记内容已变化</option>
              <option v-if="isSkills" value="changes_pending">变更待复核</option>
              <option v-for="(label, state) in reviewLabels" :key="state" :value="state">{{ label }}</option>
            </select>
          </label>
          <label class="endpoint-history"><input v-model="includeHistory" type="checkbox" @change="changeSkillScope">包含历史和失效来源</label>
        </div>
        <p class="endpoint-note">
          {{ isSkills ? '结果来自已扫描目录中的 Skill 标记。统计按近期有效来源中的名称与运行环境去重。' : '同一工具出现在不同来源或设备时分别计入观测。未纳管线索供人工核对。' }}
        </p>
        <p v-if="reviewError" class="message message-error endpoint-review-message" role="alert">{{ reviewError }}</p>
        <p v-if="reviewNotice" class="message message-success endpoint-review-message" role="status">{{ reviewNotice }}</p>
        <form v-if="reviewDraft" ref="reviewForm" class="endpoint-review-form" @submit.prevent="saveReview">
          <div class="endpoint-review-meta"><strong>复核 {{ reviewDraft.label }}</strong><span>{{ reviewDraft.item.sourceName }} · 当前办理人负责</span></div>
          <fieldset :disabled="savingReview">
            <label class="field">复核决定
              <select v-model="reviewDraft.status">
                <option v-for="(label, status) in reviewLabels" :key="status" :value="status"
                  :disabled="reviewDraft.kind === 'skill' && !reviewDraft.markerDigest && status !== 'risk'">{{ label }}</option>
              </select>
            </label>
            <label v-if="reviewDraft.status === 'exception'" class="field">例外截止时间
              <input v-model="reviewDraft.expiry" type="datetime-local" required>
            </label>
            <label class="field endpoint-review-reason">复核依据
              <input v-model="reviewDraft.reason" type="text" required minlength="3" maxlength="300" autocomplete="off">
            </label>
          </fieldset>
          <p v-if="reviewDraft.kind === 'skill' && !reviewDraft.markerDigest" class="table-secondary">此观测没有标记指纹。请重新采集指纹后批准或设置例外。</p>
          <p v-else-if="reviewDraft.status === 'exception'" class="table-secondary">临时例外最长 90 天，仅记录该次观测的复核决定。</p>
          <div class="endpoint-review-actions">
            <button type="button" class="button button-secondary" :disabled="savingReview" @click="reviewDraft = undefined">取消</button>
            <button type="submit" class="button button-primary" :disabled="savingReview">{{ savingReview ? '正在保存…' : '保存复核' }}</button>
          </div>
        </form>

        <template v-if="isSkills">
          <ul v-if="skillRows.length" id="endpoint-skills-results" class="endpoint-results skill-results">
            <li v-for="row in skillRows.slice(0, skillLimit)" :key="row.key" class="skill-card">
              <details>
                <summary>
                  <span class="skill-symbol"><Icon name="ai" /></span>
                  <span class="skill-card-name"><strong>{{ row.name }}</strong><small>{{ row.observations.length }} 条来源观测 · {{ formatDate(row.observations[0]!.item.observedAt) }}{{ row.observations.some(({ skill }) => skill.change) ? ' · 标记有变化' : '' }}</small></span>
                  <span class="badge status-draft">{{ runtimes[row.runtime] || row.runtime }}</span>
                  <Icon class="skill-chevron" name="chevron" />
                </summary>
                <ul class="endpoint-scan-list skill-observations">
                  <li v-for="{ item, skill } in row.observations" :key="reportKey(item)">
                    <strong>{{ item.sourceName }} <span class="table-secondary">#{{ item.sourceId }}</span></strong>
                    <span>{{ osLabels[item.os] || item.os }} · <code :title="item.deviceRef">{{ item.deviceRef.slice(0, 12) }}</code></span>
                    <span class="table-secondary">{{ sourceStatus(item) }} · {{ formatDate(item.observedAt) }}</span>
                    <div class="endpoint-coverage-tags">
                      <span class="badge" :class="reviewClass(skill.review)">{{ reviewLabel(skill.review) }}</span>
                      <span v-if="skill.markerDigest" class="table-secondary">版本标记 <code :title="skill.markerDigest">{{ skill.markerDigest.slice(0, 12) }}</code></span>
                      <span v-else class="table-secondary">未采集标记指纹</span>
                    </div>
                    <span v-if="skill.change" class="table-secondary">上次标记 <code :title="skill.change.previousDigest">{{ skill.change.previousDigest.slice(0, 12) }}</code> · 观测到变化 {{ formatDate(skill.change.changedAt) }}</span>
                    <span v-if="skill.review" class="endpoint-review-fact table-secondary">{{ skill.review.owner || '原办理账号' }} · {{ skill.review.reason }}<template v-if="skill.review.exceptionUntil"> · 截止 {{ formatDate(skill.review.exceptionUntil) }}</template></span>
                    <button v-if="data.canReview && isCurrent(item)" type="button" class="button button-secondary" @click="startReview(item, 'skill', row.key, row.name, skill.review, skill.markerDigest)">复核观测</button>
                  </li>
                </ul>
              </details>
            </li>
          </ul>
          <button v-if="skillRows.length > skillLimit" class="button button-secondary endpoint-more" type="button" @click="skillLimit += skillPageSize">显示更多 Skills（已显示 {{ skillLimit }} / {{ skillRows.length }}）</button>
          <p v-if="!skillRows.length" class="empty-state">
            <template v-if="hasFilter">没有符合当前筛选条件的 Skills。</template>
            <template v-else-if="!considered.length">没有近期有效的 Skills 扫描。可勾选历史和失效来源查看已留存的记录。</template>
            <template v-else-if="skillCoverage.length">当前范围暂无 Skill 标记。可展开扫描覆盖核对已上报的目录。</template>
            <template v-else>当前范围的记录尚未上报 Skills 目录扫描。</template>
          </p>

          <details v-if="skillCoverage.length" class="endpoint-coverage">
            <summary>Skills 扫描覆盖</summary>
            <ul class="endpoint-scan-list">
              <li v-for="{item, scans} in skillCoverage" :key="reportKey(item)">
                <strong>{{ item.sourceName }} · <code :title="item.deviceRef">{{ item.deviceRef.slice(0, 12) }}</code></strong>
                <span class="table-secondary">{{ sourceStatus(item) }} · 上报 {{ formatDate(item.receivedAt) }}</span>
                <div class="endpoint-coverage-tags"><span v-for="scan in scans" :key="scan.runtime" class="badge status-draft">{{ runtimes[scan.runtime] || scan.runtime }} · {{ scanLabels[scan.status] }}</span></div>
              </li>
            </ul>
          </details>
        </template>
        <template v-else>
          <ul v-if="toolRows.length" id="endpoint-tools-results" class="endpoint-results">
            <li v-for="{item, tools} in toolRows" :key="reportKey(item)" class="endpoint-device-observations">
              <header class="endpoint-device-heading">
                <strong>{{ item.sourceName }} <span class="table-secondary">#{{ item.sourceId }}</span></strong>
                <span class="badge" :class="isCurrent(item) ? 'status-verified' : 'status-draft'">{{ sourceStatus(item) }}</span>
                <p>{{ osLabels[item.os] || item.os }} · 设备 <code :title="item.deviceRef">{{ item.deviceRef.slice(0, 12) }}</code> · {{ formatDate(item.observedAt) }}</p>
              </header>
              <ul class="endpoint-findings">
                <li v-for="tool in tools" :key="tool.id">
                  <span><strong>{{ tool.name || tool.id }}</strong><code v-if="tool.name && tool.name !== tool.id">{{ tool.id }}</code></span>
                  <span class="badge" :class="managementStyles[tool.management]">{{ managementLabels[tool.management] }}</span>
                  <span class="badge" :class="reviewClass(tool.review)">{{ reviewLabel(tool.review) }}</span>
                  <button v-if="data.canReview && isCurrent(item)" type="button" class="button button-secondary" @click="startReview(item, 'tool', tool.id, tool.name || tool.id, tool.review)">复核观测</button>
                  <span v-if="tool.review" class="endpoint-review-fact table-secondary">{{ tool.review.owner || '原办理账号' }} · {{ tool.review.reason }}<template v-if="tool.review.exceptionUntil"> · 截止 {{ formatDate(tool.review.exceptionUntil) }}</template></span>
                </li>
              </ul>
            </li>
          </ul>
          <p v-else class="empty-state">
            <template v-if="hasFilter">没有符合当前筛选条件的 AI 工具。</template>
            <template v-else-if="!considered.length">没有近期有效的 AI 进程扫描。可勾选历史和失效来源查看已留存的记录。</template>
            <template v-else>当前范围暂无 AI 工具观测。可展开进程扫描覆盖核对采集结果。</template>
          </p>
          <details v-if="considered.length" class="endpoint-coverage">
            <summary>进程扫描覆盖</summary>
            <ul class="endpoint-scan-list">
              <li v-for="item in considered" :key="reportKey(item)">
                <strong>{{ item.sourceName }} · {{ osLabels[item.os] || item.os }} · <code :title="item.deviceRef">{{ item.deviceRef.slice(0, 12) }}</code></strong>
                <span class="table-secondary">{{ sourceStatus(item) }} · 上报 {{ formatDate(item.receivedAt) }}</span>
                <span class="badge status-draft">进程扫描 · {{ scanLabels[item.processScan] }}</span>
              </li>
            </ul>
          </details>
        </template>
        <p v-if="data.hasMore" class="endpoint-note">当前读取最近 {{ data.limit }} 条设备扫描。统计和搜索范围以这些记录为准。</p>
      </template>
    </section>
    <nav class="endpoint-related" aria-label="相关端侧发现">
      <a v-if="isSkills" class="table-link" :href="toolsHref">查看影子 AI 识别 <Icon name="chevron" /></a>
      <a v-else class="table-link" :href="skillsHref">查看 Skills 自动发现 <Icon name="chevron" /></a>
    </nav>
  </div>
</template>

<style scoped>
.endpoint-discovery { min-width: 0; }
.endpoint-inventory { min-width: 0; overflow-wrap: anywhere; }
.endpoint-hero p { max-width: 52ch; }
.endpoint-setup { margin-block-end: var(--section-gap); }
.endpoint-setup summary { padding: 12px 16px; min-height: 44px; cursor: pointer; font-weight: 650; }
.endpoint-setup-content { padding: 0 16px 12px; }
.endpoint-setup-content p { color: var(--secondary); margin: 0; }
.endpoint-downloads { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 180px),1fr)); gap: 8px; margin-block: 12px; }
.endpoint-downloads > div { display: flex; flex-wrap: wrap; align-items: center; gap: 0 12px; padding-inline: 12px; background: var(--surface-subtle); border: 1px solid var(--line); border-radius: var(--control-radius); }
.endpoint-downloads dt { margin-inline-end: auto; font-weight: 650; }
.endpoint-downloads dd { margin: 0; }
.endpoint-setup-links { display: flex; flex-wrap: wrap; column-gap: 16px; }
.endpoint-setup-content a { display: inline-flex; align-items: center; min-height: 44px; }
.endpoint-empty { display: flex; flex-wrap: wrap; align-items: center; gap: 12px 16px; padding: clamp(16px, 3vw, 28px); }
.endpoint-empty-icon, .skill-symbol {
  display: inline-grid;
  flex: none;
  place-items: center;
  background: var(--accent-soft);
  color: var(--accent);
  border: 1px solid var(--line);
  border-radius: var(--control-radius);
}
.endpoint-empty-icon { width: 42px; height: 42px; }
.endpoint-empty-icon > .icon { width: 23px; height: 23px; }
.endpoint-empty > div { flex: 1 1 240px; }
.endpoint-empty p { margin: 5px 0 0; color: var(--secondary); }
.endpoint-empty a { min-height: 40px; display: inline-flex; align-items: center; }
.endpoint-note { margin: 0; padding: 12px 16px; }
.endpoint-note, .endpoint-device-heading p, .endpoint-metrics dt, .skill-card-name small { color: var(--secondary); font-size: var(--type-meta); }
.endpoint-metrics { display: grid; grid-template-columns: repeat(3,minmax(0,1fr)); gap: 12px; margin: 0; padding: 16px; }
.endpoint-metrics > div { display: flex; flex-direction: column; padding: 12px; background: var(--surface-subtle); border: 1px solid var(--line); border-radius: var(--control-radius); }
.endpoint-metrics dd { margin: auto 0 0; padding-block-start: 4px; font-size: var(--type-metric); font-weight: 650; }
.endpoint-controls { display: flex; flex-wrap: wrap; align-items: flex-end; gap: 12px; padding: 0 16px; }
.endpoint-controls .field { margin: 0; min-width: 0; }
.endpoint-search { flex: 1 1 230px; }
.endpoint-history { display: inline-flex; align-items: center; min-height: 44px; gap: 8px; }
.endpoint-results, .endpoint-findings, .endpoint-scan-list { display: grid; gap: 10px; list-style: none; margin: 0; padding: 0; }
.endpoint-results { padding: 0 16px 16px; }
.endpoint-device-observations, .skill-card { border: 1px solid var(--line); border-radius: var(--control-radius); min-width: 0; }
.endpoint-device-heading { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 4px 8px; padding: 12px; background: var(--surface-subtle); border-bottom: 1px solid var(--line); border-radius: var(--control-radius) var(--control-radius) 0 0; }
.endpoint-device-heading p { flex-basis: 100%; margin: 0; }
.endpoint-findings { gap: 0; }
.endpoint-findings > li { min-width: 0; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; padding: 11px 12px; }
.endpoint-findings > li + li { border-top: 1px solid var(--line); }
.endpoint-findings li code { display: block; margin-top: 3px; color: var(--secondary); }
.skill-results { grid-template-columns: repeat(auto-fit, minmax(min(100%, 280px), 1fr)); align-items: start; }
.skill-card summary { display: grid; grid-template-columns: 32px minmax(0,1fr) max-content 12px; gap: 10px; align-items: center; padding: 11px 12px; min-height: 64px; cursor: pointer; }
.skill-card summary::-webkit-details-marker { display: none; }
.skill-chevron { flex: none; width: 12px; height: 12px; }
.skill-card details[open] .skill-chevron { transform: rotate(90deg); }
.skill-symbol { width: 32px; height: 32px; }
.skill-card-name { display: grid; gap: 2px; min-width: 0; }
.skill-card-name strong { overflow-wrap: anywhere; }
.skill-observations { padding: 0 12px 8px; }
.endpoint-more { margin: 0 16px 16px; }
.endpoint-coverage { margin: 0 16px 16px; border: 1px solid var(--line); padding: 0 12px; border-radius: var(--control-radius); }
.endpoint-coverage summary { padding: 12px 0; min-height: 44px; cursor: pointer; }
.endpoint-scan-list > li { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 12px; padding: 8px 0; border-top: 1px solid var(--line); }
.endpoint-coverage-tags { display: flex; flex-wrap: wrap; gap: 6px; flex-basis: 100%; }
.endpoint-review-message, .endpoint-review-form { margin: 0 16px 16px; }
.endpoint-review-form { display: grid; gap: 12px; padding: 14px; background: var(--surface-subtle); border: 1px solid var(--line); border-radius: var(--control-radius); }
.endpoint-review-meta { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 6px 12px; }
.endpoint-review-meta > span { color: var(--secondary); font-size: var(--type-meta); }
.endpoint-review-form fieldset { display: flex; flex-wrap: wrap; gap: 10px; padding: 0; margin: 0; border: 0; min-width: 0; }
.endpoint-review-form .field, .endpoint-review-form p { margin: 0; }
.endpoint-review-reason { flex: 1 1 220px; }
.endpoint-review-actions { display: flex; justify-content: flex-end; flex-wrap: wrap; gap: 8px; }
.endpoint-review-fact { flex-basis: 100%; }
.endpoint-related { display: flex; justify-content: flex-end; margin-block: 8px; }
.endpoint-related a { min-height: 44px; display: inline-flex; align-items: center; gap: 6px; }
.endpoint-related a .icon { width: 12px; height: 12px; }
@media (max-width: 560px) {
  .endpoint-controls .field { flex: 1 1 100%; }
  .endpoint-metrics { gap: 6px; }
  .endpoint-metrics > div { padding: 8px; }
}
@media (max-width: 360px) {
  .skill-card summary { grid-template-columns: 32px minmax(0,1fr) 12px; row-gap: 4px; }
  .skill-symbol { grid-area: 1 / 1 / span 2 / 2; }
  .skill-card summary > .badge { grid-area: 2 / 2; justify-self: start; }
  .skill-chevron { grid-area: 1 / 3 / span 2 / 4; }
}
</style>
