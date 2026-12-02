<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ApiError, describeError, formatDate, request, workspacePath, type Workspace } from './api'
import { useScenarioContext, withAIWorkflow } from './scenario-context'
import AIArtifactProvenance from './AIArtifactProvenance.vue'
import AIAgentInventory from './AIAgentInventory.vue'

type AssetKind = 'applications' | 'models' | 'tools'
interface AssetVersion {
  enabled: boolean
  version?: string
  modelIds?: string[]
  toolIds?: string[]
  documentCount?: number
  principalCount?: number
  provider?: string
  region?: string
  protocol?: 'json' | 'mcp_http'
  actionCount?: number
  definitionPinned?: boolean
  highImpact?: boolean
}
interface ActivityBinding { id: number; assetId: number; name: string; assetOwnerTeam?: string }
interface InventoryAsset {
  id: string
  name: string
  draft?: AssetVersion
  published?: AssetVersion
  receipts?: { currentCount: number; historicalCount: number; lastCurrentAt?: string; lastHistoricalAt?: string }
  coverage?: {
    authorizedSources: number
    lastReportAt?: string
    recentReport: boolean
    executionReceipt: boolean
    outputHeldReceipt: boolean
  }
  activities?: ActivityBinding[]
  activityCount?: number
}
interface Inventory {
  draftRevision: number
  publishedRevision: number
  publishedDigest: string
  coverage?: { windowDays: number; publishedApps: number; reportingApps: number }
  applications: InventoryAsset[]
  models: InventoryAsset[]
  tools: InventoryAsset[]
}

const props = defineProps<{ workspace: Workspace; initialSection?: string }>()
const emit = defineEmits<{ sessionExpired: [] }>()
const { href } = useScenarioContext(props.workspace.slug)
function inventoryHref(query = '') {
  return href(withAIWorkflow('ai-security/inventory' + (query ? '?' + query : ''), 'security'))
}

function assetKind(section?: string): AssetKind {
  return section === 'models' || section === 'tools' ? section : 'applications'
}
const catalogViews = {
  applications: {
    label: '应用',
    title: 'AI 应用资产',
    description: '对照应用资产的草稿与发布版本，核对运行回执和关联处理活动。',
    listTitle: '应用列表',
    refreshLabel: '刷新应用盘点',
    placeholder: '应用名称或标识',
  },
  models: {
    label: '模型',
    title: 'AI 模型资产',
    description: '对照模型的草稿与发布版本，核对提供方、处理地域与启用状态。',
    listTitle: '模型列表',
    refreshLabel: '刷新模型盘点',
    placeholder: '模型名称、标识或提供方',
  },
  tools: {
    label: '工具与 MCP',
    title: '工具与 MCP 资产',
    description: '核对工具协议、许可动作、高影响审批要求和 MCP 定义是否固定。',
    listTitle: '工具与 MCP 列表',
    refreshLabel: '刷新工具盘点',
    placeholder: '工具名称、标识或协议（如 MCP）',
  },
} as const
const controller = new AbortController()
const inventory = ref<Inventory>()
const loading = ref(false)
const error = ref('')
const kind = ref<AssetKind>(assetKind(props.initialSection))
const view = computed(() => catalogViews[kind.value])
const query = ref('')
const selectedId = ref('')
const detail = ref<HTMLElement | null>(null)
const tabs = ['applications', 'models', 'tools'] as const

const matched = computed(() => {
  const text = query.value.trim().toLowerCase()
  return (inventory.value?.[kind.value] ?? []).filter(item =>
    !text || [item.name, item.id, item.published?.provider, item.draft?.provider, item.published?.protocol, item.draft?.protocol]
      .some(value => value?.toLowerCase().includes(text)))
})
const selected = computed(() => matched.value.find(item => item.id === selectedId.value) ?? matched.value[0])
const versions = computed(() => [
  { key: 'draft', label: '草稿', value: selected.value?.draft },
  { key: 'published', label: '已发布配置', value: selected.value?.published },
] as const)

async function load() {
  if (loading.value) return
  loading.value = true
  error.value = ''
  try {
    inventory.value = await request<Inventory>(workspacePath(props.workspace.slug) + '/ai-security/inventory', { signal: controller.signal })
  } catch (cause) {
    if (controller.signal.aborted) return
    if (cause instanceof ApiError && cause.status === 401) emit('sessionExpired')
    else error.value = describeError(cause)
  } finally { loading.value = false }
}

function select(next: AssetKind, id = '') {
  kind.value = next
  query.value = ''
  selectedId.value = id
  if (next !== assetKind(props.initialSection)) {
    window.location.hash = inventoryHref(next === 'applications' ? '' : 'section=' + next)
  }
}

watch(() => props.initialSection, section => {
  if (section !== 'agents' && !inventory.value) void load()
  const next = assetKind(section)
  if (next === kind.value) return
  kind.value = next
  query.value = ''
  selectedId.value = ''
})

function findAsset(next: 'models' | 'tools', id: string) {
  return inventory.value?.[next].find(item => item.id === id)
}

function receiptHref(app: InventoryAsset, activity?: ActivityBinding) {
  const params = new URLSearchParams({ tab: 'evidence', applicationId: app.id, catalogDigest: inventory.value?.publishedDigest ?? '' })
  return href(withAIWorkflow('ai-security?' + params, 'security'), {
    activityId: activity ? String(activity.id) : '', assetId: activity ? String(activity.assetId) : '',
  })
}

function activityHref(activity: ActivityBinding) {
  return href(withAIWorkflow('activities/'+activity.id, 'security'), {
    activityId: String(activity.id), assetId: String(activity.assetId),
  })
}

function observedState(app: InventoryAsset) {
  if (app.coverage) {
    if (app.coverage.recentReport) return '收到近期上报'
    if (app.coverage.lastReportAt) return '上报已超统计期'
    return app.coverage.authorizedSources ? '授权来源尚无上报' : '当前目录无授权来源'
  }
  if (app.receipts?.currentCount || app.receipts?.historicalCount) return '有保留回执'
  return '暂无运行回执'
}

onMounted(() => { if (props.initialSection !== 'agents') void load() })
onBeforeUnmount(() => controller.abort())
</script>

<template>
  <AIAgentInventory v-if="initialSection === 'agents'" :workspace="workspace" @session-expired="emit('sessionExpired')" />
  <div v-else class="asset-inventory">
    <header class="page-header">
      <div><h1>{{ view.title }}</h1><p>{{ view.description }}</p></div>
      <button class="button button-secondary" type="button" :disabled="loading" @click="load">{{ view.refreshLabel }}</button>
    </header>
    <nav class="inventory-tabs" aria-label="相关资产入口">
      <a v-if="['owner', 'operator', 'reviewer'].includes(workspace.role)" class="button button-secondary" :href="inventoryHref('section=agents')">Agent 资产与授权</a>
      <a class="button button-secondary" :href="inventoryHref('tab=endpoints')">影子 AI 识别</a>
      <a class="button button-secondary" :href="inventoryHref('tab=endpoints&section=skills')">Skills 自动发现</a>
    </nav>
    <p v-if="error" class="message message-error" role="alert">{{ error }}<span v-if="inventory"> 下方保留上次读取结果。</span></p>
    <p v-if="loading" class="message" role="status">正在读取{{ view.title }}…</p>
    <div v-if="inventory" :aria-busy="loading">
      <AIArtifactProvenance v-if="kind !== 'applications'" :workspace="workspace" :kind="kind === 'models' ? 'model' : 'tool'"
        :asset-id="selected?.id" @session-expired="emit('sessionExpired')" />
      <section class="panel inventory-release" aria-label="目录版本">
        <div><span>草稿修订</span><strong>{{ inventory.draftRevision ? 'v'+inventory.draftRevision : '尚未登记' }}</strong></div>
        <div><span>发布版本</span><strong>{{ inventory.publishedRevision ? 'v'+inventory.publishedRevision : '尚未发布' }}</strong></div>
        <div v-if="kind === 'applications' && inventory.coverage && inventory.coverage.publishedApps"><span>发布启用应用中近 {{ inventory.coverage.windowDays }} 天有上报</span><strong>{{ inventory.coverage.reportingApps }} / {{ inventory.coverage.publishedApps }}</strong></div>
        <div v-if="inventory.publishedDigest"><span>发布目录摘要</span><code>{{ inventory.publishedDigest }}</code></div>
      </section>

      <div class="inventory-workbench">
        <section class="panel inventory-list" aria-labelledby="inventory-list-title">
          <div class="panel-heading"><h2 id="inventory-list-title">{{ view.listTitle }}</h2></div>
          <div class="inventory-controls">
            <nav aria-label="资产类型" class="inventory-tabs">
              <button v-for="tab in tabs" :key="tab" class="button button-secondary" type="button"
                      :class="{ active: kind === tab }" :aria-pressed="kind === tab" @click="select(tab)">
                {{ catalogViews[tab].label }} <span>{{ inventory[tab].length }}</span>
              </button>
            </nav>
            <label class="field">搜索{{ view.label }}<input v-model="query" type="search" :placeholder="view.placeholder"></label>
          </div>
          <ul v-if="matched.length" class="inventory-entries">
            <li v-for="item in matched" :key="item.id">
              <button type="button" :aria-pressed="selected?.id === item.id" @click="selectedId = item.id">
                <span><strong>{{ item.name || item.id }}</strong><code>{{ item.id }}</code></span>
                <span class="inventory-entry-status"><span>{{ item.published ? item.published.enabled ? '已发布 · 启用' : '已发布 · 停用' : '仅草稿' }}</span>
                  <small v-if="kind === 'applications'">{{ observedState(item) }}</small>
                </span>
              </button>
            </li>
          </ul>
          <p v-else class="empty-state">{{ query.trim() ? '未找到匹配的' : '尚未登记' }}{{ view.label }}。</p>
          <button v-if="selected" type="button" class="inventory-detail-jump table-link" @click="detail?.scrollIntoView({block:'start'}); detail?.focus({preventScroll:true})">查看选中资产详情</button>
        </section>

        <section v-if="selected" id="inventory-asset-detail" ref="detail" tabindex="-1" class="panel inventory-detail" aria-labelledby="inventory-detail-title">
          <div class="panel-heading"><div><h2 id="inventory-detail-title">{{ selected.name || selected.id }}</h2><p class="mono">{{ selected.id }}</p></div></div>
          <section v-if="kind === 'applications' && selected.receipts" class="inventory-observation">
            <h3>应用回执与处理活动</h3>
            <dl v-if="selected.coverage && inventory.coverage" class="inventory-facts">
              <div><dt>当前目录授权来源</dt><dd>{{ selected.coverage.authorizedSources }} 个</dd></div>
              <div><dt>授权来源最近上报</dt><dd>{{ selected.coverage.lastReportAt ? formatDate(selected.coverage.lastReportAt) : '暂无上报' }}</dd><dd v-if="selected.coverage.lastReportAt" class="table-secondary">{{ observedState(selected) }}</dd></div>
              <div><dt>近 {{ inventory.coverage.windowDays }} 天执行结果回执</dt><dd>{{ selected.coverage.executionReceipt ? '已收到' : '尚未收到' }}</dd></div>
              <div><dt>近 {{ inventory.coverage.windowDays }} 天输出拦截回执</dt><dd>{{ selected.coverage.outputHeldReceipt ? '已收到' : '尚未收到' }}</dd></div>
            </dl>
            <dl class="inventory-facts">
              <div><dt>发布版本保留回执</dt><dd>{{ selected.receipts.currentCount }} 条</dd><dd v-if="selected.receipts.lastCurrentAt" class="table-secondary">最近 {{ formatDate(selected.receipts.lastCurrentAt) }}</dd></div>
              <div><dt>其他版本回执</dt><dd>{{ selected.receipts.historicalCount }} 条</dd><dd v-if="selected.receipts.lastHistoricalAt" class="table-secondary">最近 {{ formatDate(selected.receipts.lastHistoricalAt) }}</dd></div>
            </dl>
            <p class="inventory-note">保留回执包含历史来源。近期执行和输出拦截回执仅说明来源上报的对应执行。</p>
            <a v-if="selected.published && inventory.publishedDigest" class="button button-secondary" :href="receiptHref(selected)">查看应用版本回执</a>
            <p v-if="selected.activities?.length" class="inventory-note">当前关联 {{ selected.activityCount }} 项 AI 处理活动<span v-if="(selected.activityCount ?? 0) > selected.activities.length">，显示最近 {{ selected.activities.length }} 项</span>。</p>
            <ul v-if="selected.activities?.length" class="inventory-relations">
              <li v-for="activity in selected.activities" :key="activity.id">
                <div><a class="table-link" :href="activityHref(activity)">活动 #{{ activity.id }} · {{ activity.name }}</a><span class="table-secondary inventory-activity-owner">资产责任团队 {{ activity.assetOwnerTeam || '待登记' }}</span></div>
                <a class="table-link" :href="receiptHref(selected, activity)">查看活动范围回执</a>
              </li>
            </ul>
          </section>
          <div class="inventory-versions">
            <section v-for="version in versions" :key="version.key" class="inventory-version">
              <h3>{{ version.label }}</h3>
              <p v-if="!version.value" class="table-secondary">未列入{{ version.label }}</p>
              <template v-else>
                <p>{{ version.value.enabled ? '启用' : '停用' }}<span v-if="version.value.version"> · {{ version.value.version }}</span></p>
                <template v-if="kind === 'applications'">
                  <p class="table-secondary">{{ version.value.documentCount ?? 0 }} 份资料 · {{ version.value.principalCount ?? 0 }} 个身份引用</p>
                  <h4>关联模型</h4>
                  <ul v-if="version.value.modelIds?.length" class="inventory-asset-links">
                    <li v-for="id in version.value.modelIds" :key="id"><button v-if="findAsset('models', id)" type="button" class="table-link" @click="select('models', id)">{{ findAsset('models', id)?.name || id }}</button><span v-else>{{ id }}</span></li>
                  </ul>
                  <p v-else class="table-secondary">无模型引用</p>
                  <h4>关联工具</h4>
                  <ul v-if="version.value.toolIds?.length" class="inventory-asset-links">
                    <li v-for="id in version.value.toolIds" :key="id"><button v-if="findAsset('tools', id)" type="button" class="table-link" @click="select('tools', id)">{{ findAsset('tools', id)?.name || id }}</button><span v-else>{{ id }}</span></li>
                  </ul>
                  <p v-else class="table-secondary">无工具引用</p>
                </template>
                <dl v-else-if="kind === 'models'" class="inventory-facts">
                  <div><dt>提供方</dt><dd>{{ version.value.provider || '未登记' }}</dd></div>
                  <div><dt>处理地域</dt><dd>{{ version.value.region || '未登记' }}</dd></div>
                </dl>
                <dl v-else class="inventory-facts">
                  <div><dt>协议</dt><dd>{{ version.value.protocol === 'mcp_http' ? 'MCP HTTP' : 'JSON HTTP' }}</dd></div>
                  <div><dt>许可动作</dt><dd>{{ version.value.actionCount ?? 0 }} 项</dd></div>
                  <div><dt>高影响审批</dt><dd>{{ version.value.highImpact ? '需要' : '未标记' }}</dd></div>
                  <div v-if="version.value.protocol === 'mcp_http'"><dt>MCP 定义摘要</dt><dd>{{ version.value.definitionPinned ? '已固定' : '尚未完整固定' }}</dd></div>
                </dl>
              </template>
            </section>
          </div>
        </section>
      </div>
    </div>
  </div>
</template>

<style scoped>
.asset-inventory { min-width: 0; }
.inventory-release { display: flex; flex-wrap: wrap; gap: 14px 28px; padding: 16px 20px; margin-block-end: 16px; }
.inventory-release > div { display: grid; gap: 4px; min-width: 0; }
.inventory-release span, .inventory-facts dt { color: var(--secondary); font-size: .8125rem; }
.inventory-release code, .inventory-detail, .inventory-entries code { overflow-wrap: anywhere; }
.inventory-workbench { display: grid; grid-template-columns: minmax(290px, 2fr) minmax(0, 3fr); align-items: start; gap: 16px; }
.inventory-workbench > .panel { min-width: 0; }
.inventory-controls { padding: 14px 16px; }
.inventory-tabs { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
.inventory-tabs .button { min-height: 44px; }
.inventory-tabs .active { color: var(--accent); background: var(--accent-soft); }
.inventory-entries, .inventory-relations, .inventory-asset-links { list-style: none; margin: 0; padding: 0; }
.inventory-entries button { width: 100%; display: flex; gap: 12px; padding: 12px 16px; border: 0; border-top: 1px solid var(--line); background: transparent; color: var(--ink); text-align: start; justify-content: space-between; }
.inventory-entries button:is([aria-pressed=true], :hover) { background: var(--accent-soft); }
.inventory-entries button > span { min-width: 0; display: grid; align-content: start; gap: 4px; overflow-wrap: anywhere; }
.inventory-entries code, .inventory-entry-status { color: var(--secondary); font-size: .8125rem; }
.inventory-entry-status { text-align: end; }
.inventory-detail-jump { display: inline-flex; align-items: center; min-height: 44px; margin-inline: 16px; padding: 0; border: 0; background: transparent; color: var(--accent); }
.inventory-observation, .inventory-version { padding: 14px 16px; min-width: 0; }
.inventory-observation { border-bottom: 1px solid var(--line); }
.inventory-facts { display: flex; flex-wrap: wrap; gap: 8px 20px; margin-block: 10px; }
.inventory-facts dd { margin: 4px 0 0; }
.inventory-observation .button { margin-block-end: 8px; min-height: 44px; }
.inventory-note { color: var(--secondary); font-size: .875rem; }
.inventory-relations li { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0 8px; border-top: 1px solid var(--line); }
.inventory-relations a, .inventory-asset-links button { min-height: 44px; display: inline-flex; align-items: center; }
.inventory-activity-owner { display: block; margin-block: -5px 8px; }
.inventory-asset-links button { border: 0; padding: 0; text-align: start; background: transparent; color: var(--accent); overflow-wrap: anywhere; }
.inventory-versions { display: grid; grid-template-columns: 1fr 1fr; }
.inventory-version + .inventory-version { border-inline-start: 1px solid var(--line); }
.inventory-version :is(h3, h4, p) { margin-block: 0 8px; }
@media (max-width: 920px) { .inventory-workbench { grid-template-columns: minmax(0,1fr); } }
@media (max-width: 520px) {
  .inventory-versions { grid-template-columns: minmax(0,1fr); }
  .inventory-version + .inventory-version { border-inline-start: 0; border-block-start: 1px solid var(--line); }
}
</style>
