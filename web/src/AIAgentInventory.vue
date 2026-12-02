<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { ApiError, describeError, formatDate, request, workspacePath, type Workspace } from './api'
import { useScenarioContext, withAIWorkflow } from './scenario-context'

interface AgentAsset {
  id: string
  name: string
  platform: string
  environment: string
  owner?: string
  applicationId?: string
}

interface AgentSource {
  sourceId: string
  observedAt: string
  receivedAt: string
  importedBy: number
  stale: boolean
  assets: AgentAsset[]
}

interface AgentApplication {
  id: string
  name: string
  requireTask: boolean
  coverage: string
  lastReportAt?: string
  hasCurrentGateway: boolean
}

interface AgentPath {
  kind: string
  id: string
  name: string
  knowledgeBaseId?: string
  taskRequired?: boolean
  highImpact?: boolean
  gatewayScoped: boolean
}

interface AgentTask {
  id: string
  parentId?: string
  rootId: string
  principalId: string
  createdBy?: number
  credentialId: number
  workloadBindingId?: number
  workloadBindingRevision?: number
  status: string
  currentCatalog: boolean
  createdAt: string
  lastReceiptAt?: string
  lastReceiptSourceId?: number
  lastReceiptAuditSequence?: number
  lastReceiptKind?: string
  lastReceiptOutcome?: string
}

interface AgentInventory {
  checkedAt: string
  canImport: boolean
  applications: AgentApplication[]
  sources: AgentSource[]
  kubernetes: {
    sourceId: string
    namespace: string
    active: boolean
    deploymentCount?: number
    observedAt?: string
  }[]
  detail?: {
    applicationId: string
    principalId: string
    principals: { id: string; status: string; expiresAt?: string }[]
    paths: AgentPath[]
    tasks: AgentTask[]
    tasksTruncated: boolean
  }
}

const props = defineProps<{ workspace: Workspace }>()
const emit = defineEmits<{ sessionExpired: [] }>()
const { href } = useScenarioContext(props.workspace.slug)
const base = workspacePath(props.workspace.slug) + '/ai-security/inventory/agents'
const inventory = ref<AgentInventory>()
const applicationId = ref('')
const principalId = ref('')
const detail = computed(() => inventory.value?.detail?.applicationId === applicationId.value ? inventory.value.detail : undefined)
const selectedApp = computed(() => inventory.value?.applications.find(app => app.id === applicationId.value))
const fileInput = ref<HTMLInputElement>()
const loading = ref(false)
const importing = ref(false)
const error = ref('')
const importError = ref('')
const importNotice = ref('')
const sourceId = ref('')
const namespace = ref('')
const sourceToken = ref('')
const updatingSource = ref(false)
const sourceError = ref('')
let loadController: AbortController | undefined
const life = new AbortController()

const coverageLabels: Record<string, string> = {
  observed_execution: '近 7 天有执行回执',
  reported: '近 7 天有来源上报',
  stale: '上报已超统计期',
  unverified: '运行覆盖待验证',
  disabled: '目录已停用',
}
const principalLabels: Record<string, string> = {
  catalog_eligible: '双向授权有效',
  disabled: '已停用',
  one_sided: '授权绑定不完整',
  lease_inactive: '租约缺失或到期',
}
const kindLabels: Record<string, string> = { model: '模型', rag: '检索', tool: '工具', document: '知识资料' }
const taskLabels: Record<string, string> = { active: '进行中', completed: '已完成', cancelled: '已停止', expired: '已到期' }
const outcomeLabels: Record<string, string> = { succeeded: '已成功', failed: '执行失败', blocked_output: '输出已阻断', unknown: '结果未知' }

function feedback(cause: unknown) {
  if (cause instanceof ApiError && cause.status === 401) emit('sessionExpired')
  return cause instanceof ApiError && (cause.status === 403 || cause.status === 409)
    ? (cause.status === 403 ? '当前角色没有盘点或导入权限。' : '此来源已有同一时间或更晚的不同快照。')
    : describeError(cause)
}

async function load() {
  loadController?.abort()
  const controller = new AbortController()
  loadController = controller
  loading.value = true
  error.value = ''
  const params = new URLSearchParams()
  if (applicationId.value) params.set('applicationId', applicationId.value)
  if (principalId.value) params.set('principalId', principalId.value)
  try {
    const result = await request<AgentInventory>(base + (params.size ? '?' + params : ''), { signal: controller.signal })
    if (!controller.signal.aborted) inventory.value = result
  } catch (cause) {
    if (!controller.signal.aborted) error.value = feedback(cause)
  } finally {
    if (!controller.signal.aborted) loading.value = false
  }
}

function selectApplication(id: string) {
  applicationId.value = id
  principalId.value = ''
  void load()
}

async function importManifest() {
  const file = fileInput.value?.files?.[0]
  if (!file || importing.value) return
  importError.value = ''
  importNotice.value = ''
  if (file.size > 64 * 1024) {
    importError.value = 'JSON 文件超过 64 KiB。'
    return
  }
  importing.value = true
  try {
    const manifest = await file.text()
    if (life.signal.aborted) return
    await request<void>(base + '/import', { method: 'POST', body: manifest, signal: life.signal })
    importNotice.value = '已保存来源快照。'
    if (fileInput.value) fileInput.value.value = ''
    await load()
  } catch (cause) {
    if (!life.signal.aborted) importError.value = feedback(cause)
  } finally {
    importing.value = false
  }
}

async function manageSource(source?: string) {
  if (updatingSource.value) return
  sourceError.value = ''
  sourceToken.value = ''
  updatingSource.value = true
  try {
    if (source) {
      await request<void>(base + '/kubernetes/' + encodeURIComponent(source) + '/revoke', { method: 'POST', signal: life.signal })
    } else {
      const issued = await request<{ token: string }>(base + '/kubernetes', {
        method: 'POST', body: JSON.stringify({ sourceId: sourceId.value.trim(), namespace: namespace.value.trim() }),
        signal: life.signal,
      })
      sourceToken.value = issued.token
      sourceId.value = ''
      namespace.value = ''
    }
    await load()
  } catch (cause) {
    if (!life.signal.aborted) sourceError.value = feedback(cause)
  } finally {
    updatingSource.value = false
  }
}

onMounted(load)
onBeforeUnmount(() => {
  life.abort()
  loadController?.abort()
})
</script>

<template>
  <div class="section-stack">
    <header class="page-header">
      <div><h1>Agent 资产与授权</h1><p>按已发布应用检查主体、知识资料、模型、工具及有来源的任务记录。</p></div>
      <button class="button button-secondary" type="button" :disabled="loading" @click="load">刷新盘点</button>
    </header>
    <nav class="agents-actions" aria-label="相关入口">
      <a class="button button-secondary" :href="href(withAIWorkflow('ai-security/inventory', 'security'))">AI 应用资产</a>
      <a class="button button-secondary" :href="href(withAIWorkflow('ai-gateway?tab=tasks', 'security'))">网关任务与委托</a>
    </nav>
    <p v-if="error" class="message message-error" role="alert">{{ error }}</p>
    <p v-if="loading" class="message" role="status">正在核对盘点范围…</p>
    <template v-if="inventory">
      <section class="panel">
        <div class="panel-heading"><h2>应用与主体</h2><p>核对时间 {{ formatDate(inventory.checkedAt) }}</p></div>
        <div class="ai-security-body">
          <div v-if="inventory.applications.length" class="agents-fields">
            <label class="field">已发布应用
              <select :value="applicationId" @change="selectApplication(($event.target as HTMLSelectElement).value)">
                <option value="">选择应用</option>
                <option v-for="app in inventory.applications" :key="app.id" :value="app.id">{{ app.name }} · {{ app.id }}</option>
              </select>
            </label>
            <label v-if="detail?.principals.length" class="field">目录主体
              <select v-model="principalId" @change="load">
                <option value="">选择主体</option>
                <option v-for="principal in detail.principals" :key="principal.id" :value="principal.id">
                  {{ principal.id }} · {{ principalLabels[principal.status] }}
                </option>
              </select>
            </label>
          </div>
          <p v-else class="empty-state">暂无已发布应用。</p>
          <p v-if="selectedApp" class="table-secondary">
            {{ coverageLabels[selectedApp.coverage] }}<template v-if="selectedApp.lastReportAt"> · 最近上报 {{ formatDate(selectedApp.lastReportAt) }}</template>
            · {{ selectedApp.hasCurrentGateway ? '已连到当前网关配置' : '当前网关配置未关联' }}
            <template v-if="selectedApp.requireTask"> · 需要任务授权</template>
          </p>
          <p v-if="detail && !detail.principals.length" class="table-secondary">该应用未关联已发布的主体。</p>
          <template v-if="detail && principalId && detail.principalId === principalId && !error">
            <h3>符合目录条件的授权路径</h3>
            <p class="table-secondary">执行时继续校验源端实际权限、任务、请求范围和数据策略。</p>
            <div v-if="detail.paths.length" class="table-scroll" role="region" aria-label="授权路径" tabindex="0">
              <table class="data-table">
                <thead><tr><th scope="col">类型</th><th scope="col">目标</th><th scope="col">执行条件</th><th scope="col">网关范围</th></tr></thead>
                <tbody><tr v-for="path in detail.paths" :key="path.kind+':'+path.id">
                  <td>{{ kindLabels[path.kind] }}</td>
                  <td>{{ path.name }} <code>{{ path.id }}</code><span v-if="path.knowledgeBaseId" class="table-secondary"> · 知识库 {{ path.knowledgeBaseId }}</span></td>
                  <td>{{ [path.taskRequired && '任务', path.highImpact && '独立审批'].filter(Boolean).join('、') || '请求校验' }}</td>
                  <td>{{ path.gatewayScoped ? '在当前范围内' : '未列入当前范围' }}</td>
                </tr></tbody>
              </table>
            </div>
            <p v-else class="empty-state">该主体没有符合当前目录条件的路径。</p>
          </template>
        </div>
      </section>

      <section class="panel">
        <div class="panel-heading"><h2>Kubernetes 采集来源</h2></div>
        <div class="ai-security-body">
          <p class="table-secondary">每个来源绑定一个命名空间。采集器只登记显式标记的 Deployment。</p>
          <form v-if="inventory.canImport" class="agents-import" @submit.prevent="manageSource()">
            <label class="field">来源名称<input v-model="sourceId" required maxlength="76" autocomplete="off"></label>
            <label class="field">命名空间<input v-model="namespace" required maxlength="63" autocomplete="off"></label>
            <button class="button button-primary" :disabled="updatingSource" type="submit">创建采集凭据</button>
          </form>
          <p v-if="sourceError" class="message message-error" role="alert">{{ sourceError }}</p>
          <label v-if="sourceToken" class="field agents-source">采集令牌仅在签发时显示
            <input :value="sourceToken" readonly spellcheck="false" autocomplete="off">
          </label>
          <button v-if="sourceToken" class="button button-secondary" type="button" @click="sourceToken = ''">隐藏令牌</button>
          <div v-if="inventory.kubernetes.length" class="table-scroll agents-source" role="region" aria-label="Kubernetes 来源范围和上报" tabindex="0">
            <table class="data-table">
              <thead><tr><th scope="col">来源</th><th scope="col">命名空间</th><th scope="col">上次上报</th><th v-if="inventory.canImport" scope="col">操作</th></tr></thead>
              <tbody><tr v-for="source in inventory.kubernetes" :key="source.sourceId">
                <td>{{ source.sourceId }} · {{ source.active ? '启用' : '已失效' }}</td>
                <td>{{ source.namespace }}</td>
                <td v-if="source.observedAt">{{ formatDate(source.observedAt) }} · {{ source.deploymentCount }} 个 Deployment 已核对</td>
                <td v-else class="table-secondary">尚无上报</td>
                <td v-if="inventory.canImport"><button v-if="source.active" type="button" class="button button-secondary" :disabled="updatingSource" @click="manageSource(source.sourceId)">撤销采集凭据</button></td>
              </tr></tbody>
            </table>
          </div>
          <p v-else class="empty-state">暂无 Kubernetes 来源。</p>
        </div>
      </section>

      <section v-if="detail" class="panel">
        <div class="panel-heading"><h2>应用近期任务</h2><p v-if="detail.tasksTruncated">显示最近 {{ detail.tasks.length }} 个任务</p></div>
        <div class="ai-security-body">
          <div v-if="detail.tasks.length" class="table-scroll" role="region" aria-label="任务归因与执行证据" tabindex="0">
            <table class="data-table">
              <thead><tr><th scope="col">任务与委托</th><th scope="col">身份</th><th scope="col">最近执行回执</th></tr></thead>
              <tbody><tr v-for="task in detail.tasks" :key="task.id">
                <td><code>{{ task.id }}</code> · {{ taskLabels[task.status] }}
                  <small class="agents-line">{{ formatDate(task.createdAt) }} · {{ task.currentCatalog ? '当前目录' : '历史目录' }}</small>
                  <small v-if="task.parentId" class="agents-line">父任务 <code>{{ task.parentId }}</code></small>
                </td>
                <td>主体 <code>{{ task.principalId }}</code><small class="agents-line">任务创建账号 {{ task.createdBy ? '#'+task.createdBy : '未记录' }}</small>
                  <small class="agents-line">当前执行凭据 #{{ task.credentialId }}
                    <template v-if="task.workloadBindingId"> · 工作负载 #{{ task.workloadBindingId }}<template v-if="task.workloadBindingRevision"> v{{ task.workloadBindingRevision }}</template></template>
                  </small>
                </td>
                <td v-if="task.lastReceiptAt">{{ kindLabels[task.lastReceiptKind || ''] }} · {{ outcomeLabels[task.lastReceiptOutcome || ''] }}
                  <small class="agents-line">{{ formatDate(task.lastReceiptAt) }} · {{ task.lastReceiptAuditSequence ? '网关审计 #'+task.lastReceiptAuditSequence : '执行点来源 #'+task.lastReceiptSourceId }}</small>
                </td>
                <td v-else class="table-secondary">暂无当前来源的匹配回执</td>
              </tr></tbody>
            </table>
          </div>
          <p v-else class="empty-state">暂无网关任务。</p>
        </div>
      </section>

      <section class="panel">
        <div class="panel-heading"><h2>外部 Agent 观察</h2></div>
        <div class="ai-security-body">
          <form v-if="inventory.canImport" class="agents-import" @submit.prevent="importManifest">
            <label class="field">导入 JSON 清单<input ref="fileInput" type="file" accept=".json,application/json" required></label>
            <button class="button button-primary" type="submit" :disabled="importing">{{ importing ? '正在导入…' : '导入来源快照' }}</button>
            <details class="agents-import-help">
              <summary>清单格式</summary>
              <p class="table-secondary">同一来源仅保存最新快照。每份最多 100 条记录，时间写真实采集时间。应用引用来自清单，经核对后可用于定位目录。</p>
              <pre class="ai-security-code">{{ JSON.stringify({sourceId: 'managed-agents', observedAt: 'YYYY-MM-DDTHH:MM:SSZ', assets: [{id: 'support-agent', name: '售后助手', platform: 'dify', environment: 'pilot', owner: '售后应用组', applicationId: 'support'}]}, null, 2) }}</pre>
            </details>
          </form>
          <p v-if="importError" class="message message-error" role="alert">{{ importError }}</p>
          <p v-if="importNotice" class="message" role="status">{{ importNotice }}</p>
          <details v-for="source in inventory.sources" :key="source.sourceId" class="agents-source">
            <summary><strong>{{ source.sourceId }}</strong> · {{ source.assets.length }} 条 · {{ source.stale ? '历史观察' : '7 天内观察' }}</summary>
            <p class="table-secondary">源端观察 {{ formatDate(source.observedAt) }} · 接收 {{ formatDate(source.receivedAt) }}
              · {{ source.sourceId.startsWith('k8s:') ? '来源创建账号' : '导入账号' }} #{{ source.importedBy }}
            </p>
            <div v-if="source.assets.length" class="table-scroll" role="region" :aria-label="source.sourceId+' 观察记录'" tabindex="0">
              <table class="data-table">
                <thead><tr><th scope="col">Agent</th><th scope="col">平台与环境</th><th scope="col">责任方</th><th scope="col">清单引用</th></tr></thead>
                <tbody><tr v-for="asset in source.assets" :key="asset.id">
                  <td>{{ asset.name }} <code>{{ asset.id }}</code></td><td>{{ asset.platform }} · {{ asset.environment }}</td><td>{{ asset.owner || '待确认' }}</td>
                  <td><button v-if="inventory.applications.some(app => app.id === asset.applicationId)" type="button" class="table-link" @click="selectApplication(asset.applicationId || '')">{{ asset.applicationId }} · 核对目录</button>
                    <span v-else>{{ asset.applicationId || '未关联' }}</span>
                  </td>
                </tr></tbody>
              </table>
            </div>
            <p v-else class="empty-state">本次快照没有 Agent 条目。</p>
          </details>
          <p v-if="!inventory.sources.length" class="empty-state">暂无外部观察来源。</p>
        </div>
      </section>
    </template>
  </div>
</template>

<style scoped>
.agents-actions, .agents-fields, .agents-import { display: flex; flex-wrap: wrap; gap: 12px; align-items: end; }
.agents-fields > .field { flex: 1 1 240px; min-width: 0; }
.agents-import-help { flex-basis: 100%; }
.agents-source { margin-top: 14px; }
.agents-line { display: block; margin-top: 4px; }
</style>
