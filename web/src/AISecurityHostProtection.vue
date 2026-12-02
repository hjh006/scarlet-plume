<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, shallowRef } from 'vue'
import { ApiError, describeError, formatDate, request, workspacePath, type Workspace } from './api'
import Icon from './Icon.vue'
import { useScenarioContext, withAIWorkflow } from './scenario-context'
import { operationsSeverityLabels } from './security-operations'

interface Exposure {
  advisory: string
  source: string
  severity: string
  exposure: string
  binding: string
  sbomStale: boolean
  upatchId?: string
  appliedOperation?: string
  nextOperation?: string
  appliedSequence?: number
  nextSequence?: number
  shieldLink?: string
  nextShields?: boolean
}

interface NodeSnapshot {
  sourceId: number
  source: string
  assetId?: number
  observedAt: string
  receivedAt: string
  sourceRevokedAt?: string
  fresh: boolean
  fleet: {
    status: 'healthy' | 'unhealthy' | 'stale'
    trust: 'untrusted' | 'enrolled'
    lastSeen: string
    failedCheck: number
    loaded: number
    setSha256?: string
    generation?: number
    lastSeq?: number
    headSeq?: number
  }
  exposures: Exposure[]
  exposuresTruncated?: boolean
}

const props = defineProps<{ workspace: Workspace }>()
const emit = defineEmits<{ sessionExpired: [] }>()
const { href } = useScenarioContext(props.workspace.slug)
const sourcesHref = computed(() => href(withAIWorkflow('operations?tab=sources', 'security')))
const controller = new AbortController()
const data = shallowRef<{ items: NodeSnapshot[]; hasMore: boolean }>()
const loading = ref(true)
const error = ref('')
const selectedSource = ref<number>()
const selected = computed(() => data.value?.items.find(item => item.sourceId === selectedSource.value) ?? data.value?.items[0])
const findings = computed(() => selected.value?.exposures?.filter(item => item.advisory) ?? [])
const inventory = computed(() => selected.value?.exposures?.[0])
const clock = ref(Date.now())
const freshnessWindow = 10 * 60 * 1000
let clockTimer: number | undefined

const checkLabels: Record<number, string> = {
  2: '证明时效', 3: '节点与构建状态', 4: '发布链一致性', 5: '发布进度', 6: '加载集合一致性', 7: '集群证据一致性',
}
const exposureLabels: Record<string, string> = {
  shielded: '上游报告已防护', shield_pending: '防护待发布完成', shield_module_absent: '目标模块未加载',
  shield_excludes_node: '选择条件未覆盖', shield_withdrawn: '防护已撤回', exposed_no_shield: '暂无关联防护',
  unknown: '覆盖待核实',
}
const bindingLabels: Record<string, string> = {
  verified: '镜像根已匹配', declared: '按镜像声明匹配', root_mismatch: '镜像根不一致',
  no_sbom: '缺少可用 SBOM', no_image: '来源未报告镜像',
}
const operationLabels: Record<string, string> = { add: '应用', delete: '撤回' }
const linkLabels: Record<string, string> = { fixes: '已签名发布关联', manual: '上游人工关联', none: '无已知关联' }

function isFresh(node: NodeSnapshot) {
  return node.fresh && !node.sourceRevokedAt && !error.value &&
    [node.observedAt, node.fleet.lastSeen].every(value => clock.value - Date.parse(value) <= freshnessWindow)
}

function status(node: NodeSnapshot) {
  if (node.sourceRevokedAt) return { label: '来源已撤销', tone: 'status-needs_work' }
  if (error.value) return { label: '保留上次读取', tone: 'status-needs_work' }
  if (!isFresh(node)) return { label: '证据待更新', tone: 'status-needs_work' }
  if (node.fleet.status === 'healthy') return { label: '上游判定健康', tone: 'status-verified' }
  return { label: '上游检查异常', tone: 'status-critical' }
}

function coverageTone(item: Exposure, node: NodeSnapshot) {
  if (!isFresh(node)) return ''
  if (item.exposure === 'shielded') {
    return node.fleet.status === 'healthy' && node.fleet.trust === 'enrolled' && !item.sbomStale ? 'status-verified' : 'status-draft'
  }
  return item.exposure === 'exposed_no_shield' || item.exposure === 'shield_withdrawn' ? 'status-critical' : 'status-needs_work'
}

function operationLabel(operation?: string, sequence?: number) {
  return operation && operationLabels[operation] ? `${operationLabels[operation]} #${sequence ?? '—'}` : '—'
}

const eventsHref = computed(() => selected.value
  ? href(withAIWorkflow(`operations?tab=events&sourceId=${selected.value.sourceId}`, 'security'))
  : href(withAIWorkflow('operations?tab=events', 'security')))

async function load() {
  loading.value = true
  try {
    const result = await request<{ items: NodeSnapshot[]; hasMore: boolean }>(
      workspacePath(props.workspace.slug) + '/operations/host-protection/nodes', { signal: controller.signal },
    )
    if (controller.signal.aborted) return
    data.value = result
    error.value = ''
    clock.value = Date.now()
  } catch (cause) {
    if (controller.signal.aborted) return
    if (cause instanceof ApiError && cause.status === 401) emit('sessionExpired')
    else error.value = describeError(cause)
  } finally {
    if (!controller.signal.aborted) loading.value = false
  }
}

onMounted(() => {
  void load()
  clockTimer = window.setInterval(() => { clock.value = Date.now() }, 30_000)
})
onBeforeUnmount(() => {
  controller.abort()
  window.clearInterval(clockTimer)
})
</script>

<template>
  <div class="section-stack host-protection">
    <header class="page-header ai-section-masthead host-protection-hero">
      <div>
        <h1>Linux 主机防护</h1>
        <p>核对 Linux 节点状态、TPM 证明时效和临时防护覆盖。</p>
      </div>
      <div class="page-actions">
        <a class="button button-secondary" :href="sourcesHref">集成来源</a>
        <button class="button button-secondary" type="button" :disabled="loading" @click="load">
          <Icon name="automation" />{{ loading ? '正在读取…' : '刷新节点' }}
        </button>
      </div>
    </header>

    <details class="panel host-protection-tools">
      <summary>接入工具</summary>
      <div class="host-protection-tools-body">
        <p>连接器和运行脚本随接入包提供。获准的 Linux 节点负责执行临时防护。</p>
        <div class="host-protection-tools-links">
          <a class="table-link" href="/downloads/scarlet-host-protection-linux-amd64.tar.gz" download>下载 Linux x86-64 接入包</a>
          <a class="table-link" href="/downloads/scarlet-host-protection-linux-arm64.tar.gz" download>下载 Linux ARM64 接入包</a>
          <a class="table-link" href="/downloads/scarlet-host-protection-sha256.txt" download>SHA-256 校验清单</a>
          <a class="table-link" href="/downloads/host-protection.md" download>Linux 主机防护接入说明</a>
        </div>
      </div>
    </details>

    <p v-if="loading && !data" class="message" role="status">正在读取节点快照…</p>
    <p v-if="error" class="message message-error" role="alert">{{ error }}<span v-if="data"> 下方保留上次成功读取的快照。</span></p>

    <section v-if="data" class="panel" :aria-busy="loading" aria-labelledby="host-protection-nodes">
      <div class="panel-heading">
        <div>
          <h2 id="host-protection-nodes">节点快照</h2>
          <p>客户侧防护系统提供健康判定与密钥登记状态，赤翎接收快照并检查时效。</p>
        </div>
      </div>
      <div v-if="data.items.length" class="table-scroll" tabindex="0" role="region" aria-labelledby="host-protection-nodes">
        <table class="data-table host-protection-table">
          <thead>
            <tr><th scope="col">节点来源</th><th scope="col">节点状态</th><th scope="col">上游密钥登记</th><th scope="col">已报送防护数</th><th scope="col">上游最近收到证明</th></tr>
          </thead>
          <tbody>
            <tr v-for="node in data.items" :key="node.sourceId" :class="{ 'host-protection-selected': selected?.sourceId === node.sourceId }">
              <th scope="row">
                <button class="host-protection-node" type="button" :aria-pressed="selected?.sourceId === node.sourceId" aria-controls="host-protection-detail" @click="selectedSource = node.sourceId">{{ node.source }}</button>
                <span class="table-secondary">
                  来源 #{{ node.sourceId }}
                  <template v-if="node.assetId"> · <a class="table-link" :href="href(withAIWorkflow('classification/' + node.assetId, 'security'), { assetId: String(node.assetId), activityId: '' })">资产 #{{ node.assetId }}</a></template>
                </span>
              </th>
              <td><span class="badge" :class="status(node).tone">{{ status(node).label }}</span></td>
              <td><span class="badge" :class="node.fleet.trust === 'enrolled' ? 'status-draft' : 'status-needs_work'">{{ node.fleet.trust === 'enrolled' ? '上游已登记' : '上游未登记' }}</span></td>
              <td class="table-number">{{ node.fleet.loaded }} <span v-if="!isFresh(node)" class="table-secondary">历史记录</span></td>
              <td><time :datetime="node.fleet.lastSeen">{{ formatDate(node.fleet.lastSeen, true) }}</time></td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="empty-state">当前工作区尚未收到 Linux 节点快照。请核对集成来源与客户侧采集。</p>
      <p v-if="data.hasMore" class="host-protection-note table-secondary">当前展示最近 100 个来源的快照，仍有其他来源。</p>
    </section>

    <template v-if="selected">
      <section id="host-protection-detail" class="panel" aria-labelledby="host-protection-evidence">
        <div class="panel-heading">
          <div>
            <h2 id="host-protection-evidence">上游证明快照 · {{ selected.source }}</h2>
            <p v-if="selected.sourceRevokedAt">来源于 {{ formatDate(selected.sourceRevokedAt, true) }} 撤销，以下为历史记录。</p>
            <p v-else-if="!isFresh(selected)">当前缺少新鲜证据，以下为最近一次收到的快照。</p>
          </div>
          <a :href="eventsHref" class="button button-secondary">查看此来源的安全事件</a>
        </div>
        <dl class="host-protection-facts">
          <div><dt>上游快照时间</dt><dd><time :datetime="selected.observedAt">{{ formatDate(selected.observedAt, true) }}</time></dd></div>
          <div><dt>赤翎接收时间</dt><dd><time :datetime="selected.receivedAt">{{ formatDate(selected.receivedAt, true) }}</time></dd></div>
          <div v-if="selected.fleet.failedCheck"><dt>上游未通过项</dt><dd>{{ checkLabels[selected.fleet.failedCheck] || '待核对' }}</dd></div>
          <div v-if="selected.fleet.generation != null"><dt>发布代次</dt><dd>{{ selected.fleet.generation }}</dd></div>
          <div v-if="selected.fleet.lastSeq != null || selected.fleet.headSeq != null"><dt>已应用 / 发布序号</dt><dd>{{ selected.fleet.lastSeq ?? '—' }} / {{ selected.fleet.headSeq ?? '—' }}</dd></div>
          <div v-if="selected.fleet.setSha256" class="host-protection-digest"><dt>加载集合摘要（SHA-256）</dt><dd><code>{{ selected.fleet.setSha256 }}</code></dd></div>
        </dl>
      </section>

      <section class="panel" aria-labelledby="host-protection-exposure">
        <div class="panel-heading">
          <div>
            <h2 id="host-protection-exposure">漏洞暴露与临时防护</h2>
            <p v-if="inventory">软件清单（SBOM） · {{ bindingLabels[inventory.binding] || '清单绑定待核实' }}<template v-if="inventory.sbomStale"> · 扫描已过期</template></p>
            <p v-else>尚未收到软件清单和暴露明细。</p>
          </div>
        </div>
        <p v-if="findings.length && !isFresh(selected)" class="host-protection-note table-secondary">下方防护状态来自历史快照，当前覆盖待核实。</p>
        <div v-if="findings.length" class="table-scroll" tabindex="0" role="region" aria-labelledby="host-protection-exposure">
          <table class="data-table host-protection-table">
            <thead><tr><th scope="col">漏洞公告</th><th scope="col">临时防护状态</th><th scope="col">防护包与关联</th><th scope="col">节点已执行 / 发布记录</th></tr></thead>
            <tbody>
              <tr v-for="(item, index) in findings" :key="`${item.advisory}/${item.source}/${index}`">
                <th scope="row">
                  <code>{{ item.advisory }}</code>
                  <span class="table-secondary">{{ operationsSeverityLabels[item.severity.toLowerCase()] || '等级待核实' }} · {{ item.source === 'kernel' ? '内核公告' : 'SBOM 扫描' }}</span>
                </th>
                <td><span class="badge" :class="coverageTone(item, selected)">{{ exposureLabels[item.exposure] || '覆盖待核实' }}</span></td>
                <td>
                  <code v-if="item.upatchId">{{ item.upatchId }}</code><span v-else>—</span>
                  <span v-if="item.shieldLink" class="table-secondary">{{ linkLabels[item.shieldLink] || '关联依据待核实' }}</span>
                </td>
                <td>
                  {{ operationLabel(item.appliedOperation, item.appliedSequence) }} / {{ operationLabel(item.nextOperation, item.nextSequence) }}
                  <span v-if="item.nextOperation === 'delete' && (item.nextSequence ?? 0) > (item.appliedSequence ?? 0)" class="table-secondary">撤回已发布，等待节点执行</span>
                  <span v-else-if="item.nextOperation === 'add' && item.nextShields === false && item.exposure === 'shielded' && (item.nextSequence ?? 0) > (item.appliedSequence ?? 0)" class="table-secondary">下一发布未关联此公告，请核对持续覆盖</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else-if="inventory?.exposure === 'none' && !inventory.sbomStale && isFresh(selected)" class="empty-state">上游在此次已检查范围内未报告受影响项。</p>
        <p v-else class="empty-state">{{ inventory ? '当前漏洞暴露范围待核实。' : '当前快照未包含漏洞暴露结果。' }}</p>
        <p v-if="selected.exposuresTruncated" class="host-protection-note table-secondary">来源仅发送部分漏洞明细。请在客户侧防护系统核对完整结果。</p>
      </section>
    </template>
  </div>
</template>

<style scoped>
.host-protection > .page-header { margin-block-end: 0; }
.host-protection-tools summary {
  min-height: 44px;
  padding: var(--card-block) var(--card-inline);
  cursor: pointer;
  font-weight: 650;
}
.host-protection-tools-body { padding: 0 var(--card-inline) var(--card-block); }
.host-protection-tools-body p { margin: 0; color: var(--secondary); }
.host-protection-tools-links { display: flex; flex-wrap: wrap; gap: 0 16px; }
.host-protection-tools-links a { display: inline-flex; align-items: center; min-height: 44px; }
.host-protection-table { min-width: 660px; table-layout: fixed; }
.host-protection-table :is(th, td) { overflow-wrap: anywhere; vertical-align: top; }
.host-protection-table th:first-child { width: 25%; }
.host-protection-selected { background: var(--accent-soft); }
.host-protection-node {
  display: inline-block;
  max-width: 100%;
  min-height: 36px;
  padding: 4px 0;
  border: 0;
  background: transparent;
  color: var(--accent);
  font: inherit;
  font-weight: 650;
  text-align: start;
  overflow-wrap: anywhere;
  cursor: pointer;
}
.host-protection-node:is(:hover, [aria-pressed='true']) { text-decoration: underline; text-underline-offset: .22em; }
.host-protection-facts {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 12rem), 1fr));
  gap: 14px 20px;
  margin: 0;
  padding: 0 var(--card-inline) var(--card-block);
}
.host-protection-facts dt { color: var(--secondary); font-size: var(--type-meta); }
.host-protection-facts dd { margin: 4px 0 0; overflow-wrap: anywhere; }
.host-protection-digest { grid-column: 1 / -1; }
.host-protection-note { margin: 0; padding: var(--card-block) var(--card-inline); }
</style>
