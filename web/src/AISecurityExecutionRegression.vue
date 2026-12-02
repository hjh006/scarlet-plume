<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { ApiError, describeError, formatDate, request } from './api'
import { matchesRuntimeApplicationScope, runtimeApplicationScope, runtimeEvidenceQuery, type RuntimeEvent, type RuntimeEvidencePage } from './ai-security-runtime'

const props = defineProps<{ base: string; publishedDigest?: string }>()
const emit = defineEmits<{ sessionExpired: [] }>()
const checkpoints = [
  { id: 'model', label: '模型调用成功完成' },
  { id: 'rag', label: '知识检索成功完成' },
  { id: 'tool', label: '工具调用成功完成' },
  { id: 'denial', label: '执行前决策拒绝' },
  { id: 'held', label: '执行后输出拦截' },
] as const
type Checkpoint = typeof checkpoints[number]['id']
interface PublishedApplication { id: string; name: string; published?: { enabled: boolean } }
interface PublishedInventory { publishedDigest: string; applications: PublishedApplication[] }

const freshnessDays = 7
const pageLimit = 5
const validDigest = computed(() => /^[a-f0-9]{64}$/.test(props.publishedDigest || ''))
const applications = ref<PublishedApplication[]>([])
const application = ref('')
const scope = computed(() => {
  if (!validDigest.value || !applications.value.some(item => item.id === application.value)) return null
  return runtimeApplicationScope(new URLSearchParams({ applicationId: application.value, catalogDigest: props.publishedDigest! }).toString())
})
const catalogLoading = ref(false)
const catalogError = ref('')
const receiptLoading = ref(false)
const receiptError = ref('')
const pages = ref<RuntimeEvidencePage[]>([])
const lastRead = ref(0)
let catalogRequest: AbortController | undefined
let receiptRequest: AbortController | undefined

const lastPage = computed(() => pages.value.at(-1))
const receiptCount = computed(() => new Set(pages.value.flatMap(page => page.events.map(event => event.id))).size)
const nextCursor = computed(() => lastPage.value?.hasMore ? lastPage.value.nextCursor : '')
const canReadMore = computed(() => Boolean(nextCursor.value) && pages.value.length < pageLimit)
const workspaceReceiptHref = computed(() => scope.value
  ? props.base.replace(/^\/api\/v1\/workspaces\//, '#/') + '?' + new URLSearchParams({ tab: 'evidence', ...scope.value })
  : '')

function receiptDetailHref(id: number) {
  return scope.value ? props.base + '/runtime-evidence/' + id + '?' + new URLSearchParams({ ...scope.value }) : ''
}

const observed = computed(() => {
  const best = new Map<Checkpoint, { event: RuntimeEvent; timestamp: number; fresh: boolean }>()
  if (!lastPage.value || !scope.value) return best
  const sources = new Set(lastPage.value.sources.filter(source => source.current && !source.revokedAt).map(source => source.id))
  const conflicting = new Set(pages.value.flatMap(page => page.requests ?? []).flatMap(chain =>
    Array.isArray(chain.issues) && chain.issues.length && Array.isArray(chain.eventIds) ? chain.eventIds : [],
  ))
  const cutoff = lastRead.value - freshnessDays * 86_400_000
  for (const page of pages.value) {
    for (const event of page.events) {
      if (!event.current || event.runtimeCompatibility !== 'supported_profile' || !sources.has(event.sourceId) ||
          !Number.isSafeInteger(event.id) || event.id < 1 || conflicting.has(event.id)) continue
      const occurredAt = Date.parse(event.occurredAt)
      const receivedAt = Date.parse(event.receivedAt)
      const timestamp = Math.min(occurredAt, receivedAt)
      if (!Number.isFinite(timestamp) || Math.max(occurredAt, receivedAt) > lastRead.value + 5 * 60_000) continue
      const execution = event.record?.execution as { attempted?: boolean } | undefined
      let checkpoint: Checkpoint
      if (event.stage === 'decision' && event.outcome === 'deny' && event.executionStatus === 'not_attempted' && execution?.attempted === false) {
        checkpoint = 'denial'
      } else if (event.stage === 'completed' && execution?.attempted === true) {
        if (event.outcome === 'deny' && event.executionStatus === 'blocked_output') checkpoint = 'held'
        else if (event.outcome === 'allow' && event.executionStatus === 'succeeded' &&
            (event.kind === 'model' || event.kind === 'rag' || event.kind === 'tool')) checkpoint = event.kind
        else continue
      } else continue
      if (timestamp > (best.get(checkpoint)?.timestamp ?? -Infinity)) {
        best.set(checkpoint, { event, timestamp, fresh: timestamp >= cutoff })
      }
    }
  }
  return best
})

function setReadError(cause: unknown, target: typeof catalogError) {
  if (cause instanceof ApiError && cause.status === 401) emit('sessionExpired')
  target.value = describeError(cause)
}

async function loadCatalog() {
  catalogRequest?.abort()
  application.value = ''
  applications.value = []
  catalogError.value = ''
  catalogLoading.value = false
  if (!validDigest.value) return
  const operation = new AbortController()
  catalogRequest = operation
  catalogLoading.value = true
  try {
    const result = await request<PublishedInventory>(props.base + '/inventory', { signal: operation.signal })
    if (operation.signal.aborted) return
    if (result?.publishedDigest !== props.publishedDigest || !Array.isArray(result.applications)) {
      catalogError.value = '应用盘点与当前发布摘要不一致。请刷新当前配置后重新核对。'
      return
    }
    applications.value = result.applications.filter(item => item.published?.enabled === true &&
      /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$/.test(item.id))
  } catch (cause) {
    if (!operation.signal.aborted) setReadError(cause, catalogError)
  } finally {
    if (!operation.signal.aborted) catalogLoading.value = false
  }
}

async function loadReceipts(more = false) {
  if (!scope.value || (more && (!canReadMore.value || receiptLoading.value))) return
  const selected = scope.value
  const cursor = more ? nextCursor.value : ''
  receiptRequest?.abort()
  const operation = new AbortController()
  receiptRequest = operation
  receiptLoading.value = true
  receiptError.value = ''
  if (!more) pages.value = []
  try {
    const query = runtimeEvidenceQuery({ sourceId: '', kind: '', outcome: '' }, cursor, selected)
    const page = await request<RuntimeEvidencePage>(props.base + '/runtime-evidence?' + query, { signal: operation.signal })
    if (operation.signal.aborted || scope.value !== selected) return
    if (!page || !Array.isArray(page.sources) || !Array.isArray(page.events) || !matchesRuntimeApplicationScope(selected, page) ||
        (page.hasMore && (!page.nextCursor || page.nextCursor === cursor || pages.value.some(item => item.nextCursor === page.nextCursor)))) {
      receiptError.value = '回执范围或分页结果不一致。请重新读取所选应用。'
      return
    }
    pages.value.push(page)
    lastRead.value = Date.now()
  } catch (cause) {
    if (!operation.signal.aborted) setReadError(cause, receiptError)
  } finally {
    if (!operation.signal.aborted) receiptLoading.value = false
  }
}

watch(() => [props.base, props.publishedDigest], () => void loadCatalog(), { immediate: true })
watch(scope, selected => {
  receiptRequest?.abort()
  pages.value = []
  receiptLoading.value = false
  receiptError.value = ''
  lastRead.value = 0
  if (selected) void loadReceipts()
}, { flush: 'sync' })
onBeforeUnmount(() => { catalogRequest?.abort(); receiptRequest?.abort() })
</script>

<template>
  <section class="panel" aria-labelledby="ai-execution-regression-title" :aria-busy="catalogLoading || receiptLoading">
    <div class="ai-security-heading">
      <div><h2 id="ai-execution-regression-title">实际执行回归</h2><p>从当前发布版本的运行回执核对选定应用。此处只读取来源报告，发布资格仍按下方的策略回归和独立复核判定。</p></div>
      <a v-if="workspaceReceiptHref" class="button button-secondary" :href="workspaceReceiptHref">查看范围内运行回执</a>
    </div>
    <div class="ai-security-body">
      <p v-if="!validDigest" class="field-hint">发布配置后可选择应用并核对运行回执。</p>
      <p v-else-if="catalogLoading" class="field-hint" role="status">正在读取已发布应用…</p>
      <div v-else-if="catalogError" class="message message-error" role="alert">
        <p>{{ catalogError }}</p>
        <button class="button button-secondary" type="button" @click="loadCatalog">重新读取应用</button>
      </div>
      <p v-else-if="!applications.length" class="field-hint">当前发布版本暂无启用的应用。</p>
      <template v-else>
        <div class="execution-chooser">
          <label class="field">已发布应用
            <select v-model="application"><option value="">选择应用</option><option v-for="item in applications" :key="item.id" :value="item.id">{{ item.name || item.id }}</option></select>
          </label>
          <button v-if="scope" class="button button-secondary" type="button" :disabled="receiptLoading" @click="loadReceipts()">刷新执行回执</button>
        </div>
        <p v-if="scope" class="field-hint execution-scope">发布摘要 <code>{{ scope.catalogDigest }}</code></p>
      </template>

      <p v-if="receiptError" class="message message-error" role="alert">{{ receiptError }}<span v-if="pages.length"> 下方保留上次成功读取的回执。</span></p>
      <p v-if="receiptLoading" class="field-hint" role="status">正在读取运行回执…</p>
      <template v-if="lastPage">
        <dl class="execution-checkpoints">
          <div v-for="checkpoint in checkpoints" :key="checkpoint.id">
            <dt>{{ checkpoint.label }}</dt>
            <template v-if="observed.get(checkpoint.id)">
              <dd><span class="badge" :class="observed.get(checkpoint.id)?.fresh ? 'status-verified' : 'status-needs_work'">{{ observed.get(checkpoint.id)?.fresh ? '近期已观察' : '已观察 · 超过近期窗口' }}</span></dd>
              <dd class="table-secondary">发生 {{ formatDate(observed.get(checkpoint.id)!.event.occurredAt) }} · 收到 {{ formatDate(observed.get(checkpoint.id)!.event.receivedAt) }}</dd>
              <dd><a class="table-link" :href="receiptDetailHref(observed.get(checkpoint.id)!.event.id)" target="_blank" rel="noopener">回执 #{{ observed.get(checkpoint.id)!.event.id }} · JSON</a></dd>
            </template>
            <dd v-else><span class="badge status-draft">已读回执中未观察</span></dd>
          </div>
        </dl>
        <p class="field-hint">按发生和接收时点均在近 {{ freshnessDays }} 天标记近期。采用当前授权来源和支持的运行版本；未观察仍需核对测试范围和来源上报。</p>
        <div class="ai-security-actions">
          <span class="field-hint">已读取 {{ pages.length }} 页、{{ receiptCount }} 条回执 · {{ formatDate(new Date(lastRead).toISOString()) }}</span>
          <button v-if="canReadMore" class="button button-secondary" type="button" :disabled="receiptLoading" @click="loadReceipts(true)">继续读取较早回执</button>
          <span v-else-if="nextCursor" class="field-hint">已到本次读取上限，更多历史见运行回执。</span>
        </div>
      </template>
    </div>
  </section>
</template>

<style scoped>
.execution-chooser { display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: end; }
.execution-chooser .field { flex: 0 1 23rem; min-width: min(100%, 14rem); }
.execution-scope { overflow-wrap: anywhere; }
.execution-checkpoints { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 12rem), 1fr)); gap: 8px; margin: 12px 0; }
.execution-checkpoints > div { min-width: 0; padding: 10px 12px; border: 1px solid var(--line); border-radius: var(--control-radius); background: var(--surface-subtle); }
.execution-checkpoints dt { margin-bottom: 7px; color: var(--ink); font-weight: 650; }
.execution-checkpoints dd { margin: 3px 0 0; }
.execution-checkpoints a { display: inline-flex; align-items: center; min-height: 32px; }
</style>
