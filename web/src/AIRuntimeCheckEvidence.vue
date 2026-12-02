<script setup lang="ts">
import PaginationBar from './PaginationBar.vue'
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { ApiError, describeError, formatDate, mutationNeedsReadback, request, workspacePath } from './api'
import { aiDecision, aiDecisionLabel, aiString } from './ai-security'
import {
  RuntimeEvidenceScopeError, canCiteRuntimeRetest, currentRuntimeBinding, isRuntimeDenialReceipt, matchesRuntimeApplicationScope,
  readRuntimeCheckIntent, runtimeApplicationScope, runtimeEvidenceQuery,
  type RuntimeActivityBinding, type RuntimeApplicationScope, type RuntimeEvent, type RuntimeEvidencePage,
} from './ai-security-runtime'
import type { CheckDetail } from './workflow'

type EvidenceUse = 'observation' | 'retest'

const props = defineProps<{ workspaceSlug: string; check: CheckDetail; apiUrl: string; disabled: boolean }>()
const emit = defineEmits<{ saved: [message: string]; refresh: []; sessionExpired: [] }>()
const active = new AbortController()
const base = workspacePath(props.workspaceSlug)
const details = ref<HTMLDetailsElement>()
const rawIntent = ref(window.location.hash.split('?')[1] ?? '')
const routeIntent = computed(() => readRuntimeCheckIntent(rawIntent.value))
const focusingReceipt = ref(new URLSearchParams(rawIntent.value).has('receiptId'))
const selectedReceipt = ref<RuntimeEvent>()
const started = ref(false)
const loading = ref(false)
const saving = ref<number>()
const savingKind = ref<EvidenceUse>()
const needsReadback = ref<{ id: number; kind: EvidenceUse }>()
const error = ref('')
const scope = ref<RuntimeApplicationScope>()
const bindingRevision = ref(0)
const page = ref<RuntimeEvidencePage>()
const currentCursor = ref('')
const previousCursors = ref<string[]>([])
const linkedDuringVisit = ref<number[]>([])
let readRequest: AbortController | undefined

const reference = (id: number) => 'runtime-receipt:' + id
const hasEvidence = (check: CheckDetail, id: number, kind?: EvidenceUse) => check.evidence.some(evidence =>
  evidence.sourceSystem === 'scarlet-ai-runtime-linked' && evidence.sourceRecord === reference(id) && (!kind || evidence.kind === kind))
const alreadyLinked = (id: number) => linkedDuringVisit.value.includes(id) || hasEvidence(props.check, id)
const candidates = computed(() => page.value?.events.filter(event =>
  !alreadyLinked(event.id)) ?? [])
const displayedReceipts = computed(() => focusingReceipt.value ? selectedReceipt.value ? [selectedReceipt.value] : [] : candidates.value)

const kinds: Record<string, string> = { rag: '知识检索', model: '模型请求', tool: '工具动作', output: '模型输出' }
const stages: Record<string, string> = { decision: '策略决策', prepared: '执行前准备', completed: '执行后回执' }
const execution: Record<string, string> = {
  not_attempted: '未发起上游动作', succeeded: '来源报告执行成功', failed: '来源报告执行失败',
  unknown: '执行状态未知', blocked_output: '输出已阻止',
}

function reason(event: RuntimeEvent) {
  const code = aiString(aiDecision(event.record ?? {}), 'code')
  return /^[a-z0-9_]{1,80}$/.test(code) ? code : ''
}

function showError(cause: unknown) {
  if (active.signal.aborted) return
  if (cause instanceof ApiError && cause.status === 401) emit('sessionExpired')
  else error.value = cause instanceof RuntimeEvidenceScopeError ? cause.message : describeError(cause)
}

async function load(before = '', history?: string[]) {
  if (loading.value || saving.value || props.disabled) return
  const operation = new AbortController()
  readRequest = operation
  started.value = true
  loading.value = true
  error.value = ''
  const activity = props.check.activity
  const appliedScope = scope.value
  const options = { signal: operation.signal }
  try {
    if (!activity || activity.kind !== 'ai') throw new RuntimeEvidenceScopeError('当前检查没有关联 AI 使用活动。')
    const unresolved = needsReadback.value
    if (unresolved) {
      const confirmed = await request<CheckDetail>(props.apiUrl, options)
      if (operation.signal.aborted) return
      if (confirmed.id !== props.check.id || confirmed.assetId !== props.check.assetId ||
          confirmed.activity?.id !== activity.id || !Array.isArray(confirmed.evidence)) {
        throw new RuntimeEvidenceScopeError('返回的检查与当前活动或资产不一致。')
      }
      if (hasEvidence(confirmed, unresolved.id, unresolved.kind)) {
        linkedDuringVisit.value.push(unresolved.id)
        emit('saved', unresolved.kind === 'retest' ? '已引用运行回执作为复测证据。' : '已引用运行回执。')
      } else if (!confirmed.canAddEvidence) {
        emit('refresh')
        return
      }
      needsReadback.value = undefined
    }

    const intent = routeIntent.value
    if (focusingReceipt.value && (!intent || intent.activityId !== activity.id || intent.assetId !== props.check.assetId)) {
      throw new RuntimeEvidenceScopeError('待核对的回执链接与当前检查的活动或资产不一致。')
    }
    const state = await request<RuntimeActivityBinding>(base + '/activities/' + activity.id + '/ai-application', options)
    if (operation.signal.aborted) return
    const binding = currentRuntimeBinding(state, activity.id, props.check.assetId)
    const nextScope = runtimeApplicationScope(new URLSearchParams({
      applicationId: binding.applicationId, catalogDigest: binding.catalogDigest,
    }).toString())!
    if (history && (nextScope.applicationId !== appliedScope?.applicationId ||
        nextScope.catalogDigest !== appliedScope.catalogDigest || binding.revision !== bindingRevision.value)) {
      throw new RuntimeEvidenceScopeError('应用关联已更新，请刷新回执后重新选择。')
    }
    if (focusingReceipt.value && intent) {
      if (intent.applicationId !== nextScope.applicationId || intent.catalogDigest !== nextScope.catalogDigest) {
        throw new RuntimeEvidenceScopeError('当前应用关联已变化，请从运行回执重新选择。')
      }
      const result = await request<RuntimeEvent>(props.apiUrl + '/ai-runtime-evidence/' + intent.receiptId, options)
      if (operation.signal.aborted) return
      if (result?.id !== intent.receiptId || !isRuntimeDenialReceipt(result, nextScope)) {
        throw new RuntimeEvidenceScopeError('返回记录与所选拒绝回执不一致。')
      }
      selectedReceipt.value = result
      page.value = undefined
      scope.value = nextScope
      return
    }
    const query = runtimeEvidenceQuery({ sourceId: '', kind: '', outcome: '' }, before, nextScope)
    const result = await request<RuntimeEvidencePage>(base + '/ai-security/runtime-evidence?' + query, options)
    if (operation.signal.aborted) return
    if (!Array.isArray(result?.sources) || !Array.isArray(result.events) ||
        (result.requests !== undefined && !Array.isArray(result.requests)) ||
        !matchesRuntimeApplicationScope(nextScope, result) ||
        result.events.some(event => !Number.isSafeInteger(event.id) || event.id < 1) ||
        (result.hasMore && (typeof result.nextCursor !== 'string' || !result.nextCursor || result.nextCursor === before))) {
      throw new RuntimeEvidenceScopeError('回执列表与当前应用或发布版本不一致。')
    }
    page.value = result
    scope.value = nextScope
    bindingRevision.value = binding.revision
    currentCursor.value = before
    previousCursors.value = history ?? []
  } catch (cause) {
    if (operation.signal.aborted) return
    selectedReceipt.value = undefined
    page.value = undefined
    scope.value = undefined
    previousCursors.value = []
    showError(cause)
  } finally {
    if (!operation.signal.aborted) loading.value = false
  }
}

function onToggle(event: Event) {
  if ((event.currentTarget as HTMLDetailsElement).open && !started.value) void load()
}

function nextPage() {
  if (page.value?.hasMore) void load(page.value.nextCursor, [...previousCursors.value, currentCursor.value])
}

function previousPage() {
  const before = previousCursors.value.at(-1)
  if (before !== undefined) void load(before, previousCursors.value.slice(0, -1))
}

function browseReceipts() {
  focusingReceipt.value = false
  selectedReceipt.value = undefined
  void load()
}

function refreshIntent() {
  const next = window.location.hash.split('?')[1] ?? ''
  if (next === rawIntent.value) return
  rawIntent.value = next
  const focus = new URLSearchParams(next).has('receiptId')
  if (!focus && !focusingReceipt.value) return
  readRequest?.abort()
  loading.value = false
  selectedReceipt.value = undefined
  page.value = undefined
  focusingReceipt.value = focus
  if (focus && details.value) details.value.open = true
  if (details.value?.open) void load()
}

async function adopt(id: number, kind: EvidenceUse = 'observation') {
  const event = focusingReceipt.value ? selectedReceipt.value : candidates.value.find(event => event.id === id)
  if (props.disabled || loading.value || saving.value || needsReadback.value || !event || event.id !== id || alreadyLinked(id) ||
      (kind === 'retest' && !canCiteRuntimeRetest(props.check, event))) return
  saving.value = id
  savingKind.value = kind
  error.value = ''
  try {
    await request(props.apiUrl + '/ai-runtime-evidence', {
      method: 'POST', signal: active.signal, body: JSON.stringify(kind === 'retest' ? { receiptId: id, kind } : { receiptId: id }),
    })
    if (active.signal.aborted) return
    linkedDuringVisit.value.push(id)
    emit('saved', kind === 'retest' ? '已引用运行回执作为复测证据。' : '已引用运行回执。')
  } catch (cause) {
    if (!active.signal.aborted && mutationNeedsReadback(cause, true)) needsReadback.value = { id, kind }
    showError(cause)
  } finally {
    saving.value = undefined
    savingKind.value = undefined
  }
}

onMounted(() => {
  window.addEventListener('hashchange', refreshIntent)
  if (focusingReceipt.value && details.value) {
    details.value.open = true
    void load()
  }
})
onBeforeUnmount(() => {
  window.removeEventListener('hashchange', refreshIntent)
  readRequest?.abort()
  active.abort()
})
</script>

<template>
  <details ref="details" class="runtime-check-evidence" @toggle="onToggle">
    <summary>从应用运行回执取证</summary>
    <div class="runtime-check-body" :aria-busy="loading || Boolean(saving)">
      <p class="field-hint">引用当前应用关联的来源回执，交由独立人员核对。</p>
      <p v-if="focusingReceipt && routeIntent" class="field-hint">待核对回执 #{{ routeIntent.receiptId }}。确认内容后选择如何引用。</p>
      <p v-if="scope" class="field-hint">
        应用 {{ scope.applicationId }} · 目录 <code :title="scope.catalogDigest">{{ scope.catalogDigest.slice(0, 12) }}</code>
      </p>
      <p v-if="loading" role="status">正在核对检查及运行回执…</p>
      <p v-if="error" class="message message-error" role="alert">{{ error }}</p>

      <div class="runtime-check-actions">
        <button type="button" class="button button-secondary" :disabled="disabled || loading || Boolean(saving)" @click="load()">
          {{ needsReadback || focusingReceipt ? '重新核对检查与回执' : '刷新回执' }}
        </button>
        <button v-if="focusingReceipt" type="button" class="button button-secondary"
                :disabled="disabled || loading || Boolean(saving) || Boolean(needsReadback)" @click="browseReceipts">查看本应用其他回执</button>
      </div>
      <ul v-if="displayedReceipts.length" class="runtime-check-list" aria-label="可引用的应用运行回执">
        <li v-for="event in displayedReceipts" :key="event.id">
          <div class="runtime-check-facts">
            <strong>回执 #{{ event.id }} · {{ kinds[event.kind] || '运行回执' }} · {{ stages[event.stage] || '阶段待核对' }}</strong>
            <p class="field-hint">
              <time :datetime="event.occurredAt">{{ formatDate(event.occurredAt, true) }}</time>
              · {{ aiDecisionLabel({ outcome: event.outcome }) }}
              <template v-if="execution[event.executionStatus]"> · {{ execution[event.executionStatus] }}</template>
            </p>
            <p v-if="reason(event)" class="field-hint">决策代码 <code>{{ reason(event) }}</code></p>
          </div>
          <p v-if="alreadyLinked(event.id)" class="field-hint" role="status">本检查已引用该回执。</p>
          <div v-else class="runtime-check-actions">
            <button type="button" class="button button-secondary"
                    :aria-label="focusingReceipt ? '引用所选回执' : '引用回执 #' + event.id"
                    :disabled="disabled || loading || Boolean(saving) || Boolean(needsReadback)" @click="adopt(event.id)">
              {{ saving === event.id && savingKind === 'observation' ? '正在引用…' : focusingReceipt ? '引用所选回执' : '引用回执' }}
            </button>
            <button v-if="canCiteRuntimeRetest(check, event)" type="button" class="button button-secondary" :aria-label="'引用为复测 #' + event.id"
                    :disabled="disabled || loading || Boolean(saving) || Boolean(needsReadback)" @click="adopt(event.id, 'retest')">
              {{ saving === event.id && savingKind === 'retest' ? '正在引用…' : '引用为复测' }}
            </button>
          </div>
        </li>
      </ul>
      <p v-else-if="page && !loading && !error" class="field-hint">本页没有可引用的回执。</p>
      <PaginationBar v-if="page && (page.hasMore || previousCursors.length)" label="检查回执分页"
        :previous-disabled="disabled || loading || Boolean(saving) || Boolean(needsReadback) || !previousCursors.length"
        :next-disabled="disabled || loading || Boolean(saving) || Boolean(needsReadback) || !page.hasMore"
        @previous="previousPage" @next="nextPage">
        <strong>第 {{ previousCursors.length+1 }} 页</strong> · 本页 {{ page.events.length }} 条回执
      </PaginationBar>
    </div>
  </details>
</template>

<style scoped>
.runtime-check-evidence { border-block: 1px solid var(--line); }
.runtime-check-evidence summary { min-height: 44px; padding: 12px 0; font-weight: 600; cursor: pointer; }
.runtime-check-body { display: grid; gap: 8px; padding-bottom: 12px; overflow-wrap: anywhere; }
.runtime-check-body p, .runtime-check-list { margin: 0; }
.runtime-check-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.runtime-check-list { list-style: none; padding: 0; }
.runtime-check-list li { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: 12px; padding: 12px 0; border-top: 1px solid var(--line); }
.runtime-check-facts { min-width: 0; overflow-wrap: anywhere; }
.runtime-check-body .button { min-height: 44px; }
@media (max-width: 600px) {
  .runtime-check-list li { grid-template-columns: minmax(0, 1fr); }
  .runtime-check-list .button { justify-self: start; }
}
</style>
