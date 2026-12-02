<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue'
import { ApiError, describeError, formatDate, request, workspacePath, type Workspace } from './api'
import { containDialogTab } from './dialog-keyboard'
import { gatewayResponseExecutionLabels, type GatewayResponseTarget } from './ai-gateway-response'
import { matchesRuntimeInvestigation, type RuntimeEvent, type RuntimeInvestigation } from './ai-security-runtime'
import { taskStatusLabels } from './ai-gateway-tasks'

const props = defineProps<{ workspace: Workspace; sequence?: number; receipt?: RuntimeEvent; initialTarget?: GatewayResponseTarget }>()
const emit = defineEmits<{ close: []; sessionExpired: [] }>()
const gatewayBase = workspacePath(props.workspace.slug) + '/ai-gateway'
const controller = new AbortController()
const target = ref(props.initialTarget)
const loading = ref(false)
const error = ref('')
const status = ref('')
const revoking = ref(false)
const mustReadBack = ref(false)
const confirmation = ref<GatewayResponseTarget['credential']>()
const dialog = ref<HTMLDialogElement>()
const heading = ref<HTMLHeadingElement>()
const canWrite = computed(() => ['owner', 'operator'].includes(props.workspace.role))
const kindLabels: Record<string, string> = { model: '模型调用', rag: '知识检索', tool: '工具动作' }
const canRevoke = computed(() => {
  const credential = target.value?.credential
  return canWrite.value && credential?.enabled && !credential.revokedAt && !mustReadBack.value && !loading.value && !revoking.value
})
const taskHref = computed(() => target.value?.task ? '#/' + encodeURIComponent(props.workspace.slug) +
  '/ai-gateway?tab=tasks&task=' + encodeURIComponent(target.value.task.id) : '')
let trigger: HTMLElement | undefined

function displayError(cause: unknown) {
  if (cause instanceof ApiError && cause.status === 401) emit('sessionExpired')
  return describeError(cause)
}

async function load() {
  if (loading.value) return
  loading.value = true
  error.value = ''
  try {
    let next: GatewayResponseTarget | undefined
    if (props.sequence) {
      next = await request<GatewayResponseTarget>(gatewayBase + '/audit/' + props.sequence + '/response-target', { signal: controller.signal })
      if (next.auditSequence !== props.sequence) throw new Error('审计序号与所选记录不一致。')
    } else if (props.receipt) {
      const receipt = props.receipt
      const query = new URLSearchParams({ applicationId: receipt.applicationId, catalogDigest: receipt.catalogDigest })
      const result = await request<RuntimeInvestigation>(workspacePath(props.workspace.slug) + '/ai-security/runtime-evidence/' + receipt.id + '?' + query, { signal: controller.signal })
      if (!matchesRuntimeInvestigation(receipt, result)) throw new Error('响应范围与所选回执不一致。')
      next = result.responseTarget
    }
    if (controller.signal.aborted) return
    if (!next || (props.receipt && next.applicationId !== props.receipt.applicationId)) {
      target.value = undefined
      error.value = '该记录没有可核对的网关执行绑定。'
      return
    }
    target.value = next
    mustReadBack.value = false
  } catch (cause) {
    if (!controller.signal.aborted) error.value = displayError(cause)
  } finally { loading.value = false }
}

async function reviewRevoke(event: MouseEvent) {
  if (!canRevoke.value || !target.value?.credential) return
  trigger = event.currentTarget instanceof HTMLElement ? event.currentTarget : undefined
  error.value = ''
  confirmation.value = { ...target.value.credential }
  await nextTick()
  dialog.value?.showModal()
}

function returnedFromDialog() {
  confirmation.value = undefined
  const focused = trigger?.isConnected && !trigger.matches(':disabled') ? trigger : heading.value
  focused?.focus()
  trigger = undefined
}

async function revoke() {
  const credential = confirmation.value
  if (!credential || !canRevoke.value || target.value?.credential?.id !== credential.id) return
  revoking.value = true
  mustReadBack.value = true
  status.value = ''
  try {
    await request(gatewayBase + '/credentials/' + credential.id, { method: 'DELETE', signal: controller.signal })
  } catch (cause) {
    if (controller.signal.aborted) return
    status.value = '提交结果待核对。' + displayError(cause)
  } finally {
    revoking.value = false
    if (dialog.value?.open) dialog.value.close()
  }
  if (controller.signal.aborted) return
  await load()
  if (target.value?.credential?.id === credential.id && target.value.credential.revokedAt && !error.value) {
    status.value = '凭据已撤销。已核对原调用凭据的撤销时间。'
  } else if (!status.value) {
    status.value = '请重新核对原凭据的撤销状态。'
  }
}

onMounted(() => {
  if (props.sequence) heading.value?.focus()
  if (!props.initialTarget) void load()
})
onUnmounted(() => controller.abort())
</script>

<template>
  <section class="ai-security-body gateway-response" :aria-busy="loading || revoking" aria-label="网关执行与处置">
    <div class="page-actions gateway-response-heading">
      <div><h3 ref="heading" tabindex="-1">网关执行与处置</h3><p v-if="sequence">审计 #{{ sequence }}</p><p v-else-if="receipt">已核对回执 #{{ receipt.id }} 的实际网关绑定</p></div>
      <button v-if="sequence" class="button button-secondary" type="button" @click="emit('close')">关闭执行处置</button>
    </div>
    <p v-if="loading" role="status">正在核对实际调用、任务和凭据…</p>
    <p v-if="error" class="message message-error" role="alert">{{ error }}</p>
    <p v-if="status" class="table-secondary" role="status">{{ status }}</p>
    <button v-if="error || mustReadBack" class="button button-secondary response-readback" type="button" :disabled="loading || revoking" @click="load">重新核对执行绑定</button>
    <template v-if="target">
      <dl class="ai-security-facts">
        <div><dt>应用与绑定主体</dt><dd>{{ target.applicationId }} · {{ target.principalId }}</dd></div>
        <div><dt>请求与目的端</dt><dd>{{ target.requestId }} · {{ kindLabels[target.kind] || target.kind }}<span v-if="target.destination"> · {{ target.destination }}</span></dd></div>
        <div><dt>执行结果</dt><dd>{{ gatewayResponseExecutionLabels[target.executionStatus] || target.executionStatus }} · {{ formatDate(target.observedAt, true) }}<span v-if="target.reservationState === 'unknown'" class="table-secondary">当前预留仍待结算。</span></dd></div>
        <div v-if="target.task"><dt>任务</dt><dd>{{ target.task.id }} · {{ taskStatusLabels[target.task.status] || target.task.status }}<span class="table-secondary">{{ target.task.purpose }} · 修订 {{ target.task.revision }} · 状态更新时间 {{ formatDate(target.task.updatedAt, true) }}</span></dd></div>
        <div v-if="target.credential">
          <dt>当次凭据</dt>
          <dd>#{{ target.credential.id }} · {{ target.credential.name }}<span v-if="target.credential.workloadBindingId"> · 工作负载绑定 #{{ target.credential.workloadBindingId }}</span>
            <span v-if="target.credential.revokedAt" class="table-secondary">已撤销 {{ formatDate(target.credential.revokedAt, true) }}</span></dd>
        </div>
      </dl>
      <p class="table-secondary">停止任务或撤销凭据约束后续执行。已发生的外部动作、客户端收取状态和未决占额需要核对原执行来源。</p>
      <div class="page-actions">
        <a v-if="target.task && !error && !loading" :href="taskHref" class="button button-secondary">{{ canWrite && target.task.status === 'active' ? '核对并停止此任务' : '查看任务与处置记录' }}</a>
        <button v-if="canRevoke && !error" class="button button-secondary" type="button" @click="reviewRevoke">撤销当次使用的凭据</button>
      </div>
    </template>
    <dialog ref="dialog" class="app-dialog" aria-labelledby="response-revoke-title" @keydown="containDialogTab" @cancel="event => revoking && event.preventDefault()" @close="returnedFromDialog">
      <form v-if="confirmation" class="dialog-content" @submit.prevent="revoke">
        <header class="dialog-heading"><h2 id="response-revoke-title">撤销网关凭据 #{{ confirmation.id }}</h2></header>
        <div class="dialog-body"><p>{{ target?.applicationId }} · {{ confirmation.name }}</p><p>所有继续使用这枚凭据的调用会受影响。采用其他凭据的任务需单独核对。</p></div>
        <footer class="dialog-actions"><button type="button" class="button button-secondary" autofocus :disabled="revoking" @click="dialog?.close()">返回核对</button><button type="submit" class="button button-danger" :disabled="revoking">{{ revoking ? '正在撤销…' : '确认撤销凭据' }}</button></footer>
      </form>
    </dialog>
  </section>
</template>

<style scoped>
.gateway-response { display:grid; gap:12px; border-block:1px solid var(--line); overflow-wrap:anywhere; }
.gateway-response-heading { justify-content:space-between; align-items:start; }
.gateway-response-heading :is(h3,p) { margin:0; }
.response-readback { justify-self:start; }
</style>
