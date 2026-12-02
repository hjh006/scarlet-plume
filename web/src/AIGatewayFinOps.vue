<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { ApiError, describeError, formatDate, mutationNeedsReadback, request, workspacePath } from './api'
import { gatewayDollars, gatewayMicros } from './ai-gateway'

const props = defineProps<{ workspaceSlug: string }>()
const emit = defineEmits<{ sessionExpired: [] }>()
const base = workspacePath(props.workspaceSlug) + '/ai-gateway/finops'
const abort = new AbortController()

interface ProviderUsage {
  source: string
  inputTokens: number
  outputTokens: number
  totalTokens: number
  responseIdHash?: string
}
interface InvoiceLine {
  statementRef: string
  lineRef: string
  currency: string
  amountMicros: number
  documentSha256?: string
  matchBasis: string
  recordedBy: number
  recordedAt: string
}
interface Call {
  reservationId: string
  requestId: string
  parentRequestId?: string
  attempt: number
  applicationId: string
  modelId: string
  provider: string
  providerId: string
  state: string
  createdAt: string
  reservedMicros: number
  chargedQuoteMicros: number | null
  attempted: boolean | null
  providerUsage: ProviderUsage | null
  usagePriceEstimateMicros: number | null
  invoice: InvoiceLine | null
  reconciliation: string
  invoiceDeltaMicros: number | null
}
interface Page { items: Call[]; nextCursor?: string }

const page = ref<Page>()
const query = ref('')
const appliedQuery = ref('')
const cursor = ref('')
const history = ref<string[]>([])
const loading = ref(false)
const saving = ref(false)
const pageError = ref('')
const formError = ref('')
const feedback = ref('')
const selected = ref<Call>()
const invoice = ref(blankInvoice())

function blankInvoice() {
  return { statementRef: '', lineRef: '', currency: 'USD', amount: '', documentSha256: '', providerResponseId: '' }
}

function amount(micros: number, currency = 'USD') {
  return currency + ' ' + (micros < 0 ? '−' : '') + gatewayDollars(Math.abs(micros))
}
function parseAmount(value: string) {
  const negative = value.startsWith('-')
  try {
    const magnitude = gatewayMicros(negative ? value.slice(1) : value)
    if (magnitude <= 1_000_000_000_000_000) return negative ? -magnitude : magnitude
  } catch {
    return undefined
  }
}

const reconciliationLabel: Record<string, string> = {
  invoice_missing: '未登记账单',
  currency_not_comparable: '币种不同',
  usage_missing: '缺少用量估算',
  amount_difference: '金额有差异',
  amount_match: '金额一致',
}
function handleError(cause: unknown) {
  if (cause instanceof ApiError && cause.status === 401) emit('sessionExpired')
  return describeError(cause)
}
async function load(before = cursor.value, requestID = appliedQuery.value) {
  if (loading.value) return false
  loading.value = true
  pageError.value = ''
  try {
    const params = new URLSearchParams()
    if (before) params.set('before', before)
    if (requestID) params.set('requestId', requestID)
    const latest = await request<Page>(base + (params.size ? '?' + params : ''), { signal: abort.signal })
    page.value = latest
    cursor.value = before
    appliedQuery.value = requestID
    const refreshed = latest.items.find(item => item.reservationId === selected.value?.reservationId)
    if (refreshed?.invoice) {
      clearSelection()
      feedback.value = '已读取所选请求的登记账单。'
    }
    return true
  } catch (cause) {
    if (!abort.signal.aborted) pageError.value = handleError(cause)
    return false
  } finally {
    loading.value = false
  }
}
async function search() {
  clearSelection()
  feedback.value = ''
  if (await load('', query.value)) history.value = []
}
async function next() {
  const target = page.value?.nextCursor
  const current = cursor.value
  if (target && await load(target)) {
    clearSelection()
    history.value.push(current)
  }
}
async function previous() {
  const target = history.value.at(-1)
  if (target !== undefined && await load(target)) {
    clearSelection()
    history.value.pop()
  }
}
function select(call: Call) {
  invoice.value = blankInvoice()
  selected.value = call
  formError.value = ''
  feedback.value = ''
}
function clearSelection() {
  selected.value = undefined
  invoice.value = blankInvoice()
  formError.value = ''
}
async function record() {
  const call = selected.value
  if (!call || saving.value) return
  const { amount: input, ...fields } = invoice.value
  const amountMicros = parseAmount(input)
  if (amountMicros === undefined) {
    formError.value = '请输入六位小数以内的账单金额，支持零金额及负数。'
    return
  }
  saving.value = true
  formError.value = ''
  try {
    await request(base + '/' + encodeURIComponent(call.reservationId) + '/invoice', {
      method: 'PUT', body: JSON.stringify({ ...fields, amountMicros }), signal: abort.signal,
    })
    clearSelection()
    feedback.value = '已登记账单行。'
    await load()
  } catch (cause) {
    if (!abort.signal.aborted) {
      formError.value = mutationNeedsReadback(cause)
        ? '登记结果待核对。可使用同一账单行重试，或刷新列表读取服务端记录。'
        : handleError(cause)
    }
  } finally {
    saving.value = false
  }
}

onMounted(() => void load())
onUnmounted(() => abort.abort())
</script>

<template>
  <section class="panel">
    <div class="ai-security-heading">
      <div>
        <h2>网关用量与账单对账</h2>
        <p>核对预算占额、上游返回的用量、按调用时费率估算的金额，以及负责人从原始账单登记的金额。</p>
      </div>
      <button type="button" class="button button-secondary" :disabled="loading || saving" @click="load()">刷新当前页</button>
    </div>
    <form class="ai-security-filter" @submit.prevent="search">
      <label class="field">请求 ID<input v-model.trim="query" maxlength="128" placeholder="留空查看最近模型调用"></label>
      <div class="filter-actions"><button class="button button-primary" :disabled="loading || saving">查询</button></div>
    </form>
    <p v-if="pageError" class="message message-error" role="alert">{{ pageError }}</p>
    <p v-if="feedback" class="ai-security-body" role="status">{{ feedback }}</p>
    <p v-if="loading" class="ai-security-body" role="status">正在读取调用及账单…</p>
    <p v-if="page && appliedQuery" class="ai-security-body table-secondary">当前查询 {{ appliedQuery }}</p>
    <div v-if="page?.items.length" class="table-scroll" role="region" aria-label="模型用量与账单" tabindex="0">
      <table class="data-table">
        <thead>
          <tr>
            <th scope="col">调用</th>
            <th scope="col">占额报价</th>
            <th scope="col">上游用量</th>
            <th scope="col">费率估算</th>
            <th scope="col">账单金额</th>
            <th scope="col">对账</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in page.items" :key="item.reservationId">
            <th scope="row">
              {{ item.requestId }}
              <span v-if="item.parentRequestId && item.parentRequestId !== item.requestId" class="table-secondary">原请求 {{ item.parentRequestId }} · 第 {{ item.attempt + 1 }} 次尝试</span>
              <span class="table-secondary">{{ item.applicationId }} · {{ item.modelId }}</span>
              <span class="table-secondary">{{ item.provider }} · {{ item.providerId }} · {{ formatDate(item.createdAt) }}</span>
            </th>
            <td>
              {{ amount(item.chargedQuoteMicros ?? item.reservedMicros) }}
              <span class="table-secondary">{{ item.state === 'settled' ? '占额已结算' : '仍为预留' }}</span>
            </td>
            <td v-if="item.providerUsage">
              {{ item.providerUsage.totalTokens }} token
              <span class="table-secondary">输入 {{ item.providerUsage.inputTokens }} · 输出 {{ item.providerUsage.outputTokens }}</span>
              <span class="table-secondary">{{ item.providerUsage.source === 'fixed_bifrost_openai_chat' ? '固定 Bifrost 路由' : '已配置模型路由' }}</span>
            </td>
            <td v-else>{{ item.attempted === false ? '未派发' : '未知' }}</td>
            <td>{{ item.usagePriceEstimateMicros === null ? '未知' : amount(item.usagePriceEstimateMicros) }}</td>
            <td>
              <template v-if="item.invoice">
                {{ amount(item.invoice.amountMicros, item.invoice.currency) }}
                <span class="table-secondary">{{ item.invoice.statementRef }} · 行 {{ item.invoice.lineRef }}</span>
                <span class="table-secondary">{{ item.invoice.matchBasis === 'provider_response_id' ? '响应编号匹配' : '负责人匹配' }} · {{ formatDate(item.invoice.recordedAt) }}</span>
              </template>
              <span v-else>待登记</span>
            </td>
            <td>
              {{ reconciliationLabel[item.reconciliation] }}
              <span v-if="item.invoiceDeltaMicros !== null" class="table-secondary">账单 − 估算 {{ amount(item.invoiceDeltaMicros) }}</span>
              <button v-if="!item.invoice && item.attempted === true" type="button" class="button button-secondary table-secondary"
                :disabled="loading || saving" :aria-expanded="selected?.reservationId === item.reservationId"
                @click="select(item)">登记账单行</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else-if="page && !loading" class="empty-state">当前范围没有模型调用预留记录。</p>
    <div v-if="page" class="ai-security-body ai-security-actions" role="group" aria-label="模型账单分页">
      <button type="button" class="button button-secondary" :disabled="loading || saving || history.length === 0" @click="previous">较新一页</button>
      <button type="button" class="button button-secondary" :disabled="loading || saving || !page.nextCursor" @click="next">较早一页</button>
      <span>本页 {{ page.items.length }} 条调用</span>
    </div>
    <form v-if="selected" class="ai-security-body" @submit.prevent="record">
      <h3>登记请求 {{ selected.requestId }} 的账单行</h3>
      <p>按原始账单核对调用与行号。登记后的行与调用一对一绑定。金额差异按 USD 账单与费率估算比较。</p>
      <fieldset class="ai-security-fields" :disabled="saving || loading">
        <label class="field">账单编号<input v-model.trim="invoice.statementRef" required maxlength="120" autocomplete="off"></label>
        <label class="field">账单行号<input v-model.trim="invoice.lineRef" required maxlength="120" autocomplete="off"></label>
        <label class="field">币种代码<input v-model.trim="invoice.currency" required pattern="[A-Za-z]{3}" maxlength="3"></label>
        <label class="field">账单金额<input v-model.trim="invoice.amount" required inputmode="decimal" autocomplete="off" maxlength="18"></label>
        <label v-if="selected.providerUsage?.responseIdHash" class="field">供应商响应编号（选填）
          <input v-model.trim="invoice.providerResponseId" maxlength="255" autocomplete="off">
        </label>
        <label class="field">原始账单 SHA-256（选填）
          <input v-model.trim="invoice.documentSha256" pattern="[a-f0-9]{64}" maxlength="64" spellcheck="false">
        </label>
      </fieldset>
      <p v-if="formError" class="message message-error" role="alert">{{ formError }}</p>
      <div class="ai-security-actions">
        <button class="button button-primary" :disabled="saving || loading">{{ saving ? '正在登记…' : '确认登记' }}</button>
        <button type="button" class="button button-secondary" :disabled="saving" @click="clearSelection">关闭</button>
      </div>
    </form>
  </section>
</template>
