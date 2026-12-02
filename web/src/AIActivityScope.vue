<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { activityKindLabels, type Activity, type ActivityPage } from './activity'
import AIActivityApplication from './AIActivityApplication.vue'
import type { AIWorkflowEvidenceScope, AIWorkflowKind } from './ai-workflows'
import { ApiError, describeError, request, workspacePath, type Workspace } from './api'
import { readScenarioContext, useScenarioContext, withAIWorkflow } from './scenario-context'

const props = defineProps<{ workspace: Workspace; workflow: AIWorkflowKind }>()
const emit = defineEmits<{ sessionExpired: []; evidenceScope: [scope: AIWorkflowEvidenceScope | null] }>()
const { context, href, setScope } = useScenarioContext(props.workspace.slug)
const activitiesPath = workspacePath(props.workspace.slug) + '/activities'
const listRequest = new AbortController()
const activities = ref<Activity[]>([])
const nextCursor = ref<number | null>(null)
const listReady = ref(false)
const listLoading = ref(false)
const listError = ref('')
const detail = ref<Activity | null>(null)
const detailError = ref('')
const listedActivity = computed(() => activities.value.find(item => String(item.id) === context.value.activityId))
const selectedDetail = computed(() => detail.value && String(detail.value.id) === context.value.activityId ? detail.value : null)
const selectedActivity = computed(() => listedActivity.value || selectedDetail.value)
const assetMismatch = computed(() => selectedActivity.value && context.value.assetId && String(selectedActivity.value.assetId) !== context.value.assetId)
watch([selectedActivity, assetMismatch], ([activity, mismatch]) => {
  if (!activity || activity.kind !== 'ai' || mismatch) emit('evidenceScope', null)
})

function errorMessage(cause: unknown) {
  if (cause instanceof ApiError && cause.status === 401) emit('sessionExpired')
  return describeError(cause)
}

async function loadActivities(before?: number) {
  if (listLoading.value) return
  listLoading.value = true
  listError.value = ''
  const query = new URLSearchParams({ kind: 'ai' })
  if (before) query.set('before', String(before))
  try {
    const page = await request<ActivityPage>(activitiesPath + '?' + query, { signal: listRequest.signal })
    if (listRequest.signal.aborted) return
    activities.value = before ? [...activities.value, ...page.items] : page.items
    nextCursor.value = page.nextCursor ?? null
  } catch (cause) {
    if (!listRequest.signal.aborted) listError.value = errorMessage(cause)
  } finally {
    listLoading.value = false
    listReady.value = true
  }
}

watch([() => context.value.activityId, listedActivity, listReady], async ([id, listed, ready], _, onCleanup) => {
  detail.value = null
  detailError.value = ''
  if (!id || listed || !ready) return
  const read = new AbortController()
  onCleanup(() => read.abort())
  try {
    const activity = await request<Activity>(activitiesPath + '/' + encodeURIComponent(id), { signal: read.signal })
    if (read.signal.aborted) return
    if (String(activity.id) !== id) throw new Error('返回的活动与当前范围不一致，请重新选择。')
    detail.value = activity
  } catch (cause) {
    if (!read.signal.aborted) detailError.value = errorMessage(cause)
  }
}, { immediate: true })

watch(selectedActivity, activity => {
  if (!activity) return
  const current = readScenarioContext(props.workspace.slug)
  if (!current.assetId && current.activityId === String(activity.id)) {
    setScope({ assetId: String(activity.assetId), activityId: String(activity.id) })
  }
})

function clearScope() {
  setScope({ assetId: '', activityId: '' })
}

function selectActivity(event: Event) {
  const id = (event.target as HTMLSelectElement).value
  if (!id) {
    clearScope()
    return
  }
  const activity = activities.value.find(item => String(item.id) === id) || selectedDetail.value
  if (!activity || String(activity.id) !== id) return
  setScope({ assetId: String(activity.assetId), activityId: String(activity.id) })
}

function activityLabel(activity: Activity) {
  return `${activity.name} · ${activityKindLabels[activity.kind]} · #${activity.id}`
}

onMounted(() => void loadActivities())
onBeforeUnmount(() => listRequest.abort())
</script>

<template>
  <section class="panel" aria-labelledby="ai-activity-scope-title">
    <div class="panel-heading">
      <div>
        <h2 id="ai-activity-scope-title">业务数据范围</h2>
        <p>此范围用于支持按资产或活动查询的台账与报告。</p>
      </div>
    </div>
    <div class="activity-scope" :aria-busy="listLoading">
      <div class="activity-scope-controls">
        <div class="field activity-scope-field">
          <label for="ai-activity-scope">处理活动</label>
          <select id="ai-activity-scope" :value="assetMismatch ? '' : context.activityId" :disabled="listLoading && !activities.length" @change="selectActivity">
            <option value="">选择已登记的处理活动</option>
            <option v-if="context.activityId && !selectedActivity" :value="context.activityId" disabled>
              活动 #{{ context.activityId }} · {{ detailError ? '待核实' : '正在读取' }}
            </option>
            <option v-if="selectedDetail && !listedActivity" :value="selectedDetail.id">{{ activityLabel(selectedDetail) }}</option>
            <option v-for="item in activities" :key="item.id" :value="item.id">{{ activityLabel(item) }}</option>
          </select>
        </div>
        <button v-if="nextCursor" class="button button-secondary" type="button" :disabled="listLoading" @click="loadActivities(nextCursor)">加载更多活动</button>
        <a v-if="selectedActivity && !assetMismatch" class="button button-secondary" :href="href(withAIWorkflow('activities/' + selectedActivity.id, workflow))">查看所选活动</a>
        <button v-if="context.assetId || context.activityId" class="button button-secondary" type="button" @click="clearScope">清除范围</button>
      </div>
      <p v-if="listLoading" class="field-hint" role="status">正在读取 AI 使用活动…</p>
      <div v-if="listError" class="activity-scope-feedback">
        <p class="field-hint" role="alert">{{ listError }}</p>
        <button v-if="!nextCursor" class="button button-secondary" type="button" @click="loadActivities()">重新读取活动</button>
      </div>
      <p v-else-if="listReady && !activities.length" class="field-hint">当前工作区尚未登记 AI 使用活动。</p>
      <p v-if="detailError" class="field-hint" role="alert">{{ detailError }}</p>
      <p v-if="assetMismatch" class="field-hint" role="alert">链接中的资产与所选活动关联的资产不一致，请重新选择活动。</p>
      <p v-else-if="context.assetId" class="field-hint" role="status">
        资产 #{{ context.assetId }}<template v-if="selectedActivity"> · {{ selectedActivity.assetName }}</template>
      </p>
    </div>
    <AIActivityApplication v-if="selectedActivity?.kind === 'ai' && !assetMismatch" :key="selectedActivity.id + '/' + selectedActivity.revision"
      :workspace="workspace" :activity="selectedActivity" :workflow="workflow"
      @evidence-scope="emit('evidenceScope', $event)" @session-expired="emit('sessionExpired')" />
  </section>
</template>

<style scoped>
.activity-scope { display: grid; gap: 10px; padding: 14px 18px 18px; }
.activity-scope-controls, .activity-scope-feedback { display: flex; align-items: flex-end; flex-wrap: wrap; gap: 8px; }
.activity-scope-field { flex: 1 1 14rem; min-width: 0; max-width: 24rem; }
.activity-scope-field select { width: 100%; }
.activity-scope-controls :is(.button, select), .activity-scope-feedback .button { min-height: 44px; }
.activity-scope p { margin: 0; overflow-wrap: anywhere; }
</style>
