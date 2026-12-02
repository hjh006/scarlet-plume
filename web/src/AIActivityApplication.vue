<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import type { Activity } from './activity'
import type { AIWorkflowEvidenceScope, AIWorkflowKind } from './ai-workflows'
import { ApiError, describeError, mutationNeedsReadback, request, workspacePath, type Workspace } from './api'
import { useScenarioContext, withAIWorkflow } from './scenario-context'

interface Binding {
  applicationId: string
  catalogDigest: string
  activityRevision: number
  revision: number
  current: boolean
}

interface BindingState {
  activityId: number
  assetId: number
  activityRevision: number
  catalogDigest: string
  applications: { id: string; name: string }[]
  binding: Binding | null
}

const props = defineProps<{ workspace: Workspace; activity: Activity; workflow: AIWorkflowKind }>()
const emit = defineEmits<{ sessionExpired: []; evidenceScope: [scope: AIWorkflowEvidenceScope] }>()
const endpoint = `${workspacePath(props.workspace.slug)}/activities/${props.activity.id}/ai-application`
const controller = new AbortController()
const { href } = useScenarioContext(props.workspace.slug)
const state = ref<BindingState>()
const draft = ref('')
const busy = ref(false)
const error = ref('')
const notice = ref('')
const needsReadback = ref(false)
const owner = computed(() => props.workspace.role === 'owner')
const binding = computed(() => state.value?.binding?.applicationId ? state.value.binding : null)
const bindingName = computed(() => state.value?.applications.find(item => item.id === binding.value?.applicationId)?.name || binding.value?.applicationId)
const evidenceHref = computed(() => {
  const saved = binding.value
  if (!saved) return ''
  const params = new URLSearchParams({ tab: 'evidence', applicationId: saved.applicationId, catalogDigest: saved.catalogDigest })
  return href(withAIWorkflow(`ai-security?${params}`, props.workflow), { assetId: String(props.activity.assetId), activityId: String(props.activity.id) })
})
const evidenceScope = computed<AIWorkflowEvidenceScope>(() => {
  const ids = { activityId: String(props.activity.id), assetId: String(props.activity.assetId) }
  if (busy.value) return { ...ids, status: 'checking' }
  if (needsReadback.value || !binding.value) return { ...ids, status: 'unavailable' }
  if (!binding.value.current) return { ...ids, status: 'historical' }
  return { ...ids, status: 'current', href: evidenceHref.value }
})
watch(evidenceScope, scope => emit('evidenceScope', scope), { immediate: true })

function adopt(next: BindingState) {
  if (next?.activityId !== props.activity.id || next.assetId !== props.activity.assetId || !Array.isArray(next.applications)) {
    throw new Error('返回的应用关联与所选活动或资产不一致，请重新核对。')
  }
  state.value = next
  draft.value = next.applications.some(item => item.id === next.binding?.applicationId) ? next.binding!.applicationId : ''
  needsReadback.value = false
}

function showError(cause: unknown) {
  if (controller.signal.aborted) return
  if (cause instanceof ApiError && cause.status === 401) emit('sessionExpired')
  else error.value = describeError(cause)
}

async function load() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    const next = await request<BindingState>(endpoint, { signal: controller.signal })
    if (!controller.signal.aborted) adopt(next)
  } catch (cause) {
    needsReadback.value = true
    showError(cause)
  } finally {
    busy.value = false
  }
}

async function save(applicationId: string) {
  const current = state.value
  if (!owner.value || busy.value || needsReadback.value || !current) return
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    const next = await request<BindingState>(endpoint, {
      method: 'PUT', signal: controller.signal,
      body: JSON.stringify({ applicationId, catalogDigest: applicationId ? current.catalogDigest : '', expectedActivityRevision: current.activityRevision, expectedRevision: current.binding?.revision ?? 0 }),
    })
    if (controller.signal.aborted) return
    adopt(next)
    notice.value = applicationId ? '关联已保存。' : '关联已解除。'
  } catch (cause) {
    if (!controller.signal.aborted) needsReadback.value = mutationNeedsReadback(cause, true)
    showError(cause)
  } finally {
    busy.value = false
  }
}

onMounted(() => void load())
onBeforeUnmount(() => controller.abort())
</script>

<template>
  <section class="activity-application" :aria-labelledby="'activity-application-' + activity.id" :aria-busy="busy">
    <h3 :id="'activity-application-' + activity.id">关联的 AI 应用</h3>
    <p>关联用于查询指定发布版本的应用回执。单条调用涉及的资料以回执内容为准。</p>
    <p v-if="busy && !state" role="status">正在读取应用关联…</p>
    <p v-if="error" class="message message-error" role="alert">{{ error }}</p>
    <p v-if="notice" role="status">{{ notice }}</p>
    <div v-if="needsReadback" class="page-actions">
      <p>重新读取服务端关联后再继续。</p>
      <button type="button" class="button button-secondary" :disabled="busy" @click="load">重新读取关联</button>
    </div>
    <template v-if="state && !needsReadback">
      <div v-if="binding" class="page-actions">
        <p><strong>{{ bindingName }}</strong> · 活动 v{{ binding.activityRevision }} · {{ binding.current ? '当前关联' : '历史关联，需重新确认' }}</p>
        <a class="button button-secondary" :href="evidenceHref">{{ binding.current ? '查看应用运行回执' : '查看历史版本回执' }}</a>
      </div>
      <p v-else>{{ state.catalogDigest ? '尚未选择应用。' : '发布 AI 运行目录后可关联应用。' }}</p>
      <form v-if="owner && (state.applications.length || binding)" class="binding-controls" @submit.prevent="save(draft)">
        <div v-if="state.applications.length" class="field">
          <label :for="'binding-app-' + activity.id">已发布应用</label>
          <select :id="'binding-app-' + activity.id" v-model="draft" :disabled="busy" required>
            <option value="">选择应用</option>
            <option v-for="item in state.applications" :key="item.id" :value="item.id">{{ item.name }} · {{ item.id }}</option>
          </select>
        </div>
        <button v-if="state.applications.length" type="submit" class="button button-primary" :disabled="busy || !draft || (binding?.current && draft === binding.applicationId)">保存应用关联</button>
        <button v-if="binding" type="button" class="button button-secondary" :disabled="busy" @click="save('')">解除关联</button>
      </form>
    </template>
  </section>
</template>

<style scoped>
.activity-application { display: grid; gap: 10px; min-width: 0; padding: 16px 18px; border-top: 1px solid var(--line); }
.activity-application h3, .activity-application p { margin: 0; overflow-wrap: anywhere; }
.activity-application h3 { font-size: 14px; }
.activity-application p { color: var(--secondary); }
.binding-controls { display: flex; flex-wrap: wrap; align-items: flex-end; gap: 8px; }
.binding-controls .field { flex: 1 1 14rem; min-width: 0; max-width: 25rem; }
.binding-controls select { width: 100%; }
.activity-application :is(select, .button) { min-height: 44px; }
</style>
