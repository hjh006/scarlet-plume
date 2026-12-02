<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { ApiError, describeError, request, workspacePath, type Workspace } from './api'

interface ArtifactEvidence {
  kind: 'model' | 'tool' | 'skill'
  assetId: string
  publisherId: string
  version: string
  sourceRef: string
  expectedDigest: string
  signature: 'verified' | 'invalid'
  catalogMatch: 'matches' | 'mismatch' | 'not_pinned' | 'endpoint_observation_required'
  applicationIds: string[]
  markerMatches: number
  markerMismatches: number
}
interface Inventory {
  draftRevision: number
  publishedRevision: number
  draft: ArtifactEvidence[]
  published: ArtifactEvidence[]
  endpointTruncated: boolean
}
const props = defineProps<{ workspace: Workspace; kind: ArtifactEvidence['kind']; assetId?: string }>()
const emit = defineEmits<{ sessionExpired: [] }>()
const controller = new AbortController()
const inventory = ref<Inventory>()
const loadedPhase = ref<'published' | 'draft'>('published')
const loading = ref(false)
const error = ref('')
const items = computed(() => (inventory.value?.[loadedPhase.value] ?? [])
  .filter(item => item.kind === props.kind && (!props.assetId || props.assetId === item.assetId)))
const catalogLabels = { matches: '登记摘要一致', mismatch: '目录与声明不符', not_pinned: '目录缺少制品绑定', endpoint_observation_required: '待核对端侧摘要' }
const policyPath = '#/' + encodeURIComponent(props.workspace.slug) + '/ai-security?section=policy'

async function refresh() {
  if (loading.value) return
  loading.value = true
  error.value = ''
  try {
    const result = await request<Inventory>(workspacePath(props.workspace.slug) + '/ai-security/artifacts', { signal: controller.signal })
    if (!inventory.value && !result.publishedRevision) loadedPhase.value = 'draft'
    inventory.value = result
  } catch (cause) {
    if (controller.signal.aborted) return
    if (cause instanceof ApiError && cause.status === 401) emit('sessionExpired')
    else error.value = describeError(cause)
  } finally { loading.value = false }
}
onMounted(refresh)
onBeforeUnmount(() => controller.abort())
</script>

<template>
  <details class="panel ai-security-body" :aria-busy="loading">
    <summary>制品来源与签名</summary>
    <p class="table-secondary">
      {{ kind === 'skill' ? '核对当前设备上报的 SKILL.md 摘要。端侧证据仅覆盖已启用指纹采集的有效来源。' : '核对发布者签名及目录登记的摘要。客户侧实际制品的验收另行记录。' }}
    </p>
    <div class="page-actions">
      <label class="field">采用版本<select v-model="loadedPhase">
        <option value="published" :disabled="!inventory?.publishedRevision">已发布 {{ inventory?.publishedRevision || '' }}</option>
        <option value="draft">已保存草稿 {{ inventory?.draftRevision || '' }}</option>
      </select></label>
      <button class="button button-secondary" type="button" :disabled="loading" @click="refresh">刷新签名证据</button>
      <a class="button button-secondary" :href="policyPath">查看签名策略</a>
    </div>
    <p v-if="error" class="message message-error" role="alert">{{ error }}</p>
    <p v-else-if="loading" role="status">正在读取签名证据…</p>
    <p v-else-if="!items.length" class="empty-state">当前范围尚未登记制品签名。</p>
    <template v-else>
      <p v-if="kind === 'skill' && inventory?.endpointTruncated" class="table-secondary">摘要只比较返回的最新端侧来源，仍有其他设备未纳入本次统计。</p>
      <div class="table-scroll" role="region" aria-label="制品来源、签名与受影响应用" tabindex="0">
        <table class="data-table artifact-table">
          <thead><tr><th scope="col">制品</th><th scope="col">发布者签名</th><th scope="col">摘要核对</th><th scope="col">关联应用</th></tr></thead>
          <tbody>
            <tr v-for="item in items" :key="item.assetId">
              <th scope="row">{{ item.assetId }} <span class="table-secondary">{{ item.version }} · {{ item.sourceRef }}</span></th>
              <td><span class="badge" :class="item.signature === 'verified' ? 'status-verified' : 'status-critical'">{{ item.signature === 'verified' ? '已核签' : '签名不匹配' }}</span><span class="table-secondary">{{ item.publisherId }}</span></td>
              <td v-if="kind === 'skill'">
                {{ item.markerMatches || item.markerMismatches ? item.markerMatches + ' 匹配 · ' + item.markerMismatches + ' 不符' : '暂无当前摘要' }}
                <code class="table-secondary">{{ item.expectedDigest }}</code>
              </td>
              <td v-else>{{ catalogLabels[item.catalogMatch] }}<code class="table-secondary">{{ item.expectedDigest }}</code></td>
              <td>{{ item.applicationIds.length ? item.applicationIds.join('、') : '未关联' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>
  </details>
</template>

<style scoped>
.artifact-table{min-width:650px}.artifact-table :is(th,td){overflow-wrap:anywhere}.artifact-table code{max-width:28ch}summary{color:var(--accent);cursor:pointer;line-height:1.7}.page-actions{align-items:end}
</style>
