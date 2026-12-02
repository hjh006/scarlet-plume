<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { ApiError, describeError, formatDate, request, workspacePath, type Workspace } from './api'
import Icon from './Icon.vue'
import SecurityPostureExplorer from './SecurityPostureExplorer.vue'
import SecurityNetworkOperations from './SecurityNetworkOperations.vue'
import './ai-security.css'

const props = defineProps<{ workspace: Workspace; initialTab?:string }>()
const emit = defineEmits<{ sessionExpired: [] }>()
interface Platform { generatedAt:string; counts:Record<string,number>; truncated:boolean; coverage?:string[] }
const base = workspacePath(props.workspace.slug) + '/security-platform'
const home = '#/' + encodeURIComponent(props.workspace.slug)
const data = ref<Platform | null>(null)
const loading = ref(true), error = ref('')
const tab = ref(['risks','network','changes','snapshots'].includes(props.initialTab || '')?props.initialTab!:'risks')
const controller = new AbortController()
let generation = 0
const coverageMetrics = [
  { key: 'assets', label: '资产', icon: 'assets' },
  { key: 'classifiedAssets', label: '已分类', icon: 'classification' },
  { key: 'activities', label: '处理活动', icon: 'activities' },
  { key: 'activeSources', label: '有效来源', icon: 'integrations' },
  { key: 'openFindings', label: '未关闭发现', icon: 'shield' },
] as const
function handleError(cause:unknown) {
  if (controller.signal.aborted) return
  if (cause instanceof ApiError && cause.status === 401) emit('sessionExpired')
  error.value = cause instanceof ApiError && cause.status === 409 ? '记录已被其他成员更新，请刷新后核对最新版本再提交。' : describeError(cause)
}
async function load() {
  const current = ++generation
  loading.value = true; error.value = ''
  try { const result=await request<Platform>(base,{signal:controller.signal});if(current===generation)data.value=result }
  catch(cause) { if(current===generation)handleError(cause) }
  finally { if(current===generation)loading.value = false }
}
onMounted(load)
onUnmounted(() => controller.abort())
</script>

<template>
  <section class="ai-security-workspace" :aria-busy="loading">
    <header class="page-header"><div><h1>数据风险与证据</h1><p>核对 AI 应用所用数据的风险、来源证据和网络关联。</p></div><div class="page-actions"><a class="button button-primary" :href="home+'/ai-security'"><Icon name="shield"/>AI 运行时安全</a><button class="button button-secondary" :disabled="loading" @click="load">刷新</button></div></header>
    <p v-if="error" class="message message-error" role="alert">{{ error }}{{ data?' 下方保留上次成功读取的汇总，本次刷新未更新。':'' }}</p>
    <p v-if="loading && !data" class="message" role="status">正在读取数据风险与来源汇总…</p><section v-if="!loading && !data" class="panel ai-security-empty"><h2>尚未取得来源汇总</h2><p>当前无法确认资产、AI 来源与业务关联覆盖。重新读取后再判断可用能力和待补证据。</p><button class="button button-secondary" @click="load">重新读取汇总</button></section>
    <template v-if="data">
      <div class="security-platform-summary">
        <dl class="security-platform-metrics" aria-label="工作区安全能力汇总">
          <div v-for="metric in coverageMetrics" :key="metric.key" class="panel">
            <dt><Icon :name="metric.icon" /> {{ metric.label }}</dt>
            <dd>{{ data.counts[metric.key] ?? '未汇总' }}</dd>
          </div>
        </dl>
        <p>汇总时间 <time :datetime="data.generatedAt">{{ formatDate(data.generatedAt) }}</time></p>
      </div>
      <nav class="ai-security-tabs" aria-label="数据风险与证据"><button type="button" :aria-pressed="tab==='risks'" @click="tab='risks'">数据风险与证据</button><button type="button" :aria-pressed="tab==='network'" @click="tab='network'">网络与业务关联</button><button type="button" :aria-pressed="tab==='changes'" @click="tab='changes'">变更影响与复核</button><button type="button" :aria-pressed="tab==='snapshots'" @click="tab='snapshots'">冻结与导出</button></nav>
      <KeepAlive>
        <SecurityPostureExplorer v-if="tab==='risks'" :workspace="workspace" @session-expired="emit('sessionExpired')" />
        <SecurityNetworkOperations v-else-if="tab==='network' || tab==='changes' || tab==='snapshots'" :workspace="workspace" :tab="tab" @session-expired="emit('sessionExpired')" @select-tab="tab=$event" @changed="load" />
      </KeepAlive>
      <details v-if="data.coverage?.length" class="panel ai-security-body"><summary>本次汇总的来源与覆盖说明</summary><ul><li v-for="item in data.coverage" :key="item">{{ item }}</li></ul></details>
    </template>
  </section>
</template>

<style scoped>
.security-platform-metrics { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 12px; margin: 0; }
.security-platform-metrics > div { min-width: 0; margin: 0; padding: 14px 16px; }
.security-platform-metrics dt { display: flex; align-items: center; gap: 8px; color: var(--secondary); font-size: 13px; }
.security-platform-metrics dt > .icon { flex: none; width: 18px; height: 18px; color: var(--accent); }
.security-platform-metrics dd { margin: 3px 0 0; font-size: 24px; font-weight: 650; font-variant-numeric: tabular-nums; }
.security-platform-summary > p { margin: 9px 0 0; color: var(--secondary); font-size: 12px; }
@media (max-width: 980px) { .security-platform-metrics { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
@media (max-width: 560px) { .security-platform-metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; } }
</style>
