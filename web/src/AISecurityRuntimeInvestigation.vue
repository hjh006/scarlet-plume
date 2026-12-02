<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { aiDecision, aiDecisionLabel, aiString } from './ai-security'
import { ApiError, describeError, formatDate, request, type Workspace } from './api'
import AIGatewayIncidentEvidence from './AIGatewayIncidentEvidence.vue'
import { matchesRuntimeInvestigation, runtimeChainLabels, runtimeCompatibilityLabels, runtimeIssueLabels, runtimeStageLabels, runtimeStringList, type RuntimeEvent, type RuntimeInvestigation } from './ai-security-runtime'

const props=defineProps<{base:string;anchor:RuntimeEvent;workspace:Workspace}>()
const emit=defineEmits<{close:[];sessionExpired:[]}>()
const heading=ref<HTMLElement>(), result=ref<RuntimeInvestigation>(), loading=ref(false), error=ref('')
const controller=new AbortController()
const status=computed(()=>aiString(result.value?.request,'status'))
const missingStages=computed(()=>runtimeStringList(result.value?.request.missingStages))
const issues=computed(()=>runtimeStringList(result.value?.request.issues))
const sourceDigests=computed(()=>runtimeStringList(result.value?.request.sourceDigests))

function decision(event:RuntimeEvent) { return aiDecision(event.record || {}) }
function outputReleased(event:RuntimeEvent) {
  const execution=event.record?.execution
  return typeof execution==='object' && execution!==null && 'outputReleased' in execution && execution.outputReleased===true
}
const executionLabels:Record<string,string>={
  succeeded:'来源报告执行成功',failed:'来源报告执行失败',unknown:'上游执行结果未知',
  blocked_output:'上游已返回，输出被阻止',not_attempted:'来源报告未发起上游动作',
}
async function load() {
  if(loading.value)return
  loading.value=true;error.value='';result.value=undefined
  try {
    const anchor=props.anchor
    const query=new URLSearchParams({applicationId:anchor.applicationId,catalogDigest:anchor.catalogDigest})
    const value=await request<RuntimeInvestigation>(props.base+'/runtime-evidence/'+anchor.id+'?'+query,{signal:controller.signal})
    if(controller.signal.aborted)return
    if(!matchesRuntimeInvestigation(anchor,value)) {
      error.value='响应范围与所选回执不一致，请刷新原台账后重新核对。'
      return
    }
    result.value=value
  } catch(cause) {
    if(controller.signal.aborted)return
    if(cause instanceof ApiError && cause.status===401)emit('sessionExpired')
    error.value=describeError(cause)
  } finally { loading.value=false }
}
onMounted(()=>{heading.value?.focus();void load()})
onUnmounted(()=>controller.abort())
</script>

<template>
  <section class="ai-security-body runtime-request-detail" aria-labelledby="runtime-request-title" :aria-busy="loading">
    <div class="page-actions runtime-request-heading">
      <div><h3 id="runtime-request-title" ref="heading" tabindex="-1">请求证据核对</h3><p>以回执 #{{ anchor.id }} 为起点，核对同一来源报告的阶段。</p></div>
      <button type="button" class="button button-secondary" @click="emit('close')">关闭请求核对</button>
    </div>
    <p v-if="loading" role="status">正在查询已接收的相关阶段…</p>
    <div v-if="error"><p class="message message-error" role="alert">{{ error }}</p><button type="button" class="button button-secondary" @click="load">重试请求核对</button></div>
    <template v-if="result">
      <div class="runtime-request-summary">
        <strong>{{ result.truncated ? '调查达到接收记录上限' : result.legacy ? '旧回执，执行尝试待核对' : (runtimeChainLabels[status] || status) }}</strong>
        <span class="badge status-draft">{{ result.request.current ? '当前发布目录' : '历史来源或目录' }}</span>
      </div>
      <p v-if="result.truncated" class="message message-warning" role="status">以下仅显示 {{ result.events.length }} 条记录，无法据此确认整次调用的结果。</p>
      <p v-if="result.legacy" class="message message-warning" role="status">旧回执缺少尝试引用。以下为同一来源和请求的候选记录，是否来自同一次执行仍需核对。</p>
      <p v-if="missingStages.length" class="table-secondary">未收到阶段：{{ missingStages.map(stage=>runtimeStageLabels[stage] || stage).join('、') }}。</p>
      <ul v-if="issues.length" class="runtime-request-issues"><li v-for="issue in issues" :key="issue">{{ runtimeIssueLabels[issue] || issue }}</li></ul>
      <dl class="ai-security-facts">
        <div><dt>调用主体</dt><dd>{{ aiString(result.request,'principalId') }} · {{ aiString(result.request,'applicationId') }}</dd></div>
        <div><dt>来源与请求</dt><dd>来源 #{{ anchor.sourceId }} · {{ aiString(result.request,'requestId') }}</dd></div>
        <div><dt>尝试引用</dt><dd class="mono">{{ aiString(result.request,'attemptId') || '旧回执未提供' }}</dd></div>
        <div><dt>发布目录</dt><dd class="mono">{{ anchor.catalogDigest }}</dd></div>
        <div><dt>请求摘要</dt><dd class="mono">{{ anchor.requestDigest }}</dd></div>
        <div v-if="result.request.taskId || result.request.taskPurpose"><dt>任务与用途</dt><dd>{{ [aiString(result.request,'taskId'),aiString(result.request,'taskPurpose')].filter(Boolean).join(' · ') }}</dd></div>
        <div v-if="sourceDigests.length"><dt>来源摘要</dt><dd><ul><li v-for="digest in sourceDigests" :key="digest" class="mono">{{ digest }}</li></ul></dd></div>
      </dl>
      <ol class="runtime-request-timeline" aria-label="请求阶段时间线">
        <li v-for="event in result.events" :key="event.id">
          <div class="runtime-request-summary">
            <strong>{{ runtimeStageLabels[event.stage] || event.stage }} · #{{ event.id }}</strong>
            <span class="runtime-outcome" :data-outcome="event.outcome">{{ aiDecisionLabel({outcome:event.outcome}) }}</span>
          </div>
          <p class="table-secondary"><time :datetime="event.occurredAt">来源观察 {{ formatDate(event.occurredAt) }}</time> · <time :datetime="event.receivedAt">平台接收 {{ formatDate(event.receivedAt) }}</time></p>
          <p v-if="event.stage==='completed'">{{ executionLabels[event.executionStatus] || event.executionStatus }}<span v-if="outputReleased(event)"> · 来源报告已放行输出</span></p>
          <dl class="ai-security-facts">
            <div v-if="decision(event).code"><dt>决策依据</dt><dd class="mono">{{ decision(event).code }}</dd></div>
            <div v-if="runtimeStringList(decision(event).rules).length"><dt>策略规则</dt><dd>{{ runtimeStringList(decision(event).rules).join('、') }}</dd></div>
            <div v-if="runtimeStringList(decision(event).categories).length"><dt>记录的数据类别</dt><dd>{{ runtimeStringList(decision(event).categories).join('、') }}</dd></div>
            <div><dt>版本状态</dt><dd>{{ runtimeCompatibilityLabels[event.runtimeCompatibility || ''] || '版本待核对' }}</dd></div>
          </dl>
        </li>
      </ol>
      <p class="table-secondary">这些回执用于核对策略和执行事实。数据是否到达最终接收方、业务系统是否已变更，需查验对应来源。</p>
      <AIGatewayIncidentEvidence v-if="result.responseTarget" :key="result.receiptId" :workspace="workspace" :receipt="anchor" :initial-target="result.responseTarget" @session-expired="emit('sessionExpired')" />
      <p v-else-if="result.request.taskId" class="table-secondary">当前回执缺少可核对的网关执行绑定，请在调用审计中核对任务与凭据。</p>
    </template>
  </section>
</template>

<style scoped>
.runtime-request-detail { display:grid; gap:12px; min-width:0; border-block:1px solid var(--line); overflow-wrap:anywhere; }
.runtime-request-detail :is(h3,p,ul,ol) { margin:0; }
.runtime-request-heading { justify-content:space-between; align-items:start; }
.runtime-request-summary { display:flex; flex-wrap:wrap; align-items:center; gap:8px; }
.runtime-request-timeline { display:grid; gap:10px; padding:0; list-style:none; }
.runtime-request-timeline > li { min-width:0; padding:14px; border:1px solid var(--line); border-radius:8px; background:var(--surface); }
.runtime-request-timeline > li > p { margin-top:7px; }
.runtime-request-issues { padding-inline-start:1.35rem; }
@media(max-width:560px) { .runtime-request-detail .ai-security-facts > div { grid-template-columns:minmax(0,1fr); gap:5px; } }
</style>
