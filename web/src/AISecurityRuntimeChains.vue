<script setup lang="ts">
import { aiString } from './ai-security'
import { type AIRecord } from './ai-security-editor'
import { formatDate } from './api'
import { runtimeChainLabels, runtimeCompatibilityLabels, runtimeIssueLabels, runtimeStageLabels, runtimeStringList } from './ai-security-runtime'

defineProps<{ requests: AIRecord[]; limit: number; historical?:boolean }>()
const emit=defineEmits<{investigate:[receiptId:number,event:MouseEvent]}>()
function receiptIds(value: unknown): number[] {
  return Array.isArray(value) ? value.filter((item): item is number => Number.isSafeInteger(item) && item>0) : []
}
function investigate(value:unknown,event:MouseEvent) {
  const id=receiptIds(value)[0]
  if(id)emit('investigate',id,event)
}
</script>

<template>
  <div class="ai-security-heading">
    <div>
      <h2>按请求核对执行链</h2>
      <p>以下摘要使用{{ historical?'当前历史页':'当前查询页' }}最多 {{ limit }} 条回执。打开请求核对可以查询跨页接收的同一尝试。</p>
    </div>
  </div>
  <div v-if="requests.length" class="table-scroll" role="region" aria-label="AI 请求执行链" tabindex="0">
    <table class="data-table ai-runtime-chains">
      <thead><tr><th scope="col">来源与请求</th><th scope="col">阶段与结果</th><th scope="col">执行器与检测版本</th><th scope="col">证据范围</th></tr></thead>
      <tbody>
        <tr v-for="item in requests" :key="JSON.stringify([item.sourceId,item.requestId,item.requestDigest,item.catalogDigest,item.attemptId])">
          <th scope="row">
            {{ aiString(item,'requestId') }}
            <span class="table-secondary">来源 #{{ aiString(item,'sourceId') }} · {{ aiString(item,'applicationId') }}</span>
            <span class="table-secondary">主体 {{ aiString(item,'principalId') }}</span>
            <span class="table-secondary mono">{{ item.attemptId?'尝试 '+aiString(item,'attemptId'):'旧回执未提供尝试引用' }}</span>
            <button v-if="receiptIds(item.eventIds).length" class="button button-secondary" type="button" @click="investigate(item.eventIds,$event)">核对完整请求链</button>
          </th>
          <td>
            <strong>{{ runtimeChainLabels[aiString(item,'status')] || aiString(item,'status') }}</strong>
            <span v-if="aiString(item,'status').startsWith('policy_')" class="table-secondary">决策阶段结束，无须出现准备和执行回执。</span>
            <span v-else-if="runtimeStringList(item.missingStages).length" class="table-secondary">本页未收到：{{ runtimeStringList(item.missingStages).map(stage=>runtimeStageLabels[stage] || stage).join('、') }}</span>
            <ul v-if="runtimeStringList(item.issues).length" class="ai-runtime-issues"><li v-for="issue in runtimeStringList(item.issues)" :key="issue">{{ runtimeIssueLabels[issue] || issue }}</li></ul>
          </td>
          <td>
            {{ runtimeCompatibilityLabels[aiString(item,'runtimeCompatibility')] || '版本待核对' }}
            <span class="table-secondary mono">{{ aiString(item,'runtimeProtocolVersion') || '执行器版本未提供' }}</span>
            <span class="table-secondary mono">{{ aiString(item,'inspectionVersion') || '检测版本未提供' }}</span>
            <span v-if="item.mcpProtocolVersion" class="table-secondary mono">MCP {{ aiString(item,'mcpProtocolVersion') }}</span>
          </td>
          <td>
            {{ item.current?'当前目录绑定':'历史目录或历史来源' }}
            <time class="table-secondary table-date" :datetime="aiString(item,'lastObservedAt')" :title="aiString(item,'lastObservedAt')">{{ formatDate(aiString(item,'lastObservedAt')) }}</time>
            <details>
              <summary>核对关联证据</summary>
              <p v-if="receiptIds(item.eventIds).length" class="table-secondary">关联来源回执 · {{ receiptIds(item.eventIds).length }} 条</p>
              <p v-else class="table-secondary">未提供关联回执编号。</p>
              <ul v-if="receiptIds(item.eventIds).length" class="ai-runtime-receipts"><li v-for="id in receiptIds(item.eventIds)" :key="id"><code>{{ id }}</code></li></ul>
              <p class="table-secondary mono">目录 {{ aiString(item,'catalogDigest') }}</p>
              <p class="table-secondary mono">请求 {{ aiString(item,'requestDigest') }}</p>
            </details>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
  <p v-else class="empty-state">尚无可关联的客户侧回执。单次控制台评估不会形成实际执行链。</p>
  <p class="ai-security-body table-secondary">来源报告和版本匹配用于定位执行记录。客户是否完整收到内容、上游是否产生副作用，仍需分别核对。</p>
</template>

<style scoped>
.ai-runtime-chains { min-width: 880px; table-layout:fixed; }
.ai-runtime-chains th:first-child{width:25%}.ai-runtime-chains th:nth-child(2){width:29%}.ai-runtime-chains th:nth-child(3){width:25%}.ai-runtime-chains td{vertical-align:top}
.ai-runtime-chains details{margin-top:10px}.ai-runtime-chains details p{white-space:pre-wrap}
.ai-runtime-chains :is(th,td) { overflow-wrap: anywhere; }
.ai-runtime-issues { margin: .4rem 0 0; padding-left: 1.2rem; }
.ai-runtime-receipts { margin: .4rem 0; padding-left: 1.2rem; }
summary { cursor: pointer; padding-block: .35rem; }
</style>
