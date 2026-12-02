<script setup lang="ts">
import { computed, ref, watch, onBeforeUnmount } from 'vue'
import { ApiError, assetBusinessLevelLabels, assetCategoryLabels, describeError, formatDate, providerLabel, request, workspacePath, type Overview } from './api'
import { checkStatusLabels } from './workflow'
import { runtimeRuleLabels, runtimeRiskSeverityLabels } from './runtime-findings'
import Icon from './Icon.vue'
import FeatherGraph from './FeatherGraph.vue'
import { dataFlowNodeLabels, dataFlowEvidenceLabels, type DataFlowGraph, type DataFlowNode } from './data-flows'
import './overview.css'
import './governance-workspace.css'

const props = defineProps<{ home: string; overview: Overview | null; loading?: boolean }>()
const emit = defineEmits<{ refresh: []; sessionExpired: [] }>()
const metrics = computed(() => [
  { label: '已配置来源', value: props.overview?.counts.activeSources, route: 'tools', icon: 'assets', tone: 'teal' },
  { label: '数据资产', value: props.overview?.counts.assets, route: 'assets', icon: 'classification', tone: 'violet' },
  { label: '待处置发现', value: props.overview?.counts.openRuntimeFindings, route: 'api-security/runtime', icon: 'warning', tone: 'coral' },
  { label: '待复核检查', value: props.overview?.counts.inReview, route: 'checks', icon: 'checks', tone: 'blue' },
])
const sources = computed(() => props.overview?.collectionSources ?? [])
const findings = computed(() => props.overview?.recentFindings ?? [])
const sourceStates: Record<string, string> = {
  collecting: '采集中', queued: '已排队', paused: '已暂停', enabled: '已启用', failed: '采集失败', never_run: '待首次记录', observing: '已接入', current: '近期有记录', stale: '记录已过期', revoked: '权限已失效',
}
function sourceStatusClass(state: string) {
  if (state === 'failed' || state === 'revoked') return 'status-critical'
  if (state === 'stale') return 'status-needs_work'
  return 'status-draft'
}
function sourceTarget(kind: string) { return props.home + (kind === 'application_api' ? '/scenarios/ai' : kind === 'runtime' ? '/api-security/runtime' : kind === 'discovery' ? '/discovery' : kind === 'operations' ? '/operations' : '/automation') }
function sourceIcon(provider: string) { return ['otlp', 'gateway'].includes(provider) ? 'api-security' : ['postgresql','mysql','mariadb','mongodb'].includes(provider) ? 'assets' : 'integrations' }
function sourceProvider(provider: string) { return provider === 'application_api' ? '应用 API 采集' : provider === 'otlp' ? '应用探针 · OTLP' : provider === 'gateway' ? '独立 Agent / 网关' : provider === 'feishu' ? '飞书' : providerLabel(provider) }
const priorityItems=computed(()=>{
  const result=findings.value.filter(finding=>finding.checkStatus!=='verified').slice(0,3).map(finding=>({id:'finding-'+finding.id,title:runtimeRuleLabels[finding.rule]||finding.rule,detail: `${finding.service} · ${finding.method} ${finding.route}`,stage:checkStatusLabels[finding.checkStatus]||finding.checkStatus,next:'查看检查与处置依据',route:props.home+'/checks/'+finding.checkId,icon:'warning'}))
  if(result.length<3&&props.overview?.counts.inReview)result.push({id:'review',title:`${props.overview.counts.inReview} 项检查等待复核`,detail:'当前授权工作区 · 具体采用范围见检查记录',stage:'待复核',next:'核对证据与独立复核条件',route:props.home+'/checks',icon:'checks'})
  const source=sources.value.find(item=>['failed','stale','revoked'].includes(item.state))
  if(result.length<3&&source)result.push({id:'source-'+source.id,title:source.name+'的来源状态需关注',detail:sourceProvider(source.provider),stage:sourceStates[source.state]||'待核实',next:'查看来源与补采缺口',route:sourceTarget(source.kind),icon:'integrations'})
  return result
})
const sceneLinks=[{id:'governance',label:'数据治理',icon:'classification',desc:'来源、分类与采用'},{id:'personal',label:'个人信息',icon:'user',desc:'用途与保护依据'},{id:'domestic',label:'国内合规',icon:'checks',desc:'要求与证据对照'},{id:'crossborder',label:'数据跨境',icon:'data-flows',desc:'登记与实际去向'},{id:'ai',label:'AI 数据安全',icon:'ai',desc:'输入、工具与出口'},{id:'sharing',label:'共享与委托',icon:'integrations',desc:'提供范围与权限'},{id:'incident',label:'事件处置',icon:'shield',desc:'调查、处置与复测'}]
const graph=ref<DataFlowGraph|null>(null), graphLoading=ref(false), graphError=ref(''), selectedId=ref('')
let graphRequest:AbortController|undefined
const selectedNode=computed(()=>graph.value?.nodes.find(node=>node.id===selectedId.value)??graph.value?.nodes[0]??null)
const selectedEdges=computed(()=>graph.value?.edges.filter(edge=>edge.from===selectedNode.value?.id||edge.to===selectedNode.value?.id)??[])
function selectNode(node:DataFlowNode){selectedId.value=node.id}
async function loadGraph(){graphRequest?.abort();const current=new AbortController();graphRequest=current;graphLoading.value=true;graphError.value='';try{const slug=decodeURIComponent(props.home.split('/')[1]||'');const result=await request<DataFlowGraph>(workspacePath(slug)+'/data-flows',{signal:current.signal});if(!current.signal.aborted){graph.value=result;if(!result.nodes.some(node=>node.id===selectedId.value))selectedId.value=result.nodes[0]?.id||''}}catch(error){if(!current.signal.aborted){if(error instanceof ApiError&&error.status===401)emit('sessionExpired');else graphError.value=describeError(error)}}finally{if(!current.signal.aborted)graphLoading.value=false}}
watch(()=>[props.home,props.overview?.generatedAt],()=>void loadGraph(),{immediate:true});onBeforeUnmount(()=>graphRequest?.abort())
</script>

<template>
  <div class="workspace-overview governance-overview" :aria-busy="loading">
    <header class="overview-heading">
      <div>
        <p class="eyebrow">工作区 / 当前关注</p><h1>先处理最需要关注的事。</h1>
        <p v-if="overview?.generatedAt">工作区数据更新于 <time :datetime="overview.generatedAt">{{ formatDate(overview.generatedAt) }}</time></p>
        <p v-else>查看当前工作区的数据接入、治理进度和待办事项。</p>
      </div>
      <div class="page-actions">
        <button type="button" class="button button-secondary" :disabled="loading" @click="emit('refresh')"><Icon name="automation" />{{ loading ? '刷新中…' : '刷新数据' }}</button>
        <a class="button button-primary" :href="home + '/scenarios'"><Icon name="checks" />按场景检查</a>
      </div>
    </header>

    <div class="governance-overview-board"><section class="panel governance-priorities"><div class="panel-heading"><div><h2>需要你继续的工作</h2><p>从已取得的发现和待复核记录进入具体对象。</p></div></div><ol v-if="priorityItems.length" class="governance-priority-list"><li v-for="(item,index) in priorityItems" :key="item.id"><span class="governance-priority-index">{{index+1}}</span><div><h3><Icon :name="item.icon"/>{{item.title}}</h3><p>{{item.detail}}</p><small>下一步：{{item.next}}</small></div><a class="button button-secondary" :href="item.route">{{item.stage}}<Icon name="chevron"/></a></li></ol><div v-else class="empty-state"><Icon name="checks"/><h3>{{overview?'当前预览没有待办记录':'正在读取工作区待办…'}}</h3><p>未取得待办不表示来源覆盖完整；可进入场景核对明确对象和证据缺口。</p><a class="button button-primary" :href="home+'/scenarios'">选择检查场景</a></div></section><section class="panel governance-source-health"><div class="panel-heading"><div><h2>来源与证据健康</h2><p>查看最近来源记录及观察边界。</p></div><a class="table-link" :href="home+'/tools'">管理来源</a></div><div class="governance-evidence-pipeline" aria-label="来源、采集与采用三个独立阶段"><span><Icon name="integrations"/><strong>授权来源</strong></span><Icon name="arrow"/><span><Icon name="automation"/><strong>采集记录</strong></span><Icon name="arrow"/><span><Icon name="reports"/><strong>采用证据</strong></span></div><ul v-if="sources.length" class="governance-health-list"><li v-for="source in sources.slice(0,3)" :key="source.kind+':'+source.id"><a :href="sourceTarget(source.kind)"><Icon :name="sourceIcon(source.provider)"/><span><strong>{{source.name}}</strong><small>{{source.lastObservedAt||source.lastRunAt?formatDate(source.lastObservedAt||source.lastRunAt||''):'尚无来源时点'}}</small></span><span class="badge" :class="sourceStatusClass(source.state)">{{sourceStates[source.state]||'状态待核实'}}</span><Icon name="chevron"/></a></li></ul><p v-else class="empty-state">尚无接入来源，可从专业工具配置授权采集。</p><p class="governance-inline-note">最多预览3项。近期有记录、完整覆盖与措施有效分别核对。</p></section></div>
    <section class="panel governance-scene-directory"><div class="panel-heading"><div><h2>按你要解决的问题进入</h2><p>保持同一工作区，按任务选择实际检查范围。</p></div></div><div class="governance-scene-shortcuts"><a v-for="scene in sceneLinks" :key="scene.id" :href="home+'/scenarios/'+scene.id"><Icon :name="scene.icon"/><strong>{{scene.label}}</strong><span>{{scene.desc}}</span></a></div></section>
    <details class="panel governance-overview-detail"><summary>工作区统计、完整来源预览与关系证据 <Icon name="chevron"/></summary>
    <ul class="overview-metrics" aria-label="工作区治理指标">
      <li v-for="metric in metrics" :key="metric.label">
        <a :href="home + '/' + metric.route" class="overview-metric-link">

          <span class="overview-metric-copy" :data-tone="metric.tone"><span>{{metric.label}}</span><strong>{{metric.value??'—'}}</strong><small>当前授权工作区</small></span>
          <Icon name="chevron" />
        </a>
      </li>
    </ul>

    <div class="overview-primary-grid">
      <section class="panel overview-flow-panel" aria-labelledby="overview-flow-title"><div class="overview-panel-heading"><div><h2 id="overview-flow-title">赤翎 · 数据关系</h2><p v-if="graph">{{graph.summary.nodes}} 个节点 · {{graph.summary.edges}} 条关系</p></div><a class="button button-secondary" :href="home+'/data-flows'">查看图谱与历史</a></div><p v-if="graphError" class="message message-error overview-graph-error" role="alert">{{graphError}}<button class="button button-secondary" type="button" @click="loadGraph">重新读取</button></p><FeatherGraph :graph="graph" :loading="graphLoading" :selected="selectedNode?.id" @select="selectNode"/><div class="overview-flow-legend"><span>有依据的关系 · 仅覆盖当前已观察来源</span><time v-if="graph" :datetime="graph.generatedAt">{{formatDate(graph.generatedAt)}}</time></div></section>
      <aside class="panel overview-relation-detail"><div class="overview-panel-heading"><h2>关系详情</h2></div><div v-if="selectedNode" class="overview-relation-body"><h3>{{selectedNode.label}}</h3><div class="overview-relation-tags"><span class="badge">{{dataFlowNodeLabels[selectedNode.kind]}}</span><span v-for="category in selectedNode.categories" :key="category" class="badge status-in_review">{{assetCategoryLabels[category]||category}}</span></div><dl><div><dt>关联服务</dt><dd>{{selectedNode.service||'未声明'}}</dd></div><div><dt>来源记录</dt><dd>{{selectedNode.evidence.length}} 项</dd></div><div><dt>直接关系</dt><dd>{{selectedEdges.length}} 条</dd></div></dl><ol class="overview-proof-spine"><li v-for="(proof,index) in selectedNode.evidence.slice(0,4)" :key="index"><strong>{{dataFlowEvidenceLabels[proof.kind]||proof.kind}}</strong><span>{{proof.source}}</span><time v-if="proof.observedAt" :datetime="proof.observedAt">{{formatDate(proof.observedAt)}}</time></li></ol><p v-if="!selectedNode.evidence.length" class="field-hint">此节点没有附带来源记录，具体覆盖需继续核对。</p><a class="button button-primary" :href="selectedNode.assetId?home+'/classification/'+selectedNode.assetId:home+'/data-flows'">{{selectedNode.assetId?'查看资产与依据':'查看关系与证据'}}</a></div><p v-else class="empty-state">接入有效来源后，可选择图中节点查看实际依据。</p></aside>
    </div>

    <div class="overview-secondary-grid">
      <section class="panel overview-findings" aria-labelledby="overview-findings-title">
        <div class="overview-panel-heading"><h2 id="overview-findings-title">最新运行时发现</h2><a class="quiet-link" :href="home + '/api-security/runtime'">查看全部 <Icon name="chevron" /></a></div>
        <div v-if="findings.length" class="table-scroll" tabindex="0" role="region" aria-labelledby="overview-findings-title">
          <table class="data-table overview-findings-table">
            <thead><tr><th scope="col">发现与接口</th><th scope="col">服务</th><th scope="col">检查状态</th><th scope="col"><span class="visually-hidden">操作</span></th></tr></thead>
            <tbody>
            <tr v-for="finding in findings" :key="finding.id"><th scope="row"><strong>{{ runtimeRuleLabels[finding.rule] }}</strong><span class="table-secondary mono">{{ finding.method }} {{ finding.route }}</span></th><td>{{ finding.service }}<span v-if="finding.risk" class="table-secondary">{{ runtimeRiskSeverityLabels[finding.risk.severity] }}风险</span><span v-else class="table-secondary">风险待研判</span></td><td><span class="badge status" :class="'status-' + finding.checkStatus">{{ checkStatusLabels[finding.checkStatus] }}</span></td><td><a class="overview-row-action" :href="home + '/checks/' + finding.checkId" :aria-label="'查看关联检查 #' + finding.checkId">查看 <Icon name="chevron" /></a></td></tr>
          </tbody>
          </table>
        </div>
        <div v-else class="overview-empty"><Icon name="shield" /><strong>{{ overview ? '暂无运行时发现' : '正在读取运行时发现…' }}</strong><p>接入运行时来源并导入对应服务契约后，查看实际观测到的差异。</p><a :href="home + '/api-security/runtime'">进入运行时观测 <Icon name="chevron" /></a></div>
      </section>
      <section class="panel overview-collections" aria-labelledby="overview-collections-title">
        <div class="overview-panel-heading"><h2 id="overview-collections-title">采集来源状态</h2><a class="quiet-link" :href="home + '/tools'">管理来源 <Icon name="chevron" /></a></div>
        <ul v-if="sources.length" class="overview-source-list"><li v-for="source in sources" :key="source.kind + ':' + source.id"><Icon :name="sourceIcon(source.provider)" /><span class="overview-source-name"><a :href="sourceTarget(source.kind)">{{ source.name }}</a><small>{{ sourceProvider(source.provider) }}</small></span><span class="overview-source-status" :data-state="source.state">{{ sourceStates[source.state] || '状态待确认' }}</span><time v-if="source.lastObservedAt || source.lastRunAt" :datetime="source.lastObservedAt || source.lastRunAt">{{ formatDate(source.lastObservedAt || source.lastRunAt || '') }}</time><span v-else class="overview-source-time">尚无采集记录</span></li></ul>
        <div v-else class="overview-empty"><Icon name="automation" /><strong>尚无接入来源</strong><p>配置 PostgreSQL 自动采集，或接入独立 Agent 与应用探针。</p><a :href="home + '/automation'">添加采集来源 <Icon name="chevron" /></a></div>
        <p v-if="sources.length" class="overview-source-note">来源数按配置统计，包含暂停的发现任务及尚未撤销的集成；此处最多预览6项。状态来自最近记录，不代表实时连通性。</p>
      </section>
    </div>

    <details v-if="overview" class="panel overview-records"><summary><span>最近登记资产</span><span>{{ overview.recentAssets.length }} 项记录 <Icon name="chevron" /></span></summary><div v-if="overview.recentAssets.length" class="table-scroll" tabindex="0" role="region" aria-label="最近登记资产"><table class="data-table overview-asset-table"><thead><tr><th scope="col">资产名称</th><th scope="col">所属系统</th><th scope="col">数据类别</th><th scope="col">业务分级</th><th scope="col">登记时间</th></tr></thead><tbody><tr v-for="asset in overview.recentAssets" :key="asset.id"><th scope="row"><a class="table-link" :href="home + '/classification/' + asset.id">{{ asset.name }}</a><span class="table-secondary">{{ asset.sourceProvider ? providerLabel(asset.sourceProvider) : '手工登记' }}</span></th><td>{{ asset.system || '—' }}</td><td>{{ assetCategoryLabels[asset.category || ''] || '待分类' }}</td><td>{{ assetBusinessLevelLabels[asset.businessLevel || ''] || '待分级' }}</td><td class="date-text">{{ formatDate(asset.createdAt) }}</td></tr></tbody></table></div><p v-else class="empty-state">完成采集或登记首项资产后，这里会显示近期记录。</p></details>
    <details v-if="overview" class="panel overview-records"><summary><span>近期导入批次</span><span>{{ overview.recentImports.length }} 项记录 <Icon name="chevron" /></span></summary><div v-if="overview.recentImports.length" class="table-scroll" role="region" tabindex="0" aria-label="近期导入批次"><table class="data-table overview-import-table"><thead><tr><th scope="col">来源与批次</th><th scope="col">新增</th><th scope="col">已有</th><th scope="col">导入时间</th></tr></thead><tbody><tr v-for="run in overview.recentImports" :key="run.id"><th scope="row">{{ run.source }}<span class="table-secondary">{{ providerLabel(run.provider) }} · {{ run.batchId }}</span></th><td>{{ run.created }}</td><td>{{ run.existing }}</td><td class="date-text">{{ formatDate(run.createdAt) }}</td></tr></tbody></table></div><p v-else class="empty-state">完成首次采集后，这里会显示导入批次和写入数量。</p></details>
    </details>
  </div>
</template>

<style scoped>
.overview-heading>div:first-child{min-width:0}.overview-heading .page-actions{flex-shrink:0}
.overview-metric-copy>small,.overview-panel-heading p,.overview-flow-legend,.overview-proof-spine li,.overview-proof-spine li time,.overview-source-name small,.overview-source-status,.overview-source-list time,.overview-source-time,.overview-source-note,.overview-records>summary>span:last-child{font-size:12px}
.overview-primary-grid>*,.overview-secondary-grid>*{min-width:0}
.overview-flow-legend{flex-wrap:wrap;color:var(--nav-text)}
.overview-proof-spine{border-color:var(--line)}.overview-proof-spine li::before{background:var(--accent);box-shadow:0 0 0 1px var(--line)}
.overview-source-list>li{align-items:start}.overview-source-name>a{line-height:1.6}.overview-source-status{padding-top:1px}
.overview-findings-table{min-width:620px;table-layout:fixed}.overview-findings-table th:first-child{width:44%}.overview-findings-table th:nth-child(2){width:26%}.overview-findings-table th:nth-child(3){width:20%}.overview-findings-table th:last-child{width:10%}.overview-findings-table .table-secondary{font-size:12px;overflow-wrap:anywhere}
.overview-records>summary{flex-wrap:wrap}.overview-records[open]>summary{border-bottom:1px solid var(--line)}
</style>
