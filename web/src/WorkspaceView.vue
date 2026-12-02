<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import {
  ApiError, assetBusinessLevelLabels as businessLevels, assetCategoryLabels as assetCategories,
  describeError, formatDate, providerLabel, request, workspacePath,
  type Asset, type AssetDraft, type AssetPage, type Workspace,
} from './api'
import Icon from './Icon.vue'
import './governance-workspace.css'

const props = defineProps<{ workspace: Workspace }>()
const emit = defineEmits<{ sessionExpired: [] }>()
const workspaceUrl = workspacePath(props.workspace.slug)
const home = `#/${encodeURIComponent(props.workspace.slug)}`
const canEdit = computed(() => ['owner', 'operator'].includes(props.workspace.role))
const assets = ref<Asset[]>([])
const assetQuery = ref('')
const assetScope = ref('')
const selectedAssetId = ref<string>('')
const providerScopes = [ { id: '', label: '全部资产' }, { id: 'database', label: '数据库' }, { id: 'api', label: 'API' }, { id: 'other', label: '其他来源' } ]
function assetScopeOf(asset: Asset) {
  if (['postgresql','mysql','mariadb','mongodb','sqlserver','oracle','clickhouse','db2','redis'].includes(asset.sourceProvider || '')) return 'database'
  if (['openapi', 'runtime-api'].includes(asset.sourceProvider || '')) return 'api'
  return 'other'
}
const visibleAssets = computed(() => assets.value.filter(asset => (!assetScope.value || assetScopeOf(asset) === assetScope.value) &&
  (!assetQuery.value.trim() || [asset.name, asset.system, asset.ownerTeam, asset.source, asset.sourceRef].some(value => value?.toLocaleLowerCase().includes(assetQuery.value.trim().toLocaleLowerCase())))))
const selectedAsset = computed(() => visibleAssets.value.find(asset => String(asset.id) === selectedAssetId.value) || visibleAssets.value[0])
const assetGroups = computed(() => [...new Set(visibleAssets.value.map(asset=>asset.system||'未登记系统'))].map(name=>({name,items:visibleAssets.value.filter(asset=>(asset.system||'未登记系统')===name)})))
const cursor = ref<number | null>(null)
const loading = ref(true)
const loadError = ref('')
const loaded = ref(false)
let active: AbortController | null = null

const showAssetForm = ref(false)
const openFormButton = ref<HTMLButtonElement | null>(null)
const assetNameInput = ref<HTMLInputElement | null>(null)
const draft = reactive<AssetDraft>({ name: '', system: '', ownerTeam: '' })
const saving = ref(false)
const formError = ref('')
const notice = ref('')
const statutoryCategories: Record<string, string> = { general: '一般数据', important: '重要数据', core: '核心数据' }

function knownClassification(value?: string) {
  return Boolean(value && value !== 'unknown')
}

function hasAssetMetadata(asset: Asset) {
  return [asset.category, asset.businessLevel, asset.statutoryCategory].some(knownClassification) ||
    Boolean(asset.classificationBasis || asset.description)
}

function reportError(error: unknown, output: { value: string }) {
  if (error instanceof ApiError && error.status === 401) emit('sessionExpired')
  else output.value = describeError(error)
}

async function load(append = false) {
  active?.abort()
  const operation = new AbortController()
  active = operation
  const options = { signal: operation.signal }
  loading.value = true
  loadError.value = ''
  try {
    const query = append && cursor.value !== null ? `?after=${encodeURIComponent(cursor.value)}` : ''
    const result = await request<AssetPage>(workspaceUrl + '/assets' + query, options)
    assets.value = append ? [...assets.value, ...result.items] : result.items
    cursor.value = result.nextCursor
    loaded.value = true
  } catch (error) {
    if (!operation.signal.aborted) reportError(error, loadError)
  } finally {
    if (!operation.signal.aborted) loading.value = false
  }
}

async function openAssetForm() {
  showAssetForm.value = true
  await nextTick()
  assetNameInput.value?.focus()
}

async function closeAssetForm() {
  Object.assign(draft, { name: '', system: '', ownerTeam: '' })
  formError.value = ''
  showAssetForm.value = false
  await nextTick()
  openFormButton.value?.focus()
}

async function createAsset() {
  if (saving.value || !canEdit.value) return
  saving.value = true
  formError.value = ''
  notice.value = ''
  try {
    const asset = await request<Asset>(workspaceUrl + '/assets', {
      method: 'POST',
      body: JSON.stringify({
        name: draft.name.trim(), system: draft.system.trim(), ownerTeam: draft.ownerTeam.trim(),
      }),
    })
    await closeAssetForm()
    notice.value = `已登记资产「${asset.name}」。`
    await load()
  } catch (error) {
    reportError(error, formError)
  } finally {
    saving.value = false
  }
}

onMounted(() => { void load() })
onBeforeUnmount(() => active?.abort())
</script>

<template>
  <header class="page-header">
    <div>
      <p class="eyebrow">AI 数据安全</p>
      <h1>数据资产</h1>
      <p>核对数据资产的来源、责任和字段证据。</p>
    </div>
    <button v-if="canEdit" v-show="!showAssetForm" ref="openFormButton" type="button" class="button button-primary"
            aria-controls="asset-create-form" :aria-expanded="showAssetForm" @click="openAssetForm">
      <Icon name="plus" />登记资产
    </button>
  </header>

  <div v-if="loadError" class="message message-error page-feedback" role="alert">
    <p>{{ loadError }}</p>
    <button class="button button-secondary" type="button" @click="load()">重新加载</button>
  </div>
  <p v-if="loading && !loaded" class="message page-feedback" role="status">正在加载工作区数据…</p>

    <p v-if="notice" class="message message-success page-feedback" role="status">{{ notice }}</p>
    <section v-if="canEdit" v-show="showAssetForm" id="asset-create-form" class="panel form-panel asset-form" aria-labelledby="asset-form-title">
      <h2 id="asset-form-title">登记新资产</h2>
      <p v-if="formError" class="message message-error page-feedback" role="alert">{{ formError }}</p>
      <form @submit.prevent="createAsset">
        <div class="field"><label for="asset-name">资产名称</label><input id="asset-name" ref="assetNameInput" v-model="draft.name" required></div>
        <div class="field"><label for="asset-system">所属系统</label><input id="asset-system" v-model="draft.system" required></div>
        <div class="field"><label for="asset-owner">责任团队</label><input id="asset-owner" v-model="draft.ownerTeam"></div>
        <div class="form-actions">
          <button class="button button-primary" type="submit" :disabled="saving">{{ saving ? '保存中…' : '保存资产' }}</button>
          <button class="button button-secondary" type="button" :disabled="saving" @click="closeAssetForm">取消</button>
        </div>
      </form>
    </section>
    <div v-if="loaded" class="governance-adoption-band"><Icon name="classification"/><strong>当前对象：{{selectedAsset?.name||'尚未选择资产'}}</strong><span>Asset #{{selectedAsset?.id||'—'}}</span><span>已加载 {{assets.length}} 项 · 当前条件 {{visibleAssets.length}} 项</span><span v-if="cursor!==null" class="badge status-draft">仍有未加载记录</span></div>
    <div v-if="loaded" class="asset-workbench governance-assets"><aside class="panel governance-asset-tree"><div class="panel-heading"><h2>资产目录</h2></div><details v-for="group in assetGroups" :key="group.name" open><summary><Icon name="workspace"/>{{group.name}}</summary><button v-for="asset in group.items" :key="asset.id" type="button" :class="{selected:selectedAsset?.id===asset.id}" :aria-pressed="selectedAsset?.id===asset.id" @click="selectedAssetId=String(asset.id)"><Icon :name="assetScopeOf(asset)==='api'?'api-security':'assets'"/><span>{{asset.name}}</span></button></details><p v-if="!assetGroups.length" class="empty-state">当前条件没有已加载对象。</p><p class="governance-inline-note">按已登记系统分组，不表示运行时流向。</p></aside><section class="panel" aria-labelledby="assets-title" :aria-busy="loading">
      <div class="panel-heading"><div><h2 id="assets-title"><Icon name="assets"/>资产台账</h2><p>包含自动采集、目录导入和人工登记的资产。</p></div><span class="badge">已加载 {{ assets.length }} 项</span></div>
      <div class="asset-scope-tabs" role="group" aria-label="筛选已加载资产的来源"><button v-for="scope in providerScopes" :key="scope.id" class="asset-scope-tab" :class="{ active: assetScope === scope.id }" type="button" :aria-pressed="assetScope === scope.id" @click="assetScope = scope.id">{{ scope.label }}</button></div>
      <div class="filter-bar asset-search"><label class="field" for="asset-search">搜索已加载资产<input id="asset-search" v-model="assetQuery" type="search" placeholder="资产名称 / 系统 / 责任团队"></label><a class="table-link" :href="home + '/asset-catalog'">业务资产目录</a><button type="button" class="button button-secondary" :disabled="loading" @click="load()">刷新台账</button></div>
      <p v-if="cursor !== null" class="table-hint">筛选作用于已加载记录，继续加载可扩大查看范围。</p>
      <div v-if="visibleAssets.length" class="table-scroll asset-table-scroll" role="region" tabindex="0" aria-labelledby="assets-title">
        <table class="data-table asset-table"><colgroup><col class="asset-col-name"><col class="asset-col-system"><col class="asset-col-source"><col class="asset-col-owner"><col class="asset-col-date"></colgroup>
          <thead>
            <tr><th scope="col">资产名称</th><th scope="col">所属系统</th><th scope="col">来源与引用</th><th scope="col">责任团队</th><th scope="col" class="table-date">登记时间</th></tr>
          </thead>
          <tbody>
            <tr v-for="asset in visibleAssets" :key="asset.id" :class="{ 'asset-selected': asset.id === selectedAsset?.id }">
              <th scope="row">
                <button class="asset-name" type="button" :title="asset.name" :aria-pressed="asset.id === selectedAsset?.id" @click="selectedAssetId = String(asset.id)">{{ asset.name }}</button>
                <a v-if="asset.sourceProvider === 'postgresql'"
                   class="table-link postgres-inspection-link" :href="home + '/assets/' + asset.id"
                   :aria-label="'查看 ' + asset.name + ' 的字段与权限'">字段与权限</a>

              </th>
              <td class="asset-system-cell" :title="asset.system">{{ asset.system }}</td>
              <td>
                <span class="asset-source-name" :title="asset.source || '人工登记'">{{ asset.source || '人工登记' }}</span>
                <span v-if="asset.sourceProvider === 'openapi'" class="table-secondary">OpenAPI 契约</span>
                <span v-else-if="asset.sourceProvider === 'runtime-api'" class="table-secondary">API 运行时</span>
                <span v-if="asset.sourceRef" class="table-secondary mono" :title="asset.sourceRef">{{ asset.sourceRef }}</span>
              </td>
              <td>{{ asset.ownerTeam || '—' }}</td>
              <td class="date-text table-date"><time :datetime="asset.createdAt">{{ formatDate(asset.createdAt) }}</time></td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-else class="empty-state">
        <strong>{{ assets.length ? '没有匹配的资产' : '暂无资产' }}</strong>
        <p>{{ assets.length ? '调整搜索条件或来源筛选后重试。' : canEdit ? '可登记首个资产，或导入客户侧采集清单。' : '工作区登记资产后将在此显示。' }}</p>
      </div>
      <div v-if="assets.length || cursor !== null" class="pagination-more">
        <p class="pagination-summary" role="status">显示 <strong>{{ visibleAssets.length }}</strong> / 已加载 {{ assets.length }} 项</p>
        <button v-if="cursor !== null" type="button" class="button button-secondary" :disabled="loading" @click="load(true)">
          {{ loading ? '正在加载…' : '加载更多' }}
        </button>
      </div>
    </section>
    <aside class="context-rail asset-context"><section class="panel" aria-labelledby="asset-summary-title"><div class="panel-heading"><div><p class="eyebrow">当前资产</p><h2 id="asset-summary-title">{{ selectedAsset?.name || '资产详情' }}</h2></div></div><template v-if="selectedAsset"><dl class="detail-list"><div><dt>所属系统</dt><dd>{{ selectedAsset.system || '未记录' }}</dd></div><div><dt>责任团队</dt><dd>{{ selectedAsset.ownerTeam || '未记录' }}</dd></div><div><dt>来源类型</dt><dd>{{ providerLabel(selectedAsset.sourceProvider || '') || selectedAsset.source || '人工登记' }}</dd></div><div><dt>来源引用</dt><dd class="mono">{{ selectedAsset.sourceRef || '未记录' }}</dd></div><div v-if="hasAssetMetadata(selectedAsset)"><dt>数据属性</dt><dd>{{ assetCategories[selectedAsset.category || ''] || '待判定' }}</dd></div><div><dt>内部敏感级别</dt><dd>{{ businessLevels[selectedAsset.businessLevel || ''] || '待判定' }}</dd></div><div><dt>法定类别</dt><dd>{{ statutoryCategories[selectedAsset.statutoryCategory || ''] || '待认定' }}</dd></div><div><dt>登记时间</dt><dd><time :datetime="selectedAsset.createdAt">{{ formatDate(selectedAsset.createdAt) }}</time></dd></div><div v-if="selectedAsset.classificationBasis"><dt>判定依据</dt><dd class="text-block">{{selectedAsset.classificationBasis}}</dd></div><div v-if="selectedAsset.description"><dt>说明</dt><dd class="text-block">{{selectedAsset.description}}</dd></div></dl><div class="asset-context-actions"><a v-if="selectedAsset.sourceProvider === 'postgresql'" class="button button-primary" :href="home + '/assets/' + selectedAsset.id">字段与权限</a><a class="button button-secondary" :href="home + '/classification/' + selectedAsset.id">查看分类与依据</a><a class="table-link" :href="home + '/activities'">查看处理活动</a></div></template><p v-else class="empty-state">选择一项资产查看其来源和分类。</p></section><section class="panel scope-explanation"><h3>来源与确认</h3><p>来源引用用于追溯自动采集与导入。分类判定保留采用标准、规则依据和变更版本。</p><a class="table-link" :href="home + '/automation'">查看自动采集 <Icon name="chevron" /></a></section></aside></div>
</template>

<style scoped>
.asset-context{display:grid;gap:16px}.asset-table .mono{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:100%}.asset-workbench{display:grid;grid-template-columns:minmax(0,1fr) 300px;align-items:start;gap:16px}.asset-workbench>*{min-width:0}.asset-scope-tabs{display:flex;flex-wrap:wrap;gap:22px;border-bottom:1px solid var(--line);padding:0 20px}.asset-scope-tab{padding:12px 0;border:0;border-bottom:2px solid transparent;background:none;color:var(--secondary);font:inherit;cursor:pointer;white-space:nowrap}.asset-scope-tab.active{color:var(--accent);border-bottom-color:var(--accent);font-weight:700}.asset-table{min-width:980px;table-layout:fixed}.asset-col-name{width:280px}.asset-col-system{width:180px}.asset-col-source{width:230px}.asset-col-owner{width:180px}.asset-col-date{width:180px}.asset-table .asset-name{display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;white-space:normal;overflow-wrap:anywhere;max-width:100%}.asset-system-cell,.asset-source-name{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;overflow-wrap:normal;word-break:normal;max-width:100%}.asset-source-name{display:block}.asset-table-scroll{max-height:calc(100vh - 410px);min-height:300px;overflow:auto}.asset-name{display:block;border:0;padding:0;background:none;font:inherit;font-weight:650;text-align:left;color:var(--accent);cursor:pointer;overflow-wrap:anywhere}.asset-selected{background:var(--accent-soft)}.asset-selected>th{box-shadow:inset 1px 0 var(--accent)}.asset-context .detail-list{grid-template-columns:minmax(0,1fr);gap:14px}.asset-context dd{overflow-wrap:anywhere}.asset-context-actions{display:flex;flex-direction:column;align-items:stretch;gap:8px;padding:4px 20px 20px}.asset-context-actions>.table-link{padding-top:6px}.scope-explanation{padding:20px}.scope-explanation h3{font-size:14px}.scope-explanation p{font-size:12px;color:var(--secondary);line-height:1.75;margin:10px 0}.scope-explanation .table-link{display:inline-flex;align-items:center;gap:8px}.asset-form form{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px}.asset-form .field{margin:0}.asset-form .form-actions{grid-column:1/-1;margin:0}@media(max-width:1399px){.asset-workbench{grid-template-columns:minmax(0,1fr) 270px}}
</style>
