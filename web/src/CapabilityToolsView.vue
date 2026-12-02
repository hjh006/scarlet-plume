<script setup lang="ts">
import { defineAsyncComponent, h, type Component, onBeforeUnmount, onMounted, ref, computed } from 'vue'
import type { Workspace } from './api'
import { parseBrowserAnnotation } from './browser-annotations'
import Icon from './Icon.vue'
import { scenarioContextHref } from './scenario-context'
function panel(loader:()=>Promise<{default:Component}>){return defineAsyncComponent({loader,delay:0,loadingComponent:()=>h('p',{class:'message',role:'status'},'正在载入工具…'),timeout:20000,errorComponent:()=>h('section',{class:'message message-error',role:'alert'},[h('p','工具资源暂时无法载入，请检查网络连接。'),h('button',{type:'button',class:'button button-secondary',onClick:()=>window.location.reload()},'重新载入页面')])})}
const BrowserAnnotationsPanel=panel(()=>import('./BrowserAnnotationsPanel.vue'))
const FileDiscoveryPanel=panel(()=>import('./FileDiscoveryPanel.vue'))
const ValueSearchPanel=panel(()=>import('./ValueSearchPanel.vue'))
const OperationsReportsPanel=panel(()=>import('./OperationsReportsPanel.vue'))
const ClassificationDeliveryPanel=panel(()=>import('./ClassificationDeliveryPanel.vue'))
const DataSecurityPanel=panel(()=>import('./DataSecurityPanel.vue'))
const props=defineProps<{workspace:Workspace}>();const emit=defineEmits<{sessionExpired:[]}>()
const tabs = [
  { id: 'files', label: '文件接入' },
  { id: 'value-search', label: '数据指纹溯源' },
  { id: 'data-security', label: '数据外发与调查' },
  { id: 'reports', label: '运营报告' },
  { id: 'delivery', label: '发布交付' },
] as const
type CapabilityTab = typeof tabs[number]['id'] | 'browser'

function validAnnotation(value: string | null): value is string {
  if (!value || value.length > 132000 || !/^[A-Za-z0-9_-]+$/.test(value)) return false
  try {
    const binary = atob(value.replace(/-/g, '+').replace(/_/g, '/'))
    const text = new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(binary, character => character.charCodeAt(0)))
    parseBrowserAnnotation(JSON.parse(text))
    return true
  } catch {
    return false
  }
}

function read(): { id: CapabilityTab; annotation?: string } {
  const params = new URLSearchParams(location.hash.split('?')[1] || '')
  const value = params.get('tab')
  if (value === 'browser') {
    const annotation = params.get('annotation')
    if (validAnnotation(annotation)) return { id: 'browser', annotation }
    const oldURL = window.location.href
    const url = new URL(oldURL)
    params.set('tab', 'files')
    params.delete('annotation')
    url.hash = url.hash.split('?')[0] + '?' + params
    window.history.replaceState(window.history.state, '', url)
    queueMicrotask(() => window.dispatchEvent(new HashChangeEvent('hashchange', { oldURL, newURL: url.href })))
  }
  return { id: tabs.find(tab => tab.id === value)?.id ?? 'files' }
}

const capabilityDetails: Record<CapabilityTab,{icon:string;title:string;stages:string[];input:string;output:string;boundary:string}>={
 browser:{icon:'api-lifecycle',title:'浏览器辅助打标',stages:['选中页面字段','形成接口字段候选','人工核对并采用'],input:'显式选择的结构化字段元数据',output:'候选关联、来源引用与人工确认',boundary:'不采完整页面正文或输入值；同名候选不代表已证实 DOM 到 API 血缘。'},
 files:{icon:'reports',title:'授权文件内容识别',stages:['明确文件授权','客户侧有界识别','核对命中与覆盖缺口'],input:'已授权的文件及预算范围',output:'类型命中、来源摘要与覆盖限制',boundary:'仅处理明确授权的文件范围，不推导未接入目录或任意格式的识别质量。'},
 'value-search':{icon:'search',title:'源端指纹溯源',stages:['建立等值查询','客户侧来源查找','核对命中与显式关系'],input:'源端 HMAC 等值查询 token',output:'来源命中与有证据的转换关系',boundary:'不上传具体值原文，不表示通用解密或自动补全内部数据链路。'},
 delivery:{icon:'integrations',title:'事件与证据交付',stages:['核对事件和发布范围','发送至受控目标','核对接收回执'],input:'受控安全事件或已发布分类快照',output:'交付记录、目标与接收回执',boundary:'接收回执记录通知或发布内容的送达，处置结果以来源执行回执为准。'},
 reports:{icon:'reports',title:'运营技术报告',stages:['明确窗口与来源','核对实际采用证据','冻结报告与缺项'],input:'明确来源、实际窗口与证据范围',output:'可下载技术快照及完整缺项',boundary:'有限审计窗口不等于完整月度日志，内部报告形成不等于正式对外提交。'},
 'data-security':{icon:'shield',title:'外发与终端调查',stages:['核对来源事件','受控动作与回执','新观察与功能验证'],input:'授权来源、事件及准确目标',output:'阶段回执、复测与独立核验依据',boundary:'原生配置、主动集成与用户会话响应范围不同；Windows 功能仍需真实设备证据。'},
}
const selection = ref(read())
const tab = computed(() => selection.value.id)
const current = computed(() => capabilityDetails[tab.value])
const operationsTab = computed(() => ['data-security', 'reports', 'delivery'].includes(tab.value))
function openTool(){document.getElementById('capability-tool-body')?.scrollIntoView({block:'start',behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'auto':'smooth'})}
function changed(){selection.value=read()}
function choose(id: typeof tabs[number]['id']){
  const oldURL=window.location.href
  const url=new URL(oldURL),[path,query='']=url.hash.split('?'),params=new URLSearchParams(query)
  params.set('tab',id);params.delete('annotation');url.hash=path+'?'+params
  window.history.replaceState(window.history.state,'',url)
  selection.value={id}
  window.dispatchEvent(new HashChangeEvent('hashchange',{oldURL,newURL:url.href}))
}
onMounted(()=>window.addEventListener('hashchange',changed));onBeforeUnmount(()=>window.removeEventListener('hashchange',changed))
</script>
<template>
  <section class="capability-tools">
    <header class="page-header">
      <div>
        <p class="eyebrow">{{ operationsTab ? '安全运营' : 'AI 数据安全' }}</p>
        <h1>{{ current.title }}</h1>
        <p>{{ current.input }} · {{ current.output }}</p>
      </div>
      <a class="button" :href="scenarioContextHref(workspace.slug, operationsTab ? 'operations' : 'classification')">{{ operationsTab ? '查看运营与处置' : '返回分类分级' }}</a>
    </header>
    <nav v-if="tab !== 'browser'" class="capability-tabs" aria-label="数据来源与安全运营工具">
      <button v-for="item in tabs" :key="item.id" type="button" :class="{ active: tab === item.id }" :aria-pressed="tab === item.id" @click="choose(item.id)">
        <Icon :name="capabilityDetails[item.id].icon" :label="item.label" />{{ item.label }}
      </button>
    </nav>
    <div class="capability-composition">
      <section class="panel capability-transform">
        <div class="panel-heading"><h2>证据路径</h2></div>
        <ol class="capability-chain">
          <li v-for="(stage, index) in current.stages" :key="stage">
            <span>{{ index + 1 }}</span><Icon :name="[current.icon, 'classification', 'checks'][index]!"/>
            <strong>{{ stage }}</strong><small>{{ index === 0 ? current.input : index === 1 ? '保留来源、范围与实际版本' : current.output }}</small>
          </li>
        </ol>
        <dl class="capability-contract"><div><dt>输入</dt><dd>{{ current.input }}</dd></div><div><dt>输出</dt><dd>{{ current.output }}</dd></div></dl>
      </section>
      <aside class="panel capability-boundary">
        <div><h3>采用边界</h3><p>{{ current.boundary }}</p></div>
        <button type="button" class="button button-primary" @click="openTool">打开{{ current.title }}工具</button>
      </aside>
    </div>
    <div id="capability-tool-body" class="capability-tool-body">
      <BrowserAnnotationsPanel v-if="tab === 'browser'" :key="selection.annotation" :workspace="workspace" @session-expired="emit('sessionExpired')"/>
      <FileDiscoveryPanel v-else-if="tab === 'files'" :workspace="workspace" @session-expired="emit('sessionExpired')"/>
      <ValueSearchPanel v-else-if="tab === 'value-search'" :workspace="workspace" @session-expired="emit('sessionExpired')"/>
      <ClassificationDeliveryPanel v-else-if="tab === 'delivery'" :workspace="workspace" @session-expired="emit('sessionExpired')"/>
      <DataSecurityPanel v-else-if="tab === 'data-security'" :workspace="workspace" @session-expired="emit('sessionExpired')"/>
      <OperationsReportsPanel v-else-if="tab === 'reports'" :workspace="workspace" @session-expired="emit('sessionExpired')"/>
    </div>
  </section>
</template>
<style scoped>.capability-tools{display:grid;gap:20px;min-width:0}.capability-tools .page-header{margin:0}.capability-tabs{display:flex;flex-wrap:wrap;border-bottom:1px solid var(--line);gap:4px}.capability-tabs button{border:0;border-bottom:2px solid transparent;background:none;color:var(--secondary);padding:13px 14px;font:inherit;font-size:12px;cursor:pointer}.capability-tabs button.active{border-bottom-color:var(--accent);color:var(--accent);font-weight:700}</style>

<style scoped>.capability-tabs{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;border:1px solid var(--line);border-radius:9px;background:var(--surface);padding:14px}.capability-tabs button{display:flex;align-items:center;justify-content:center;gap:12px;padding:13px;background:var(--surface-subtle);border:1px solid var(--line);border-radius:6px;font-size:14px;color:var(--ink)}.capability-tabs button.active{background:var(--accent-soft);border:1px solid var(--accent)}.capability-tabs .icon{width:23px;height:23px;color:var(--accent)}.capability-composition{display:grid;grid-template-columns:minmax(0,1fr) 330px;gap:16px}.capability-composition>.panel{min-width:0}.capability-chain{list-style:none;display:flex;gap:32px;padding:22px;margin:0}.capability-chain li{position:relative;display:grid;grid-template-columns:28px 1fr;align-content:start;gap:12px;background:var(--surface-subtle);border:1px solid var(--line);border-radius:8px;padding:16px;flex:1;min-width:0}.capability-chain li>span{display:grid;place-items:center;width:26px;height:26px;border-radius:50%;background:var(--accent-soft);color:var(--accent);font-weight:700}.capability-chain li>.icon{justify-self:end;width:35px;height:35px;color:var(--accent)}.capability-chain strong,.capability-chain small{grid-column:1/-1;line-height:1.8}.capability-chain strong{font-size:15px}.capability-chain small{font-size:12px;color:var(--secondary)}.capability-chain li:not(:last-child)::after{content:'';position:absolute;left:calc(100% + 8px);top:55px;width:16px;height:16px;background:var(--accent);mask:var(--ui-flow-arrow-mask)}.capability-contract{margin:0 22px 22px;border:1px solid var(--line);border-radius:6px}.capability-contract>div{display:grid;grid-template-columns:80px minmax(0,1fr);gap:12px;padding:12px 14px;font-size:13px}.capability-contract>div+div{border-top:1px solid var(--line)}.capability-contract dt{color:var(--secondary)}.capability-contract dd{margin:0}.capability-boundary{padding:22px;display:flex;flex-direction:column;align-items:flex-start;gap:16px}.capability-boundary h2{font-size:var(--type-section-title);line-height:1.7;margin:0}.capability-boundary>div{padding:14px;background:var(--state-warn-bg);border:1px solid color-mix(in srgb, var(--state-warn) 40%, var(--line));border-radius:7px}.capability-boundary h3{font-size:var(--type-card-title);margin:0 0 8px;color:var(--state-warn)}.capability-boundary p{font-size:12px;line-height:1.9;color:var(--secondary);margin:0}.capability-boundary .button{margin-top:auto}.capability-tool-body{scroll-margin-top:24px;min-width:0}@media(max-width:1250px){.capability-composition{grid-template-columns:minmax(0,1fr) 280px}.capability-chain{padding:16px;gap:22px}.capability-chain li{padding:13px}.capability-chain li:not(:last-child)::after{left:calc(100% + 3px)}}@media(max-width:850px){.capability-composition{grid-template-columns:1fr}.capability-tabs{grid-template-columns:repeat(2,minmax(0,1fr))}.capability-chain{flex-wrap:wrap}.capability-chain li{flex-basis:100%}.capability-chain li::after{display:none}}</style>
