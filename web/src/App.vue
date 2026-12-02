<script setup lang="ts">
import { computed, defineAsyncComponent, h, nextTick, onMounted, onUnmounted, ref, watch, type AsyncComponentLoader, type Component } from 'vue'
import { ApiError, describeError, request, roleLabels, sessionPath, type Session } from './api'
import { consoleTheme, toggleTheme } from './appearance'
import { aiWorkflows, type AIWorkflowKind } from './ai-workflows'
import Brand from './Brand.vue'
import NavigationPalette from './NavigationPalette.vue'
import WorkspaceSidebar from './WorkspaceSidebar.vue'
import { primaryScenarioForPage, scenarioOwnsPage, productScenarios as scenarios } from './scenario-navigation'
import { activeWorkspaceNavigation, aiWorkflowPaths, auditNavigation, mergeNavigationEntries, productNavigation, toolPages, workspaceNavigationEntries, workspaceNavigationGroups, workspaceProductPath, type NavigationEntry } from './navigation'
import { readAIWorkflow, readScenarioContext, scenarioContextHref, scenarioScopeEvent, withAIWorkflow } from './scenario-context'
import Icon from './Icon.vue'

const themeAction = computed(() => consoleTheme.value === 'dark' ? '切换为浅色主题' : '切换为深色主题')
const themeIcon = computed(() => consoleTheme.value === 'dark' ? 'sun' : 'moon')

function loadPage<T extends Component>(loader: AsyncComponentLoader<T>, label: string): T {
  return defineAsyncComponent({
    loader, delay: 120, timeout: 20000,
    loadingComponent: () => h('div', { class: 'page-loading', role: 'status' }, [
      h('span', { class: 'page-loading-indicator', 'aria-hidden': 'true' }),
      h('span', `正在载入${label}…`),
    ]),
    errorComponent: () => h('section', { class: 'panel message message-error page-load-error', role: 'alert' }, [
      h('h2', `${label}暂时无法载入`),
      h('p', '请检查网络连接，再重新载入页面。'),
      h('button', { type: 'button', class: 'button button-secondary', onClick: () => window.location.reload() }, '重新载入页面'),
    ]),
  })
}

const ScenarioView = loadPage(() => import('./ScenarioView.vue'), '场景检查')
const CapabilityToolsView = loadPage(() => import('./CapabilityToolsView.vue'), '能力接入')
const AIWorkspaceOverview = loadPage(() => import('./AIWorkspaceOverview.vue'), '概览')
const AIWorkflowView = loadPage(() => import('./AIWorkflowView.vue'), 'AI 工作流')
const WorkspaceView = loadPage(() => import('./WorkspaceView.vue'), '工作区概览')
const PostgresInspectionView = loadPage(() => import('./PostgresInspectionView.vue'), '资产检查详情')
const ChecksView = loadPage(() => import('./ChecksView.vue'), '检查台账')
const CheckCreate = loadPage(() => import('./CheckCreate.vue'), '新建检查')
const CheckDetail = loadPage(() => import('./CheckDetail.vue'), '检查详情')
const ActivitiesView = loadPage(() => import('./ActivitiesView.vue'), '处理活动')
const ActivityCreate = loadPage(() => import('./ActivityCreate.vue'), '新建处理活动')
const ActivityDetail = loadPage(() => import('./ActivityDetail.vue'), '处理活动详情')
const ComplianceReportView = loadPage(() => import('./ComplianceReportView.vue'), 'AI 活动报告')
const AutomationView = loadPage(() => import('./AutomationView.vue'), '自动采集')
const ApiSecurityView = loadPage(() => import('./ApiSecurityView.vue'), 'API 安全')
const ApiRuntimeView = loadPage(() => import('./ApiRuntimeView.vue'), 'API 运行时观测')
const DataFlowsView = loadPage(() => import('./DataFlowsView.vue'), '数据流转')
const RuntimePoliciesView = loadPage(() => import('./RuntimePoliciesView.vue'), '运行时策略')
const DiscoveryView = loadPage(() => import('./DiscoveryView.vue'), '数据发现')
const AssetCatalogView = loadPage(() => import('./AssetCatalogView.vue'), '资产目录')
const SecurityOperationsView = loadPage(() => import('./SecurityOperationsView.vue'), '安全运营')
const AssessmentsView = loadPage(() => import('./AssessmentsView.vue'), 'AI 使用评估')
const AuditView = loadPage(() => import('./AuditView.vue'), '审计记录')
const ClassificationView = loadPage(() => import('./ClassificationView.vue'), '分类分级')
const ClassificationStandardsView = loadPage(() => import('./ClassificationStandardsView.vue'), '分类标准')
const AISecurityView = loadPage(() => import('./AISecurityView.vue'), 'AI 运行时安全')
const AIAssetInventory = loadPage(() => import('./AIAssetInventory.vue'), 'AI 资产盘点')
const AIEndpointInventory = loadPage(() => import('./AIEndpointInventory.vue'), '端侧发现')
const AISecurityHostProtection = loadPage(() => import('./AISecurityHostProtection.vue'), 'Linux 主机防护')
const AISecurityPlatform = loadPage(() => import('./AISecurityPlatform.vue'), '数据风险与证据')
const AIGatewayView = loadPage(() => import('./AIGatewayView.vue'), 'AI 网关')
const GovernanceOperationsView = loadPage(() => import('./GovernanceOperationsView.vue'), 'AI 事件报告')

const pages = [...toolPages,
  { id: 'scenarios', label: '场景检查', icon: 'checks' },
  { id: 'ai-data-security', label: 'AI 数据安全', icon: 'classification' },
  { id: 'tools', label: 'AI 数据安全', icon: 'classification' },
] as const

const workflowNavigation: NavigationEntry[] = (['security', 'data'] as const).flatMap(workflow =>
  aiWorkflows[workflow].sections.flatMap(section => [...section.actions, ...(section.related ?? [])].map(action => ({
    path: action.path, label: action.label, group: `${aiWorkflows[workflow].title} · ${section.title}`,
    icon: section.icon, keywords: `${section.description} ${action.keywords ?? ''}`, workflow,
  }))),
)
const defaultNavigation: NavigationEntry[] = [...productNavigation, { ...auditNavigation, workflow: 'security' }]
const allNavigation = mergeNavigationEntries([
  ...defaultNavigation,
  ...workspaceNavigationGroups.flatMap(workspaceNavigationEntries),
  ...workflowNavigation,
])

function readRoute() {
  const [path = '', rawQuery = ''] = window.location.hash.split('?')
  const [, rawSlug, ...segments] = path.split('/')
  const requested = segments.join('/') + (rawQuery ? '?' + rawQuery : '')
  const productPath = workspaceProductPath(requested)
  if (rawSlug && productPath !== requested) {
    const url = new URL(window.location.href)
    url.hash = `#/${rawSlug}/${productPath}`
    window.history.replaceState(window.history.state, '', url)
  }
  const [routePath = '', query = ''] = productPath.split('?')
  const [requestedPage, recordId = '', contextId = ''] = routePath.split('/')
  const parameters = new URLSearchParams(query)
  let slug = ''
  try {
    slug = decodeURIComponent(rawSlug || '')
  } catch {
    slug = ''
  }
  const page = pages.find(page => page.id === requestedPage)?.id || 'overview'
  const runtimeScope = new URLSearchParams([...parameters].filter(([name]) => name === 'applicationId' || name === 'catalogDigest')).toString()
  return {
    slug, page, recordId, contextId, sceneId: parameters.get('scene') || '', explicitScene: parameters.has('scene'),
    navigationPath: [page, recordId, contextId].filter(Boolean).join('/') + (query ? '?' + query : ''),
    scopeAssetId: parameters.get('assetId') || '', scopeActivityId: parameters.get('activityId') || '',
    capabilityTab: parameters.get('tab') || '', securitySection: parameters.get('section') || '', kind: parameters.get('kind') || '',
    workflow: readAIWorkflow(parameters.get('workflow')), runtimeScope,
    workspaceEvidence: parameters.get('evidenceScope') === 'workspace' && !runtimeScope,
    operationsSource: page === 'operations' ? parameters.get('sourceId') || '' : '',
  }
}

function workflowLanding(target: ReturnType<typeof readRoute>): AIWorkflowKind | '' {
  if (target.page === 'ai-security' && target.recordId === 'workflows') return 'security'
  if (target.page === 'ai-data-security' || target.page === 'tools') return 'data'
  return ''
}

function attachSceneContext(target: ReturnType<typeof readRoute>, sceneId: string) {
  target.sceneId = sceneId
  target.explicitScene = true
  const url = new URL(window.location.href)
  const [path, query = ''] = url.hash.split('?')
  const parameters = new URLSearchParams(query)
  parameters.set('scene', sceneId)
  url.hash = `${path}?${parameters}`
  window.history.replaceState(window.history.state, '', url)
}

const initialRoute = readRoute()
const initialScene = primaryScenarioForPage(initialRoute.page)
// Give an initial legacy deep link its owning context before it enters browser
// history, so Back cannot adopt the scene visited later.
if (!initialRoute.explicitScene && initialScene) attachSceneContext(initialRoute, initialScene.id)
const route = ref(initialRoute)
const navigationScopeVersion = ref(0)
const navigationContext = ref(readScenarioContext(initialRoute.slug))
const refreshNavigationScope = () => { navigationScopeVersion.value++; navigationContext.value = readScenarioContext(route.value.slug) }
function scopedHref(page: string) {
  void navigationScopeVersion.value
  return scenarioContextHref(route.value.slug, page)
}
function productHref(page: string) {
  return scopedHref(route.value.workflow ? withAIWorkflow(page, '') : page)
}
function navigationHref(item: NavigationEntry) {
  if (productNavigation.some(link => link.path === item.path)) return productHref(item.path)
  let path = item.destination ?? item.path
  if (path === 'ai-security?tab=evidence') {
    const options = route.value.runtimeScope
    if (options) path += '&' + options
    else if (navigationContext.value.activityId || navigationContext.value.assetId) path += '&evidenceScope=workspace'
  }
  return scopedHref(item.workflow ? withAIWorkflow(path, item.workflow) : path)
}
const session = ref<Session | null>(null)
const initializing = ref(true)
const initialError = ref('')
const actionError = ref('')
const busy = ref(false)
const username = ref('')
const password = ref('')
const passwordVisible = ref(false)
const passwordCapsLock = ref(false)
const enterpriseWorkspace = ref(initialRoute.slug)
const mainContent = ref<HTMLElement | null>(null)
const activeScenario = computed(() => {
  if (route.value.page === 'scenarios') return scenarios.find(item => item.id === route.value.recordId)
  return scenarios.find(item => item.id === route.value.sceneId && scenarioOwnsPage(item, route.value.page))
    || primaryScenarioForPage(route.value.page)
})
const activeTask = computed(() => route.value.page === 'scenarios' ? activeScenario.value?.tasks.find(item => item.id === route.value.contextId) : undefined)
const landingWorkflow = computed(() => workflowLanding(route.value))
const returnWorkflow = computed(() => {
  const workflow = route.value.workflow
  return workflow && !landingWorkflow.value && route.value.page !== 'overview' ? workflow : ''
})
const activeMenuEntry = computed(() => activeWorkspaceNavigation(route.value.navigationPath, workspace.value?.role || ''))
const activePage = computed(() => {
  if (route.value.page === 'audit' && route.value.recordId !== 'actions') return '来源请求审计'
  if (route.value.page === 'ai-security' && route.value.capabilityTab === 'evidence' && route.value.workspaceEvidence) return '工作区运行回执'
  if (activeTask.value) return activeTask.value.label
  if (route.value.page === 'scenarios' && activeScenario.value) return activeMenuEntry.value?.item.label || activeScenario.value.label
  return activeMenuEntry.value?.item.label || pages.find(item => item.id === route.value.page)?.label || '概览'
})
const navigationPalette = ref<InstanceType<typeof NavigationPalette>>()
const activeGroup = computed(() => {
  if (returnWorkflow.value) return aiWorkflows[returnWorkflow.value].title
  if (activeTask.value && activeScenario.value) return activeMenuEntry.value?.parent?.label || activeScenario.value.label
  return activeMenuEntry.value?.group.label || activeScenario.value?.label || '工作区'
})
const scenarioReturn = ref<{ slug: string; path: string; label: string; sceneId: string } | null>(null)

function openNavigation() { void navigationPalette.value?.open() }
function navigationShortcut(event: KeyboardEvent) {
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k' && workspace.value) {
    event.preventDefault()
    void openNavigation()
  }
}

const workspace = computed(() => session.value?.workspaces.find(item => item.slug === route.value.slug))

function syncRoute() {
  const previous = route.value
  const previousScene = activeScenario.value
  const next = readRoute()
  const requestedScene = next.explicitScene
  // Existing business links keep their paths. Preserve scene context across
  // list/detail links so refresh and browser history retain the same menu.
  if (!next.explicitScene && previous.slug === next.slug && previousScene && scenarioOwnsPage(previousScene, next.page)) {
    attachSceneContext(next, previousScene.id)
  } else if (!next.explicitScene) {
    const primary = primaryScenarioForPage(next.page)
    if (primary) attachSceneContext(next, primary.id)
  }
  const scopeURL = new URL(window.location.href)
  const [scopePath = '', scopeQuery = ''] = scopeURL.hash.split('?')
  const scopeParameters = new URLSearchParams(scopeQuery)
  if (next.slug !== previous.slug) {
    for (const key of ['assetId', 'activityId', 'task']) scopeParameters.delete(key)
  } else {
    if (previous.workflow && !scopeParameters.has('workflow') && !workflowLanding(next) && next.page !== 'overview') {
      scopeParameters.set('workflow', previous.workflow)
      next.workflow = previous.workflow
    }
    if (!scopeParameters.has('assetId') && !scopeParameters.has('activityId')) {
      const recordTarget = /^\d+$/.test(next.recordId) && ['activities', 'assessments', 'checks', 'classification', 'assets'].includes(next.page)
      const activityCheckTarget = next.page === 'checks' && next.recordId === 'new' && /^\d+$/.test(next.contextId)
      if (recordTarget || activityCheckTarget) {
        if (next.page === 'activities') scopeParameters.set('activityId', next.recordId)
        if (['classification', 'assets'].includes(next.page)) scopeParameters.set('assetId', next.recordId)
        if (activityCheckTarget) scopeParameters.set('activityId', next.contextId)
      } else {
        if (navigationContext.value.assetId) scopeParameters.set('assetId', navigationContext.value.assetId)
        if (navigationContext.value.activityId) scopeParameters.set('activityId', navigationContext.value.activityId)
      }
    }
    if (next.page !== 'scenarios' && next.sceneId === navigationContext.value.scene && navigationContext.value.task && !scopeParameters.has('task')) scopeParameters.set('task', navigationContext.value.task)
  }
  scopeURL.hash = scopePath + (scopeParameters.size ? '?' + scopeParameters : '')
  window.history.replaceState(window.history.state, '', scopeURL)
  navigationContext.value = readScenarioContext(next.slug)
  next.scopeAssetId = navigationContext.value.assetId
  next.scopeActivityId = navigationContext.value.activityId
  if (previous.page === 'scenarios' && previous.slug === next.slug && scenarios.some(item => item.id === previous.recordId)
    && toolPages.some(item => item.id === next.page) && next.page !== 'overview'
    && !workflowLanding(next) && !next.workflow
    && (!requestedScene || next.sceneId === previous.recordId)) {
    const scene = scenarios.find(item => item.id === previous.recordId)!
    scenarioReturn.value = { slug: previous.slug, sceneId: scene.id, path: `scenarios/${scene.id}${previous.contextId ? '/' + previous.contextId : ''}`, label: scene.tasks.find(item => item.id === previous.contextId)?.label || scene.label }
  } else if (next.slug !== previous.slug || workflowLanding(next) || ['overview', 'scenarios'].includes(next.page)
    || requestedScene && scenarioReturn.value && next.sceneId !== scenarioReturn.value.sceneId) {
    scenarioReturn.value = null
  }
  route.value = next
  actionError.value = ''
}

function routeToWorkspace(current: Session) {
  if (!route.value.slug && current.workspaces.length === 1) {
    window.location.hash = `#/${encodeURIComponent(current.workspaces[0].slug)}/overview`
  }
}

async function loadSession() {
  initializing.value = true
  initialError.value = ''
  try {
    const current = await request<Session>(sessionPath)
    session.value = current
    routeToWorkspace(current)
  } catch (error) {
    if (!(error instanceof ApiError && error.status === 401)) initialError.value = describeError(error)
  } finally {
    initializing.value = false
  }
}

async function signIn() {
  if (busy.value) return
  busy.value = true
  actionError.value = ''
  try {
    await request(sessionPath, {
      method: 'POST',
      body: JSON.stringify({ username: username.value.trim(), password: password.value }),
    })
    const current = await request<Session>(sessionPath)
    session.value = current
    routeToWorkspace(current)
    await nextTick()
    mainContent.value?.focus({ preventScroll: true })
  } catch (error) {
    actionError.value = error instanceof ApiError && error.status === 401
      ? '账号或密码不正确。'
      : describeError(error)
  } finally {
    password.value = ''
    passwordVisible.value = false
    passwordCapsLock.value = false
    busy.value = false
  }
}

async function signOut() {
  if (busy.value) return
  busy.value = true
  actionError.value = ''
  try {
    await request(sessionPath, { method: 'DELETE' })
    session.value = null
    scenarioReturn.value = null
    window.location.hash = '#/'
  } catch (error) {
    if (error instanceof ApiError && error.status === 401) session.value = null
    else actionError.value = describeError(error)
  } finally {
    busy.value = false
  }
}
function enterpriseSignIn() {
  if (busy.value) return
  const slug=enterpriseWorkspace.value.trim()
  if (!/^[a-z0-9][a-z0-9-]{0,59}$/.test(slug)) {
    actionError.value = '请输入管理员提供的工作区标识，使用小写字母、数字或连字符。'
    return
  }
  actionError.value = ''
  busy.value = true
  window.location.assign('/api/v1/identity/'+encodeURIComponent(slug)+'/oidc/start')
}
function restorePublicPage() { busy.value = false }
function detectCapsLock(event: KeyboardEvent) { passwordCapsLock.value = event.getModifierState('CapsLock') }

function sessionExpired() {
  scenarioReturn.value = null
  navigationPalette.value?.close()
  session.value = null
  actionError.value = '登录已失效，请重新登录。'
}

function focusMain() {
  mainContent.value?.focus({ preventScroll: true })
}

watch(route, async () => {
  if (!session.value) return
  await nextTick()
  focusMain()
})

watch([workspace, route, session, initializing], () => {
  document.title = workspace.value
    ? `${activePage.value} · ${workspace.value.name} · 赤翎`
    : session.value ? '工作区 · 赤翎' : '登录 · 赤翎'
})

onMounted(() => {
  window.addEventListener('hashchange', syncRoute)
  window.addEventListener(scenarioScopeEvent, refreshNavigationScope)
  window.addEventListener('keydown', navigationShortcut)
  window.addEventListener('pageshow', restorePublicPage)
  void loadSession()
})

onUnmounted(() => {
  window.removeEventListener('hashchange', syncRoute)
  window.removeEventListener(scenarioScopeEvent, refreshNavigationScope)
  window.removeEventListener('keydown', navigationShortcut)
  window.removeEventListener('pageshow', restorePublicPage)
})
</script>

<template>
  <a class="skip-link" href="#main-content" @click.prevent="focusMain">跳至主要内容</a>
  <div v-if="session && workspace" class="app-shell desktop-design">
    <WorkspaceSidebar :workspace="workspace" :username="session.username" :route-path="route.navigationPath"
                      :home="productHref('overview')" :href="navigationHref" @activate-current="focusMain" />
    <div class="workspace-shell">
      <header class="topbar">
        <div class="workspace-name">
          <a class="workspace-switcher" href="#/">工作空间</a>
          <Icon class="breadcrumb-divider" name="chevron" />
          <span class="workspace-crumb">{{ workspace.name }}</span>
          <span class="breadcrumb-divider" aria-hidden="true">/</span>
          <span class="page-crumb">{{ activeGroup }}</span><span class="breadcrumb-divider" aria-hidden="true">/</span><strong class="page-crumb-current" :title="activePage">{{ activePage }}</strong>
        </div>
        <button type="button" class="navigation-trigger" aria-label="查找功能" aria-keyshortcuts="Control+K Meta+K" @click="openNavigation"><Icon name="search" /><span>查找功能</span><kbd>⌘ / Ctrl K</kbd></button>
        <button type="button" class="icon-button theme-switch" :aria-label="themeAction" :title="themeAction" @click="toggleTheme"><Icon :name="themeIcon" /></button>
        <div class="topbar-account">
          <span class="account-avatar"><Icon name="user" /></span>
          <div class="account-name">
            <strong>{{ session.username }}</strong><small>{{ roleLabels[workspace.role] || workspace.role }}</small>
          </div>
          <button class="icon-button" type="button" aria-label="退出登录" title="退出登录"
                  :disabled="busy" @click="signOut"><Icon name="logout" /></button>
        </div>
      </header>
      <NavigationPalette ref="navigationPalette" :entries="allNavigation" :defaults="defaultNavigation" :role="workspace.role"
                         :href="navigationHref" @activate-current="focusMain" />
      <main id="main-content" ref="mainContent" class="main-content" :data-page="route.page" :data-record="route.recordId ? (route.recordId === 'new' || route.recordId === 'revise' ? 'form' : 'detail') : undefined" :data-mode="route.capabilityTab || route.securitySection || undefined" tabindex="-1">
        <p v-if="actionError" class="message message-error page-feedback" role="alert">{{ actionError }}</p>
        <a v-if="returnWorkflow" class="scenario-return" :href="productHref(aiWorkflowPaths[returnWorkflow])"><Icon name="back" />返回 {{ aiWorkflows[returnWorkflow].title }}</a>
        <a v-else-if="scenarioReturn && scenarioReturn.slug === workspace.slug" class="scenario-return" :href="scopedHref(scenarioReturn.path)"><Icon name="back" />返回 {{ scenarioReturn.label }}</a>
        <AIWorkspaceOverview v-if="route.page === 'overview'" :key="workspace.slug" :workspace="workspace" @session-expired="sessionExpired" />
        <AIWorkflowView v-else-if="landingWorkflow" :key="workspace.slug + '/' + landingWorkflow" :workspace="workspace" :kind="landingWorkflow" @session-expired="sessionExpired" />
        <ScenarioView v-else-if="route.page === 'scenarios'" :key="`${workspace.slug}/scenarios/${route.recordId}/${route.contextId}`" :workspace="workspace" :scenario-id="route.recordId" :task-id="route.contextId" @session-expired="sessionExpired" />
        <AISecurityPlatform v-else-if="route.page === 'security-platform'" :key="`${workspace.slug}/${route.capabilityTab}`" :initial-tab="route.capabilityTab" :workspace="workspace" @session-expired="sessionExpired" />
        <AIEndpointInventory v-else-if="route.page === 'ai-security' && route.recordId === 'inventory' && route.capabilityTab === 'endpoints'"
                             :key="`${workspace.slug}/endpoints/${route.securitySection}`" :workspace="workspace"
                             :view="route.securitySection === 'skills' ? 'skills' : 'tools'" @session-expired="sessionExpired" />
        <AIAssetInventory v-else-if="route.page === 'ai-security' && route.recordId === 'inventory'" :key="workspace.slug"
                          :workspace="workspace" :initial-section="route.securitySection" @session-expired="sessionExpired" />
        <AISecurityHostProtection v-else-if="route.page === 'ai-security' && route.recordId === 'host-protection'"
                                  :key="workspace.slug" :workspace="workspace" @session-expired="sessionExpired" />
        <AISecurityView v-else-if="route.page === 'ai-security'"
          :key="`${workspace.slug}/${route.capabilityTab}/${route.securitySection}/${route.runtimeScope}/${route.capabilityTab === 'evidence' && !route.workspaceEvidence && Boolean(route.scopeActivityId || route.scopeAssetId)}`"
          :initial-tab="route.capabilityTab" :initial-section="route.securitySection" :runtime-scope="route.runtimeScope"
          :business-scope="!route.workspaceEvidence && Boolean(route.scopeActivityId || route.scopeAssetId)" :workspace="workspace" @session-expired="sessionExpired" />
        <AIGatewayView v-else-if="route.page === 'ai-gateway'" :key="workspace.slug" :initial-tab="route.capabilityTab" :workspace="workspace" @session-expired="sessionExpired" />
        <GovernanceOperationsView v-else-if="route.page === 'governance-ops' && route.scopeActivityId" :key="`${workspace.slug}/${route.scopeActivityId}/${route.recordId}`" :workspace="workspace" initial-kind="incident" :initial-record-id="route.recordId" @session-expired="sessionExpired" />
        <CapabilityToolsView v-else-if="route.page === 'capabilities'" :key="`${workspace.slug}/${route.scopeAssetId}/${route.scopeActivityId}`" :workspace="workspace" @session-expired="sessionExpired" />
        <template v-else-if="route.page === 'activities'">
          <ActivityCreate v-if="route.recordId === 'new'" :key="`${workspace.slug}/${route.kind}`" :workspace="workspace" :initial-kind="route.kind"
                          @session-expired="sessionExpired" />
          <ActivityDetail v-else-if="route.recordId" :key="`${workspace.slug}/${route.recordId}`"
                          :workspace="workspace" :activity-id="route.recordId" @session-expired="sessionExpired" />
          <ActivitiesView v-else :key="`${workspace.slug}/${route.kind}`" :workspace="workspace" :initial-kind="route.kind" @session-expired="sessionExpired" />
        </template>
        <PostgresInspectionView v-else-if="route.page === 'assets' && route.recordId"
                                :key="`${workspace.slug}/assets/${route.recordId}`" :workspace="workspace" :asset-id="route.recordId"
                                @session-expired="sessionExpired" />
        <template v-else-if="route.page === 'checks'">
          <CheckCreate v-if="route.recordId === 'new'" :key="`${workspace.slug}/${route.contextId}/${route.scopeAssetId}/${route.scopeActivityId}`"
                       :workspace="workspace" :activity-context="route.contextId"
                       @session-expired="sessionExpired" />
          <CheckDetail v-else-if="route.recordId" :key="`${workspace.slug}/${route.recordId}`"
                       :workspace="workspace" :check-id="route.recordId" @session-expired="sessionExpired" />
          <ChecksView v-else :key="workspace.slug" :workspace="workspace" @session-expired="sessionExpired" />
        </template>
        <ComplianceReportView v-else-if="route.page === 'reports'" :key="`${workspace.slug}/reports/${route.recordId}`" :workspace="workspace"
                              :activity-context="route.recordId" @session-expired="sessionExpired" />
        <AutomationView v-else-if="route.page === 'automation'" :key="`${workspace.slug}/${route.recordId}/${route.contextId}`"
                        :workspace="workspace" :check-context="route.recordId === 'new' ? route.contextId : undefined"
                        @session-expired="sessionExpired" />
        <template v-else-if="route.page === 'api-security'">
          <ApiRuntimeView v-if="route.recordId === 'runtime'" :key="workspace.slug"
                          :workspace="workspace" @session-expired="sessionExpired" />
          <ApiSecurityView v-else :key="`${workspace.slug}/api-security/${route.recordId}`"
                           :workspace="workspace" :scan-id="route.recordId" @session-expired="sessionExpired" />
        </template>
        <DataFlowsView v-else-if="route.page === 'data-flows'" :key="workspace.slug"
                       :workspace="workspace" @session-expired="sessionExpired" />
        <RuntimePoliciesView v-else-if="route.page === 'runtime-policies'" :key="workspace.slug"
                             :workspace="workspace" @session-expired="sessionExpired" />
        <DiscoveryView v-else-if="route.page === 'discovery'" :key="workspace.slug"
                       :workspace="workspace" @session-expired="sessionExpired" />
        <AssetCatalogView v-else-if="route.page === 'asset-catalog'" :key="workspace.slug"
                          :workspace="workspace" @session-expired="sessionExpired" />
        <SecurityOperationsView v-else-if="route.page === 'operations'" :key="`${workspace.slug}/${route.recordId}`"
                                :workspace="workspace" :control-id="route.recordId" :initial-tab="route.capabilityTab"
                                :event-source="route.operationsSource" @session-expired="sessionExpired" />
        <AssessmentsView v-else-if="route.page === 'assessments'" :key="`${workspace.slug}/${route.recordId}/${route.kind}`"
                         :workspace="workspace" :assessment-id="route.recordId" @session-expired="sessionExpired" />
        <template v-else-if="route.page === 'classification'">
          <ClassificationStandardsView v-if="route.recordId === 'standards'" :key="workspace.slug"
                                       :workspace="workspace" @session-expired="sessionExpired" />
          <ClassificationView v-else :key="`${workspace.slug}/classification/${route.recordId}/${route.kind}`"
                              :workspace="workspace" :asset-id="route.recordId" @session-expired="sessionExpired" />
        </template>
        <AuditView v-else-if="route.page === 'audit'" :key="`${workspace.slug}/audit/${route.recordId}`" :workspace="workspace"
                   :tab="route.recordId === 'actions' ? 'actions' : 'runtime'" @session-expired="sessionExpired" />
        <WorkspaceView v-else-if="route.page === 'assets'" :key="workspace.slug" :workspace="workspace"
                       @session-expired="sessionExpired" />
      </main>
    </div>
  </div>

  <template v-else>
    <header v-if="session || initializing || initialError" class="public-header">
      <Brand />
      <div class="public-controls">
        <button type="button" class="icon-button theme-switch" :aria-label="themeAction" :title="themeAction" @click="toggleTheme"><Icon :name="themeIcon" /></button>
        <button v-if="session" type="button" class="button button-secondary" :disabled="busy" @click="signOut">
          <Icon name="logout" />退出登录
        </button>
      </div>
    </header>
    <main id="main-content" ref="mainContent" class="public-main" :class="{ 'public-main-login': !session && !initializing && !initialError }" tabindex="-1">
      <p v-if="initializing" class="message" role="status">正在连接工作台…</p>
      <section v-else-if="initialError" class="panel empty-state">
        <h1>暂时无法打开工作台</h1>
        <p role="alert">{{ initialError }}</p>
        <button type="button" class="button button-secondary" @click="loadSession">重试</button>
      </section>
      <template v-else-if="session">
        <header class="page-header workspace-picker-header">
          <h1>选择工作区</h1>
          <p>进入已授权的工作区，管理 AI 应用的访问权限与运行策略。</p>
        </header>
        <p v-if="actionError" class="message message-error page-feedback" role="alert">{{ actionError }}</p>
        <p v-else-if="route.slug" class="message message-warning page-feedback" role="alert">此链接中的工作区不可访问。</p>
        <div class="panel workspace-list">
          <a v-for="access in session.workspaces" :key="access.slug" :href="`#/${encodeURIComponent(access.slug)}/overview`" class="workspace-row">
            <span class="workspace-symbol"><Icon name="workspace" /></span>
            <span class="workspace-row-name"><strong>{{ access.name }}</strong><small>{{ access.slug }}</small></span>
            <span class="badge">{{ roleLabels[access.role] || access.role }}</span><Icon name="arrow" />
          </a>
          <div v-if="!session.workspaces.length" class="empty-state">
            <strong>暂无可访问的工作区</strong>
            <p>请联系管理员，将你的账号添加到工作区。</p>
          </div>
        </div>
      </template>
      <div v-else class="login-layout">
        <section class="login-intro" aria-labelledby="login-intro-title">
          <Brand />
          <div class="login-proposition"><h1 id="login-intro-title">AI 安全与<br>AI 数据安全</h1><p>保护 AI 应用运行、资料访问和数据外发。</p></div>
        </section>
        <div class="login-form-region">
          <button type="button" class="icon-button theme-switch login-theme-switch" :aria-label="themeAction" :title="themeAction" @click="toggleTheme"><Icon :name="themeIcon" /></button>
          <section class="panel login-panel" aria-labelledby="login-title">
          <h2 id="login-title">登录赤翎</h2>
          <p class="login-description">使用管理员分配的工作区账号。</p>
          <p v-if="actionError" id="login-error" class="message message-error page-feedback" role="alert">{{ actionError }}</p>
          <form class="account-sign-in" :aria-busy="busy" @submit.prevent="signIn">
            <div class="field">
              <label for="login-username">账号</label>
              <input id="login-username" v-model="username" name="username" autocomplete="username" autocapitalize="none" :spellcheck="false" maxlength="150" :aria-describedby="actionError ? 'login-error' : undefined" :disabled="busy" required>
            </div>
            <div class="field">
              <label for="login-password">密码</label>
              <div class="password-control">
                <input id="login-password" v-model="password" name="password" :type="passwordVisible ? 'text' : 'password'" autocomplete="current-password" maxlength="1024" :aria-describedby="[actionError ? 'login-error' : '', passwordCapsLock ? 'caps-lock-note' : ''].filter(Boolean).join(' ') || undefined" :disabled="busy" @keydown="detectCapsLock" @keyup="detectCapsLock" @blur="passwordCapsLock = false" required>
                <button type="button" class="password-visibility" aria-controls="login-password" :aria-label="passwordVisible ? '隐藏密码' : '显示密码'" :aria-pressed="passwordVisible" :disabled="busy" @click="passwordVisible = !passwordVisible">{{ passwordVisible ? '隐藏' : '显示' }}</button>
              </div>
              <p v-if="passwordCapsLock" id="caps-lock-note" class="field-hint" role="status">大写锁定已开启。</p>
            </div>
            <button type="submit" class="button button-primary" :disabled="busy">
              {{ busy ? '登录中…' : '登录' }} <Icon name="arrow" />
            </button>
          </form>
          <details class="enterprise-sign-in">
            <summary><span>企业身份登录</span><Icon name="chevron" /></summary>
            <form :aria-busy="busy" @submit.prevent="enterpriseSignIn">
              <p class="field-hint">使用工作区已配置的企业身份提供商。</p>
              <div class="field"><label for="enterprise-workspace">工作区标识</label><input id="enterprise-workspace" v-model.trim="enterpriseWorkspace" name="workspace" autocomplete="off" autocapitalize="none" :spellcheck="false" pattern="[a-z0-9][a-z0-9-]{0,59}" required maxlength="60" aria-describedby="enterprise-workspace-hint" :disabled="busy"><p id="enterprise-workspace-hint" class="field-hint">由管理员提供，使用小写字母、数字或连字符。</p></div>
              <button type="submit" class="button button-secondary" :disabled="busy || !enterpriseWorkspace.trim()">前往企业身份提供商 <Icon name="arrow" /></button>
            </form>
          </details>
          <p class="login-access-note">如需工作区访问权限，请联系管理员。</p>
        </section></div>
      </div>
    </main>
  </template>
</template>
