import assert from 'node:assert/strict'
import test from 'node:test'
import { aiWorkflows, workflowEvidenceScope } from './ai-workflows.ts'
import { activeWorkspaceNavigation, canOpenNavigationEntry, mergeNavigationEntries, productNavigation, toolPages, workspaceNavigationEntries, workspaceNavigationGroups, workspaceProductPath } from './navigation.ts'
import { productScenarios as scenarios } from './scenario-navigation.ts'

test('AI workflows resolve only to current product pages and scenarios', () => {
  const destinations = Object.values(aiWorkflows).flatMap(workflow => workflow.sections.flatMap(section =>
    [...section.actions, ...(section.related ?? [])].map(link => link.path.split('?')[0]),
  ))
  const roots = new Set(destinations.map(path => path.split('/')[0]))
  const toolRoots = [...toolPages.map(item => item.id), 'scenarios', 'ai-data-security']
  for (const destination of roots) assert.ok(toolRoots.includes(destination), destination)
  for (const contextOnly of ['governance-ops', 'reports']) assert.ok(!roots.has(contextOnly), contextOnly)
  for (const { id } of scenarios) assert.ok(destinations.includes(`scenarios/${id}`), `Missing AI workflow for scenario ${id}`)
  for (const destination of destinations.filter(path => path.startsWith('scenarios/'))) {
    const [, id, task] = destination.split('/')
    assert.ok(scenarios.some(scenario => scenario.id === id && (!task || scenario.tasks.some(item => item.id === task))), destination)
  }
})

test('workflow evidence only uses a binding from the selected activity and asset', () => {
  const scope = { activityId: '1', assetId: '2' }
  const evidence = { ...scope, status: 'current', href: '#/workspace/ai-security?tab=evidence&applicationId=kb&catalogDigest=version' }
  assert.deepEqual(workflowEvidenceScope(scope, evidence), evidence)
  assert.deepEqual(workflowEvidenceScope({ activityId: '', assetId: '' }, evidence), { status: 'workspace' })
  for (const mismatched of [{ ...scope, activityId: '3' }, { ...scope, assetId: '4' }, { ...scope, assetId: '' }, { ...scope, activityId: '' }]) {
    assert.deepEqual(workflowEvidenceScope(mismatched, evidence), { status: 'unavailable' })
  }
  assert.deepEqual(workflowEvidenceScope(scope, null), { status: 'unavailable' })
  for (const status of ['checking', 'unavailable', 'historical']) {
    const missingLink = workflowEvidenceScope(scope, { ...scope, status })
    assert.equal(missingLink.status, status)
    assert.equal('href' in missingLink, false)
  }
})

test('grouped sidebar covers public tool roots and scenarios with one canonical link per path', () => {
  const entries = workspaceNavigationGroups.flatMap(workspaceNavigationEntries)
  const paths = new Set(entries.map(item => item.path))
  assert.equal(paths.size, entries.length)
  for (const { path } of productNavigation) assert.ok(paths.has(path), path)
  for (const { id } of toolPages.filter(item => !['governance-ops', 'reports'].includes(item.id))) assert.ok(entries.some(item => item.path.split(/[/?]/)[0] === id), id)
  assert.deepEqual(workspaceNavigationGroups.map(group => group.id), ['workspace','security','data','gateway','operations'])
  assert.ok(!paths.has('scenarios'))
  for (const { id } of scenarios) assert.ok(paths.has(`scenarios/${id}`), id)
  assert.ok(!workspaceNavigationGroups.some(group => group.id === 'governance'))
  for (const entry of entries) assert.doesNotMatch(entry.path, /^(governance-ops|templates|reports)(?:[/?]|$)|^overview\/governance$/)
  assert.ok(paths.has('assessments?kind=ai'))
  for (const tab of ['files', 'value-search', 'delivery', 'reports', 'data-security']) assert.ok(paths.has(`capabilities?tab=${tab}`))
  for (const tab of ['browser', 'knowledge', 'training']) assert.ok(!paths.has(`capabilities?tab=${tab}`))
  for (const retired of ['validation', 'api-lifecycle', 'integrations']) assert.ok(!paths.has(retired))
})

test('former category destinations are direct second-level links with their original paths', () => {
  for (const [id, path, label] of [
    ['workspace', 'overview', '工作区概览'],
    ['security', 'ai-security/workflows', 'AI 安全工作台'],
    ['data', 'ai-data-security', 'AI 数据安全工作台'],
    ['gateway', 'ai-gateway', '接入概览'],
  ]) {
    const group = workspaceNavigationGroups.find(entry => entry.id === id)
    assert.equal(group?.items[0].path, path)
    const current = activeWorkspaceNavigation(path, 'owner')
    assert.equal(current?.group.id, id)
    assert.equal(current?.item.label, label)
    assert.equal(current?.exact, true)
    assert.equal(current?.parent, undefined)
  }
})

test('all published scenario tasks remain inside their own scene', () => {
  for (const scene of scenarios) {
    const group = workspaceNavigationGroups.find(item => item.id === (scene.id === 'ai' ? 'data' : 'operations'))
    const entry = group.items.find(item => item.id === `scenarios/${scene.id}`)
    assert.deepEqual(entry.children.map(item => item.path), [entry.id, ...scene.tasks.map(task => `${entry.id}/${task.id}`)])
  }
  assert.equal(activeWorkspaceNavigation('scenarios/ai/data?assetId=2', 'reviewer').item.path, 'scenarios/ai/data')
})

test('secondary categories expose their former page exclusively through the first third-level link', () => {
  for (const group of workspaceNavigationGroups) {
    for (const branch of group.items.filter(item => 'children' in item)) {
      const [landing] = branch.children
      assert.equal('path' in branch, false)
      assert.equal(landing.path, branch.id)
      assert.notEqual(landing.label, branch.label)
      assert.ok(landing.keywords.includes(branch.label))
      assert.deepEqual(workspaceNavigationEntries(group).filter(item => item.path === branch.id), [landing])
      const active = activeWorkspaceNavigation(branch.id, 'reviewer')
      assert.equal(active?.group, group)
      assert.equal(active?.parent, branch)
      assert.equal(active?.item, landing)
      assert.equal(active?.exact, true)
    }
  }
})

test('sidebar selects exact subviews, compatible aliases, and the location of entity details', () => {
  for (const [path, expected] of [
    ['ai-security?section=documents&activityId=11&workflow=data', 'ai-security?section=documents'],
    ['ai-security?tab=evidence&evidenceScope=workspace&activityId=11', 'ai-security?tab=evidence'],
    ['ai-security/inventory?tab=endpoints', 'ai-security/inventory?tab=endpoints'],
    ['ai-security?tab=evaluate', 'ai-security?tab=rag'],
    ['ai-gateway?tab=models', 'ai-gateway?tab=providers'],
    ['security-platform', 'security-platform?tab=risks'],
    ['capabilities', 'capabilities?tab=files'],
    ['tools', 'ai-data-security'],
    ['classification?kind=file', 'classification?kind=file'],
    ['classification/31', 'classification'],
    ['assessments/31?kind=ai', 'assessments?kind=ai'],
    ['scenarios/ai/data', 'scenarios/ai/data'],
  ]) assert.equal(activeWorkspaceNavigation(path, 'owner')?.item.path, expected, path)
  assert.equal(activeWorkspaceNavigation('ai-gateway?tab=identity', 'viewer'), undefined)
})

test('asset inventory and endpoints have direct, uniquely selected mode links', () => {
  for (const [path, parent] of [
    ['ai-security/inventory?section=models', 'ai-security/inventory'],
    ['ai-security/inventory?section=tools', 'ai-security/inventory'],
    ['ai-security/inventory?tab=endpoints&section=skills', 'ai-security/inventory?tab=endpoints'],
  ]) {
    const entry = activeWorkspaceNavigation(path, 'reviewer')
    assert.equal(entry.item.path, path)
    assert.equal(entry.parent.id, parent)
    assert.equal(entry.exact, true)
  }
})

test('the published Agent inventory URL keeps its scope and role-aware navigation', () => {
  const legacy = 'ai-security?tab=agents&activityId=12&assetId=6&workflow=security'
  const agentTab = 'ai-security/inventory?section=agents'
  const canonical = 'ai-security/inventory?activityId=12&assetId=6&workflow=security&section=agents'
  assert.equal(workspaceProductPath('ai-security?tab=agents'), agentTab)
  assert.equal(workspaceProductPath(legacy), canonical)
  assert.equal(workspaceProductPath(canonical), canonical)
  for (const role of ['owner', 'operator', 'reviewer']) {
    const active = activeWorkspaceNavigation(legacy, role)
    assert.equal(active?.item.path, agentTab)
    assert.equal(active?.parent?.id, 'ai-security/inventory')
    assert.equal(active?.exact, true)
  }
  assert.equal(activeWorkspaceNavigation(legacy, 'viewer')?.item.path, 'ai-security/inventory')
})

test('search keeps previous labels as keywords and respects protected navigation entries', () => {
  const [alias] = mergeNavigationEntries([
    { path: 'ai-gateway?tab=identity', label: '企业身份', group: 'AI 网关', keywords: '', roles: ['owner'] },
    { path: 'ai-gateway?tab=identity', label: '企业登录', group: '应用接入', keywords: '单点登录' },
  ])
  assert.match(alias.keywords, /企业登录.*单点登录/)
  assert.ok(canOpenNavigationEntry(alias, 'owner'))
  assert.ok(!canOpenNavigationEntry(alias, 'viewer'))
})

test('the gateway sidebar groups relay setup and policy evaluation under its own entry', () => {
  const gateway = workspaceNavigationGroups.find(group => group.id === 'gateway')
  assert.equal(gateway?.label, 'AI 网关')
  for (const path of ['ai-gateway?tab=providers', 'ai-security?section=models', 'ai-gateway?tab=applications',
    'ai-gateway?tab=credentials', 'ai-gateway?tab=connect', 'ai-security?section=policy',
    'ai-security?tab=runtime', 'ai-security?section=tools', 'ai-security?tab=agent',
    'ai-security?tab=approvals', 'ai-security?tab=evaluations', 'ai-gateway?tab=audit']) {
    const active = activeWorkspaceNavigation(path, 'owner')
    assert.equal(active?.group.id, 'gateway', path)
    assert.equal(active?.item.path, path)
  }
  assert.equal(activeWorkspaceNavigation('ai-security?tab=runtime','owner')?.parent?.id, 'ai-security?section=policy')
})

test('legacy compliance routes exit cleanly while AI activity links retain their scope', () => {
  for (const [previous, expected] of [
    ['overview/governance', 'overview'],
    ['governance-ops?kind=rights_request&activityId=12', 'operations?tab=events'],
    ['governance-ops?kind=incident', 'operations?tab=events'],
    ['governance-ops?kind=incident&activityId=0', 'operations?tab=events'],
    ['governance-ops/7?kind=incident&activityId=12&checkId=21', 'governance-ops/7?kind=incident&activityId=12&checkId=21'],
    ['reports?reportScope=workspace&activityId=12', 'activities'],
    ['reports', 'activities'],
    ['reports/archives/5', 'activities'],
    ['reports?activityId=12&assetId=6', 'reports/12?activityId=12&assetId=6'],
    ['reports/12?checkId=7', 'reports/12?checkId=7&activityId=12'],
    ['templates/revise/8', 'checks'],
    ['assessments?kind=pia', 'assessments?kind=ai'],
    ['assessments/9', 'assessments/9?kind=ai'],
    ['scenarios/crossborder', 'scenarios/ai'],
    ['scenarios/ai/public-service', 'scenarios/ai'],
    ['scenarios/incident/reporting', 'scenarios/incident'],
    ['ai-security/shirudo', 'ai-security/host-protection'],
    ['ai-security/shirudo?activityId=12&workflow=security', 'ai-security/host-protection?activityId=12&workflow=security'],
    ['ai-security?tab=evidence&applicationId=payments', 'ai-security?tab=evidence&applicationId=payments'],
  ]) assert.equal(workspaceProductPath(previous), expected, previous)
})

test('the Linux host protection menu and workbench use one neutral destination', () => {
  const path = 'ai-security/host-protection'
  const group = workspaceNavigationGroups.find(item => item.id === 'security')
  const item = workspaceNavigationEntries(group).find(entry => entry.path === path)
  assert.equal(item.label, 'Linux 主机防护')
  const workflow = aiWorkflows.security.sections.flatMap(section => [...section.actions, ...(section.related ?? [])])
  assert.ok(workflow.some(entry => entry.path === path))
  assert.doesNotMatch(JSON.stringify([item, workflow]), /shirudo/i)
})


test('extension tools stay contextual while legacy standalone modules exit cleanly', () => {
  for (const [oldPath, focusedPath] of [
    ['integrations', 'discovery'],
    ['api-lifecycle', 'api-security/runtime'],
    ['validation/12', 'ai-security?tab=evaluations'],
    ['audit', 'ai-gateway?tab=audit'],
    ['audit?scene=incident', 'audit?scene=incident'],
    ['security-platform?tab=coverage', 'security-platform?tab=risks'],
    ['security-platform?tab=changes', 'security-platform?tab=changes'],
    ['capabilities?tab=training', 'classification'],
    ['capabilities?tab=knowledge', 'classification'],
    ['capabilities?tab=browser', 'capabilities?tab=files'],
    ['capabilities?tab=browser&annotation=preview', 'capabilities?tab=browser&annotation=preview'],
    ['capabilities?tab=delivery', 'capabilities?tab=delivery'],
    ['scenarios', 'scenarios/ai'],
  ]) assert.equal(workspaceProductPath(oldPath), focusedPath, oldPath)
})

test('search drops retired links and merges functional aliases while preserving scope and permissions', () => {
  const make = (path, label, roles) => ({ path, label, group: 'AI', icon:'ai', keywords:'', roles })
  const entries = mergeNavigationEntries([
    make('integrations', '集成目录'),
    make('ai-gateway?tab=identity', '企业身份', ['owner']),
    make('ai-gateway?workflow=security&tab=identity', '企业登录'),
    make('checks?activityId=4', '本活动检查'),
    make('checks?activityId=9', '另一个活动检查'),
  ])
  assert.deepEqual(entries.map(item => item.path), ['ai-gateway?tab=identity', 'checks?activityId=4', 'checks?activityId=9'])
  assert.match(entries[0].keywords, /企业登录/)
  assert.equal(canOpenNavigationEntry(entries[0], 'viewer'), false)
})
