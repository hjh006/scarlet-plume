import test from 'node:test'
import assert from 'node:assert/strict'
import { canCiteRuntimeRetest, currentRuntimeBinding, isRuntimeDenialReceipt, matchesRuntimeApplicationScope, matchesRuntimeInvestigation, readRuntimeCheckIntent, runtimeApplicationScope, runtimeCheckIntentQuery, runtimeEvidenceQuery } from './ai-security-runtime.ts'

test('runtime history preserves opaque cursors and exact applied filter scope',()=>{
  const cursor='signed.workspace-source%2F9+filter=output:deny'
  const query=new URLSearchParams(runtimeEvidenceQuery({sourceId:'17',kind:'output',outcome:'deny'},cursor))
  assert.equal(query.get('before'),cursor)
  assert.equal(query.get('sourceId'),'17')
  assert.equal(query.get('kind'),'output')
  assert.equal(query.get('outcome'),'deny')
  assert.equal(query.get('limit'),'100')
  assert.equal(new URLSearchParams(runtimeEvidenceQuery({sourceId:'',kind:'',outcome:''})).has('before'),false)
})
test('runtime query rejects unsafe source identifiers and unrecognized filters',()=>{
  for(const sourceId of ['0','-1','1.2','9 OR 1=1','9007199254740993'])assert.throws(()=>runtimeEvidenceQuery({sourceId,kind:'',outcome:''}))
  assert.throws(()=>runtimeEvidenceQuery({sourceId:'',kind:'unknown-protocol',outcome:''}))
  assert.throws(()=>runtimeEvidenceQuery({sourceId:'',kind:'',outcome:'success'}))
})

test('application evidence keeps the selected publication across filters and pagination', () => {
  const digest = 'a'.repeat(64)
  const scope = runtimeApplicationScope(`applicationId=app%3Aqa&catalogDigest=${digest}`)
  assert.deepEqual(scope, { applicationId: 'app:qa', catalogDigest: digest })
  const query = new URLSearchParams(runtimeEvidenceQuery({ sourceId: '21', kind: 'rag', outcome: 'deny' }, 'signed-cursor', scope))
  assert.equal(query.get('applicationId'), 'app:qa')
  assert.equal(query.get('catalogDigest'), digest)
  assert.equal(query.get('sourceId'), '21')
  assert.equal(query.get('before'), 'signed-cursor')
  for (const invalid of ['applicationId=', 'applicationId=app%2Fqa', 'applicationId=app&applicationId=other', 'applicationId=app&catalogDigest=', `catalogDigest=${digest}`]) {
    assert.throws(() => runtimeApplicationScope(invalid))
  }
})

test('scoped evidence rejects neighboring applications and historical catalog mismatches', () => {
  const scope = { applicationId: 'app:qa', catalogDigest: 'a'.repeat(64) }
  assert.ok(matchesRuntimeApplicationScope(scope, { sources: [scope], events: [scope], requests: [scope] }))
  assert.ok(!matchesRuntimeApplicationScope(scope, { sources: [scope], events: [scope], requests: [{ ...scope, catalogDigest: 'b'.repeat(64) }] }))
  assert.ok(!matchesRuntimeApplicationScope(scope, { sources: [{ ...scope, applicationId: 'app:qa-other' }], events: [] }))
})

test('a request investigation verifies the selected receipt and every associated attempt before display', () => {
  const scope={sourceId:17,applicationId:'app:qa',catalogDigest:'a'.repeat(64),requestDigest:'b'.repeat(64)}
  const record={requestId:'shared-reference',attemptId:'c'.repeat(32)}
  const anchor={...scope,id:8,eventId:'first',record}
  const phase={...anchor,id:7,eventId:'second'}
  const selection={receiptId:8,request:{...scope,...record},events:[phase,anchor],legacy:false,truncated:false}
  assert.ok(matchesRuntimeInvestigation(anchor,selection))
  for(const event of [{...phase,sourceId:18},{...phase,applicationId:'another-app'},{...phase,catalogDigest:'e'.repeat(64)},
    {...phase,requestDigest:'e'.repeat(64)},{...phase,record:{...record,requestId:'other'}},{...phase,record:{...record,attemptId:''}}]) {
    assert.ok(!matchesRuntimeInvestigation(anchor,{...selection,events:[event,anchor]}))
  }
  assert.ok(!matchesRuntimeInvestigation(anchor,{...selection,events:[phase]}))
  assert.ok(!matchesRuntimeInvestigation(anchor,{...selection,request:{...selection.request,attemptId:'d'.repeat(32)}}))
  const legacy={...anchor,record:{requestId:record.requestId}}
  assert.ok(matchesRuntimeInvestigation(legacy,{...selection,events:[legacy],request:{...scope,requestId:record.requestId},legacy:true}))
  assert.ok(!matchesRuntimeInvestigation(anchor,{...selection,legacy:true}))
})

test('check carryover requires one exact activity, asset, receipt and published application', () => {
  const requested = { activityId: 5, assetId: 6, receiptId: 7, applicationId: 'app:qa', catalogDigest: 'a'.repeat(64) }
  const query = runtimeCheckIntentQuery(requested)
  assert.deepEqual(readRuntimeCheckIntent(query), requested)
  for (const mutation of [
    query + '&receiptId=8', query + '&activityId=4', query.replace('assetId=6', 'assetId=0'),
    query.replace('receiptId=7', 'receiptId=9007199254740993'), query.replace(/&catalogDigest=.*$/, ''),
  ]) assert.equal(readRuntimeCheckIntent(mutation), null)
})

test('new investigations require a current binding and exact persisted denial receipt', () => {
  const scope = { applicationId: 'app:qa', catalogDigest: 'a'.repeat(64) }
  const binding = { ...scope, current: true, activityRevision: 3, revision: 2 }
  const state = { ...scope, activityId: 5, assetId: 6, activityRevision: 3, binding }
  const receipt = { ...scope, id: 7, sourceId: 8, eventId: 'source-event', requestDigest: 'b'.repeat(64), outcome: 'deny', stage: 'decision' }
  assert.equal(currentRuntimeBinding(state, 5, 6), binding)
  assert.throws(() => currentRuntimeBinding(state, 5, 9))
  assert.throws(() => currentRuntimeBinding({ ...state, activityRevision: 4 }, 5, 6))
  assert.throws(() => currentRuntimeBinding({ ...state, binding: { ...binding, current: false } }, 5, 6))
  assert.ok(isRuntimeDenialReceipt(receipt, scope))
  for (const item of [{ ...receipt, outcome: 'allow' }, { ...receipt, sourceId: 0 }, { ...receipt, id: undefined }, { ...receipt, catalogDigest: 'c'.repeat(64) }]) {
    assert.ok(!isRuntimeDenialReceipt(item, scope))
  }
})

test('machine retest only appears for terminal execution after a newly recorded remediation', () => {
  const check = {
    status: 'needs_work',
    events: [{ id: 2, action: 'changes', createdAt: '2026-11-24T01:00:00Z' }],
    evidence: [
      { id: 11, kind: 'remediation', observedAt: '2026-11-24T02:30:00Z', createdAt: '2026-11-24T03:00:00Z' },
      { id: 12, kind: 'remediation', observedAt: '2026-11-24T00:30:00Z', createdAt: '2026-11-24T04:00:00Z' },
    ],
  }
  const event = { current: true, stage: 'decision', outcome: 'deny', occurredAt: '2026-11-24T03:30:00Z', receivedAt: '2026-11-24T04:00:00Z' }
  assert.ok(canCiteRuntimeRetest(check, event))
  assert.ok(!canCiteRuntimeRetest(check, { ...event, stage: 'prepared' }))
  assert.ok(!canCiteRuntimeRetest(check, { ...event, occurredAt: '2026-11-24T02:45:00Z' }))
  assert.ok(!canCiteRuntimeRetest(check, { ...event, receivedAt: '2026-11-24T03:00:00Z' }))
  assert.ok(!canCiteRuntimeRetest(check, { ...event, current: false }))
  assert.ok(!canCiteRuntimeRetest({ ...check, status: 'verified' }, event))
  assert.ok(!canCiteRuntimeRetest({ ...check, feishuTargetDigest: 'a'.repeat(64) }, event))
  assert.ok(!canCiteRuntimeRetest({ ...check, runtimeFinding: { rule: 'legacy-fixture' } }, event))
  assert.ok(!canCiteRuntimeRetest({ ...check, events: [...check.events, { id: 3, action: 'changes', createdAt: '2026-11-24T02:45:00Z' }] }, event))
  assert.ok(canCiteRuntimeRetest(check, { ...event, occurredAt: '2026-11-24T03:00:00.000001Z' }))
  assert.ok(canCiteRuntimeRetest(check, { ...event, stage: 'completed', outcome: 'allow', executionStatus: 'failed' }))
})
