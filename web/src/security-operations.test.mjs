import assert from 'node:assert/strict'
import test from 'node:test'
import {
  securityEventCheckNote,
  securityEventEvidenceSummary,
  securityEventReferenceLabel,
  securityEventRuleLabel,
} from './security-operations.ts'

test('legacy host rule identifiers retain a neutral presentation', () => {
  assert.equal(securityEventRuleLabel('shirudo:status:tampered'), '主机防护状态疑似篡改')
  assert.equal(securityEventRuleLabel('shirudo:status:lsm-off'), '内核安全模块未启用')
  assert.equal(securityEventRuleLabel('shirudo:status:degraded'), '主机防护降级')
  assert.equal(securityEventRuleLabel('shirudo:kernel-obs.priv'), '内核凭据异常')
  assert.equal(securityEventRuleLabel('shirudo:kernel-obs.file'), '监测到文件以写入模式打开')
  assert.equal(securityEventRuleLabel('shirudo:status:future'), '主机防护信号')
  assert.equal(securityEventRuleLabel('wazuh:12345'), 'wazuh:12345')
})

test('presentation keeps unmodified data identifiers and human-entered evidence', () => {
  const digest = 'a'.repeat(64)
  const eventId = 'shirudo:status:' + digest
  assert.equal(securityEventReferenceLabel(eventId), digest)
  assert.equal(securityEventReferenceLabel('partner:event-12'), 'partner:event-12')

  const note = '外部安全信号：shirudo:status:tampered。该结果为已授权来源的声明，需结合范围和证据复核。'
  assert.equal(securityEventCheckNote(note), '外部安全信号：主机防护状态疑似篡改。该结果为已授权来源的声明，需结合范围和证据复核。')
  assert.equal(securityEventCheckNote('用户记录 shirudo:status:tampered'), '用户记录 shirudo:status:tampered')

  const summary = '来源声明 原始来源 · 规则 shirudo:status:tampered · 类别 custom · 1 次 / 1 秒 · observed。原始日志未上传。'
  const stored = { sourceRecord: 'operations-event:9', summary }
  assert.equal(securityEventEvidenceSummary(stored), summary.replace('shirudo:status:tampered', '主机防护状态疑似篡改'))
  assert.equal(stored.summary, summary)
  assert.equal(securityEventEvidenceSummary({ ...stored, sourceRecord: 'customer-case-72' }), summary)
})
