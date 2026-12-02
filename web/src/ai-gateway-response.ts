export interface GatewayResponseTarget {
  auditSequence?: number
  reservationId?: string
  applicationId: string
  principalId: string
  requestId: string
  kind: string
  destination?: string
  decision?: string
  executionStatus: string
  reservationState?: string
  observedAt: string
  task?: { id: string; purpose: string; rootTaskId: string; status: string; revision: number; updatedAt: string }
  credential?: { id: number; name: string; workloadBindingId?: number; expiresAt?: string; revokedAt?: string; enabled: boolean }
}

export const gatewayResponseAuditActions = new Set([
  'gateway.call_reserved', 'gateway.call_settled', 'gateway.call_unknown', 'gateway.task_step_completed',
])

export const gatewayResponseExecutionLabels: Record<string, string> = {
  awaiting_result: '本条仅记录准入',
  succeeded: '执行点报告成功',
  failed: '执行点报告失败',
  unknown: '执行结果待核对',
  blocked_output: '输出已抑制',
  not_attempted: '未发起上游动作',
}
