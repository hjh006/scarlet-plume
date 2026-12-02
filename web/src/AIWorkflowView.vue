<script setup lang="ts">
import { computed, ref } from 'vue'
import type { Workspace } from './api'
import AIActivityScope from './AIActivityScope.vue'
import { aiWorkflows, workflowEvidenceScope, type AIWorkflowEvidenceScope, type AIWorkflowKind } from './ai-workflows'
import Icon from './Icon.vue'
import { useScenarioContext, withAIWorkflow } from './scenario-context'

const props = defineProps<{ workspace: Workspace; kind: AIWorkflowKind }>()
const emit = defineEmits<{ sessionExpired: [] }>()
const workflow = computed(() => aiWorkflows[props.kind])
const { context, href } = useScenarioContext(props.workspace.slug)
const activityEvidence = ref<AIWorkflowEvidenceScope | null>(null)
const evidence = computed(() => workflowEvidenceScope(context.value, activityEvidence.value))
const evidenceHint = computed(() => {
  if (evidence.value.status === 'checking') return '正在核对应用关联'
  if (evidence.value.status === 'historical') return '应用关联已转为历史，请重新确认'
  return '需要已确认的 AI 活动和应用关联'
})

function actionHref(path: string) {
  if (path === 'ai-security?tab=evidence' && evidence.value.status !== 'workspace') {
    return evidence.value.status === 'current' ? evidence.value.href : ''
  }
  return href(withAIWorkflow(path, props.kind))
}
</script>

<template>
  <div class="section-stack ai-workflow" :class="`ai-workflow--${kind}`">
    <header class="page-header workflow-header">
      <div>
        <h1>{{ workflow.title }}</h1>
        <p>{{ workflow.description }}</p>
      </div>
    </header>

    <div class="workflow-body">
      <div class="workflow-sections">
        <section v-for="section in workflow.sections" :key="section.id" class="panel workflow-section" :aria-labelledby="'workflow-' + section.id">
          <div class="workflow-section-content">
            <span class="workflow-section-icon"><Icon :name="section.icon" :label="section.title" /></span>
            <div>
              <h2 :id="'workflow-' + section.id">{{ section.title }}</h2>
              <p>{{ section.description }}</p>
            </div>
            <ul class="workflow-actions">
              <li v-for="action in section.actions" :key="action.path">
                <a v-if="actionHref(action.path)" :href="actionHref(action.path)">{{ action.label }}<Icon name="chevron" /></a>
                <span v-else class="workflow-action-unavailable" role="link" aria-disabled="true">
                  {{ action.label }}<small>{{ evidenceHint }}</small>
                </span>
              </li>
            </ul>
            <details v-if="section.related?.length" class="workflow-related">
              <summary>相关操作 <Icon name="chevron" /></summary>
              <ul>
                <li v-for="action in section.related" :key="action.path">
                  <a v-if="actionHref(action.path)" :href="actionHref(action.path)">{{ action.label }}<Icon name="chevron" /></a>
                  <span v-else class="workflow-action-unavailable" role="link" aria-disabled="true">
                    {{ action.label }}<small>{{ evidenceHint }}</small>
                  </span>
                </li>
              </ul>
            </details>
          </div>
        </section>
      </div>
      <AIActivityScope :workspace="workspace" :workflow="kind" @evidence-scope="activityEvidence = $event" @session-expired="emit('sessionExpired')" />
    </div>
  </div>
</template>

<style scoped>
.ai-workflow { min-width: 0; container-type: inline-size; }
.workflow-body { display: grid; grid-template-columns: minmax(0, 1.75fr) minmax(275px, 1fr); gap: 16px; align-items: start; }
.workflow-sections { display: grid; gap: 12px; }
.workflow-section { min-width: 0; padding: 16px 18px; }
.workflow-section-content { display: grid; grid-template-columns: 42px minmax(0, 1fr); align-items: start; column-gap: 14px; }
.workflow-section-icon { display: grid; place-items: center; width: 42px; height: 42px; border: 1px solid color-mix(in srgb, var(--nav-marker) 28%, var(--line)); background: linear-gradient(145deg, var(--surface-subtle), var(--accent-soft)); border-radius: 9px; }
.workflow-section-icon .icon { width: 29px; height: 29px; }
.workflow-section h2 { margin: 0 0 4px; font-size: var(--type-section-title); }
.workflow-section p { margin: 0; color: var(--secondary); line-height: 1.7; }
.workflow-actions, .workflow-related ul { list-style: none; padding: 0; margin: 0; }
.workflow-actions, .workflow-related { grid-column: 2; }
.workflow-actions { display: flex; align-items: center; flex-wrap: wrap; gap: 0 12px; margin-top: 4px; }
.workflow-actions a { display: flex; gap: 5px; align-items: center; min-height: 44px; color: var(--accent); font-weight: 600; text-decoration: none; }
.workflow-action-unavailable { display: grid; min-height: 44px; align-content: center; color: var(--secondary); overflow-wrap: anywhere; }
.workflow-action-unavailable small { font-size: 12px; }
.workflow-actions a:hover, .workflow-related a:hover { text-decoration: underline; text-underline-offset: 3px; }
.workflow-actions .icon { width: 13px; height: 13px; flex-shrink: 0; }
.workflow-related summary { display: inline-flex; align-items: center; gap: 5px; min-height: 44px; color: var(--secondary); cursor: pointer; }
.workflow-related summary .icon { width: 14px; height: 14px; }
.workflow-related[open] summary .icon { transform: rotate(90deg); }
.workflow-related ul { display: flex; gap: 4px 16px; flex-wrap: wrap; border-top: 1px solid var(--line); padding-top: 4px; }
.workflow-related a { display: inline-flex; align-items: center; gap: 4px; min-height: 44px; text-underline-offset: 3px; }
.workflow-related a .icon { width: 13px; height: 13px; }

@container (max-width: 760px) {
  .workflow-body { grid-template-columns: minmax(0, 1fr); }
  .workflow-body > :last-child { grid-row: 1; }
}
@container (max-width: 340px) {
  .workflow-section { padding: 12px; }
}
</style>
