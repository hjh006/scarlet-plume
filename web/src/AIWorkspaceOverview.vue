<script setup lang="ts">
import type { Workspace } from './api'
import Icon from './Icon.vue'
import AISecurityOverview from './AISecurityOverview.vue'
import { useScenarioContext, withAIWorkflow } from './scenario-context'

const props = defineProps<{ workspace: Workspace }>()
const emit = defineEmits<{ sessionExpired: [] }>()
const { href } = useScenarioContext(props.workspace.slug)

const steps = [
  {
    path: 'activities?kind=ai&scene=ai',
    workflow: 'data',
    icon: 'activities',
    title: '关联处理活动',
    description: '确认知识库问答场景和需要保护的处理活动。',
  },
  {
    path: 'ai-security?section=documents',
    workflow: 'data',
    icon: 'assets',
    title: '配置资料授权',
    description: '核对知识来源和调用主体可访问的资料范围。',
  },
  {
    path: 'ai-gateway?tab=applications',
    workflow: 'security',
    icon: 'integrations',
    title: '接入应用与身份',
    description: '登记业务应用和模型，限制实际调用权限。',
  },
  {
    path: 'ai-security?tab=evidence&evidenceScope=workspace',
    workflow: 'data',
    icon: 'audit',
    title: '核对回执',
    description: '从工作区回执核对资料访问、策略判定和执行结果。',
  },
] as const
</script>

<template>
  <div class="ai-workspace-overview">
    <header class="page-header knowledge-hero">
      <div>
        <h1>工作区概览</h1>
        <p>管理 AI 应用运行、资料访问、数据外发与处置证据。</p>
        <div class="hero-actions">
          <a class="button button-primary" :href="href('ai-data-security')">进入 AI 数据安全 <Icon name="chevron" /></a>
          <a class="button button-secondary" :href="href('ai-security/workflows')">查看 AI 安全 <Icon name="chevron" /></a>
        </div>
      </div>
    </header>

    <AISecurityOverview :workspace-slug="workspace.slug" @session-expired="emit('sessionExpired')" />

    <section class="knowledge-flow" aria-labelledby="ai-workspace-flow">
      <h2 id="ai-workspace-flow">知识库问答安全</h2>
      <ol class="workflow-list" role="list">
        <li v-for="(step, index) in steps" :key="step.path">
          <a class="workflow-link" :href="href(withAIWorkflow(step.path, step.workflow))">
            <span class="workflow-icon"><Icon :name="step.icon" :label="step.title" /></span>
            <span class="workflow-copy">
              <strong>{{ step.title }}</strong>
              <span>{{ step.description }}</span>
            </span>
          </a>
          <Icon v-if="index < steps.length - 1" class="workflow-connector" name="back" />
        </li>
      </ol>
    </section>

  </div>
</template>

<style scoped>
.ai-workspace-overview {
  display: grid;
  gap: var(--section-gap);
  min-width: 0;
  container-type: inline-size;
}

.ai-workspace-overview .page-header {
  margin: 0;
}

.knowledge-flow h2 { margin: 0 0 10px; font-size: var(--type-section-title); }

.hero-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-top: 6px;
}

.hero-actions .button {
  min-height: 44px;
  text-decoration: none;
}

.hero-actions .icon {
  width: 16px;
  height: 16px;
}

.workflow-list {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 30px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.workflow-list li {
  position: relative;
  display: flex;
  min-width: 0;
}

.workflow-link {
  display: grid;
  grid-template-columns: 42px minmax(0, 1fr);
  align-content: start;
  width: 100%;
  min-height: 100%;
  gap: 10px;
  padding: var(--card-block) clamp(12px,1.2vw,16px);
  border: 1px solid var(--card-border);
  border-radius: var(--radius);
  color: var(--ink);
  background: var(--surface);
  box-shadow: var(--card-shadow);
  text-decoration: none;
  transition: background-color 140ms, border-color 140ms;
}

.workflow-link:hover {
  border-color: var(--control-hover);
  background: var(--surface-subtle);
}

.workflow-link:focus-visible {
  outline-offset: -2px;
}

.workflow-icon {
  display: grid;
  place-items: center;
  width: 42px;
  height: 42px;
  border: 1px solid color-mix(in srgb, var(--nav-marker) 28%, var(--line));
  border-radius: 10px;
  background: linear-gradient(145deg, var(--surface-subtle), var(--accent-soft));
}

.workflow-icon .icon {
  width: 29px;
  height: 29px;
}

.workflow-copy strong {
  display: block;
  font-size: var(--type-card-title);
  line-height: 1.45;
}

.workflow-copy > span {
  display: block;
  margin-top: 5px;
  color: var(--secondary);
  font-size: var(--type-meta);
  line-height: 1.65;
}

.workflow-connector {
  position: absolute;
  top: calc(50% - 8px);
  right: -23px;
  width: 16px;
  height: 16px;
  color: var(--secondary);
  transform: rotate(180deg);
}

@container (max-width: 800px) {
  .workflow-list {
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px 28px;
  }
  .workflow-list li:nth-child(2) .workflow-connector {
    display: none;
  }
}

@container (max-width: 420px) {
  .workflow-list {
    grid-template-columns: minmax(0, 1fr);
  }
  .workflow-connector { display: none; }
}
</style>
