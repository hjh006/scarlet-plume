<script setup lang="ts">
import { computed } from 'vue'
import { namedIcons } from './named-icons'
import './ui-icons.css'

const props = defineProps<{ name: string; label?: string }>()
const icons = [
  'overview', 'shield', 'classification', 'integrations', 'assets', 'activities',
  'checks', 'reports', 'templates', 'data-flows', 'api-security', 'history',
  'search', 'filter', 'menu', 'close', 'back', 'arrow',
  'chevron', 'plus', 'download', 'upload', 'external', 'logout',
  'ai', 'info', 'audit', 'warning', 'sun', 'moon',
  'workspace', 'user', 'mark', 'automation', 'api-lifecycle', 'check',
]

const namedIndex = computed(() => props.label ? (namedIcons as readonly string[]).indexOf(props.label) : -1)
const position = computed(() => {
  if (props.name === 'host-protection') return { '--icon-column': '50%', '--icon-row': '50%' }
  if (namedIndex.value >= 0) {
    const index = namedIndex.value
    return { '--icon-column': `${index % 12 / 11 * 100}%`, '--icon-row': `${Math.floor(index / 12) * 10}%` }
  }
  const index = icons.indexOf(props.name)
  if (index < 0) return undefined
  return { '--icon-column': `${index % 6 * 20}%`, '--icon-row': `${Math.floor(index / 6) * 20}%` }
})
</script>

<template>
  <span v-if="position" class="icon icon-raster" :class="{ 'icon-named': namedIndex >= 0 }" :style="position" :data-icon="name" :data-icon-label="namedIndex >= 0 ? label : undefined" aria-hidden="true">
    <span class="icon-glyph"></span>
  </span>
</template>
