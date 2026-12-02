<script setup lang="ts">
import Icon from './Icon.vue'

withDefaults(defineProps<{
  label: string
  previousDisabled: boolean
  nextDisabled: boolean
  previousLabel?: string
  nextLabel?: string
}>(), {
  previousLabel: '上一页',
  nextLabel: '下一页',
})

defineEmits<{ previous: []; next: [] }>()
</script>

<template>
  <nav class="pagination" :aria-label="label">
    <p class="pagination-summary" role="status" aria-atomic="true"><slot /></p>
    <div v-if="$slots.size" class="pagination-size"><slot name="size" /></div>
    <div class="pagination-actions">
      <button class="button button-secondary" type="button" :disabled="previousDisabled" @click="$emit('previous')">
        <Icon class="pagination-previous" name="chevron" />{{ previousLabel }}
      </button>
      <button class="button button-secondary" type="button" :disabled="nextDisabled" @click="$emit('next')">
        {{ nextLabel }}<Icon name="chevron" />
      </button>
    </div>
    <div v-if="$slots.actions" class="pagination-actions"><slot name="actions" /></div>
  </nav>
</template>

<style>
.pagination,.pagination-more {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px 14px;
  padding: 12px 18px;
  border-block-start: 1px solid var(--line);
  border-radius: 0 0 var(--radius) var(--radius);
  background: color-mix(in srgb, var(--surface-subtle) 68%, var(--surface));
}
.pagination-summary {
  flex: 1 1 15rem;
  min-width: 0;
  margin: 0;
  color: var(--secondary);
  font-size: var(--type-meta);
  line-height: 1.6;
  font-variant-numeric: tabular-nums;
  overflow-wrap: anywhere;
}
.pagination-summary strong { color: var(--ink); font-weight: 700; }
.pagination-actions,.pagination-size label { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.pagination-size label { color: var(--secondary); font-size: var(--type-meta); }
.pagination-size select { padding: 7px var(--control-padding); }
.pagination-actions { max-width: 100%; }
.pagination-previous { rotate: 180deg; }
.pagination-actions .button:disabled .icon { opacity: .62; }
@media (max-width: 600px) {
  .pagination,.pagination-more { padding: 12px; gap: 8px 12px; }
  .pagination-summary { flex-basis: 100%; }
}
</style>
