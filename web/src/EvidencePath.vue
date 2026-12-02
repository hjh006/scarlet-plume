<script setup lang="ts">
import Icon from './Icon.vue'

defineProps<{ items: { label: string; value: string; note?: string; tone?: 'known' | 'pending' | 'error' }[]; label?: string }>()
</script>
<template>
  <ol class="evidence-path" :aria-label="label || '实际阶段与证据'">
    <li v-for="(item,index) in items" :key="item.label" :class="item.tone || 'pending'">
      <span class="path-number">{{ index + 1 }}</span><div><strong>{{ item.label }}</strong><span>{{ item.value }}</span><small v-if="item.note">{{ item.note }}</small></div>
      <Icon v-if="index < items.length - 1" name="arrow" class="path-arrow" />
    </li>
  </ol>
</template>
<style scoped>
.evidence-path{list-style:none;padding:16px;margin:0 0 18px;display:flex;gap:26px;background:var(--surface);border:1px solid var(--line);border-radius:9px}.evidence-path li{position:relative;flex:1;min-width:0;display:flex;gap:10px;align-items:flex-start;padding:12px;background:var(--surface-subtle);border:1px solid var(--line);border-radius:7px}.path-number{display:grid;place-items:center;flex:none;width:26px;height:26px;background:var(--accent-soft);color:var(--ink);border-radius:50%;font-size:13px;font-weight:700}.evidence-path strong{display:block;font-size:14px;line-height:1.6}.evidence-path li div>span{display:block;font-size:13px;color:var(--secondary);margin-top:3px;overflow-wrap:anywhere}.evidence-path small{display:block;font-size:12px;color:var(--secondary);margin-top:5px;line-height:1.6}.evidence-path .known{background:var(--state-good-bg);border-color:color-mix(in srgb, var(--state-good) 40%, var(--line))}.known .path-number{background:var(--state-good-bg);color:var(--state-good)}.evidence-path .error{background:var(--state-bad-bg);border-color:color-mix(in srgb, var(--state-bad) 40%, var(--line))}.error .path-number{background:var(--state-bad-bg);color:var(--state-bad)}.path-arrow{position:absolute;left:calc(100% + 7px);top:25px;width:16px;height:16px;color:var(--secondary)}@media(max-width:1100px){.evidence-path{gap:14px;padding:12px}.evidence-path li{padding:10px;gap:7px}.path-arrow{left:calc(100% + 3px);width:12px;height:12px}.evidence-path strong{font-size:13px}.evidence-path li div>span{font-size:12px}}@media(max-width:720px){.evidence-path{flex-wrap:wrap;gap:10px}.evidence-path li{flex-basis:40%}.path-arrow{display:none}}
</style>
