<script setup lang="ts">
import { computed } from 'vue'

const props = defineProps<{
  values: { day: string; primary: number; secondary?: number; remaining?: number }[]
  empty: string
  events?: boolean
}>()

const step = computed(() => Math.max(1, Math.ceil(Math.max(0, ...props.values.map(row => row.primary + (row.secondary ?? 0) + (row.remaining ?? 0))) / 3)))
const ticks = computed(() => [step.value * 3, step.value * 2, step.value, 0])
const scale = (count: number) => `${count / (step.value * 3) * 100}%`
const tickIndices = computed(() => {
  const end = props.values.length - 1
  return new Set([0, Math.round(end / 3), Math.round(end * 2 / 3), end])
})
const hasData = computed(() => props.values.some(day => day.primary > 0 || (day.secondary ?? 0) > 0 || (day.remaining ?? 0) > 0))
</script>

<template>
  <div class="trend-plot" :class="{ 'event-plot': events }">
    <div class="trend-scale" aria-hidden="true">
      <span v-for="tick in ticks" :key="tick">{{ tick }}</span>
    </div>
    <div class="trend-graphic" aria-hidden="true">
      <div class="trend-grid">
        <span v-for="tick in ticks" :key="tick"></span>
      </div>
      <div class="trend-bar-list">
        <div v-for="row in values" :key="row.day" class="trend-column"
             :title="`${row.day} · ${events ? '事件' : '放行'} ${row.primary}${events ? '' : ` · 拒绝 ${row.secondary ?? 0} · 其他 ${row.remaining ?? 0}`}`">
          <span v-if="row.primary" class="trend-bar main-bar" :style="{ height: scale(row.primary) }"></span>
          <span v-if="row.secondary" class="trend-bar deny-bar" :style="{ height: scale(row.secondary) }"></span>
          <span v-if="row.remaining" class="trend-bar other-bar" :style="{ height: scale(row.remaining) }"></span>
        </div>
      </div>
    </div>
    <div v-if="values.length" class="trend-dates" :class="{ 'dense-dates': values.length > 10 }" aria-hidden="true" :style="{ '--days': values.length }">
      <span v-for="(row, index) in values" :key="row.day" :class="{ 'edge-start': index === 0, 'edge-end': index === values.length - 1 }">{{ tickIndices.has(index) ? row.day.slice(5).replace('-', '/') : '' }}</span>
    </div>
    <p v-if="!hasData" class="trend-empty">{{ empty }}</p>
  </div>
</template>

<style scoped>
.trend-plot {
  --plot-height: 132px;
  display: grid;
  position: relative;
  grid-template-columns: minmax(20px, max-content) minmax(0, 1fr);
  grid-template-rows: var(--plot-height) auto;
  column-gap: 10px;
  row-gap: 7px;
  min-width: 0;
  margin: 8px 0 0;
  color: var(--secondary);
  font-size: 11px;
  font-variant-numeric: tabular-nums;
}
.trend-scale, .trend-grid {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
}
.trend-scale { align-items: end; margin-block: -5px; line-height: 10px; }
.trend-graphic { position: relative; display: grid; grid-template-columns: minmax(0, 1fr); }
.trend-grid, .trend-bar-list { grid-area: 1 / 1; min-width: 0; }
.trend-grid span { width: 100%; border-block-start: 1px solid var(--line); }
.trend-grid span:last-child { border-color: var(--input-line); }
.trend-bar-list { display: flex; align-items: stretch; }
.trend-column {
  display: flex;
  flex: 1 1 0;
  flex-direction: column-reverse;
  align-items: center;
  min-width: 0;
}
.trend-bar {
  flex: 0 1 auto;
  width: min(75%, 27px);
  min-height: 2px;
  border-radius: 3px;
}
.main-bar { background: var(--posture-allow); }
.event-plot .main-bar { background: var(--posture-events); }
.other-bar { background: var(--posture-other); }
.deny-bar {
  background: repeating-linear-gradient(-45deg, var(--posture-deny), var(--posture-deny) 3px, var(--posture-deny-pattern) 3px, var(--posture-deny-pattern) 5px);
}
.trend-dates {
  grid-column: 2;
  display: grid;
  grid-template-columns: repeat(var(--days), minmax(0, 1fr));
  justify-items: center;
}
.trend-dates span { white-space: nowrap; }
.dense-dates .edge-start { justify-self: start; }
.dense-dates .edge-end { justify-self: end; }
.trend-empty {
  position: absolute;
  inset: 0 0 auto 26px;
  padding: 7px 10px;
  margin: calc(var(--plot-height) / 2 - 17px) auto 0;
  width: fit-content;
  max-width: calc(100% - 26px);
  text-align: center;
  border: 1px solid var(--line);
  border-radius: 6px;
  background: var(--surface);
  color: var(--secondary);
  font-size: 12px;
}
@media (forced-colors: active) {
  .trend-bar { border: 1px solid CanvasText; }
  .main-bar { forced-color-adjust: none; background: LinkText; }
  .deny-bar { border-style: dashed; }
  .other-bar { border-style: dotted; }
}
</style>
