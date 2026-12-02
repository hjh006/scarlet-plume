<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import Icon from './Icon.vue'
import { containDialogTab } from './dialog-keyboard'
import { canOpenNavigationEntry, type NavigationEntry } from './navigation'

const props = defineProps<{
  entries: readonly NavigationEntry[]
  defaults: readonly NavigationEntry[]
  role: string
  href: (item: NavigationEntry) => string
}>()
const emit = defineEmits<{ activateCurrent: [] }>()
const dialog = ref<HTMLDialogElement>()
const input = ref<HTMLInputElement>()
const results = ref<HTMLElement>()
const query = ref('')
const normalizedQuery = computed(() => query.value.trim().toLocaleLowerCase())

const matches = computed(() => {
  const value = normalizedQuery.value
  const available = (value ? props.entries : props.defaults).filter(item => canOpenNavigationEntry(item, props.role))
  if (!value) return available
  const words = value.split(/\s+/)
  return available.flatMap(item => {
    const label = item.label.toLocaleLowerCase()
    const searchable = `${label} ${item.group} ${item.path} ${item.keywords || ''}`.toLocaleLowerCase()
    if (!words.every(word => searchable.includes(word))) return []
    const rank = label === value ? 0 : label.startsWith(value) ? 1 : words.every(word => label.includes(word)) ? 2 : 3
    return [{ item, rank }]
  }).sort((a, b) => a.rank - b.rank).map(({ item }) => item)
})

const groups = computed(() => {
  const byGroup = new Map<string, NavigationEntry[]>()
  for (const item of matches.value) {
    if (!byGroup.has(item.group)) byGroup.set(item.group, [])
    byGroup.get(item.group)!.push(item)
  }
  return [...byGroup]
})

watch(normalizedQuery, () => { if (results.value) results.value.scrollTop = 0 })

async function open() {
  if (!dialog.value?.open) {
    if (document.querySelector('dialog:modal')) return
    query.value = ''
    dialog.value?.showModal()
  }
  await nextTick()
  input.value?.focus({ preventScroll: true })
}

function close() { dialog.value?.close() }
defineExpose({ open, close })

function clearQuery() {
  query.value = ''
  input.value?.focus({ preventScroll: true })
}

function activateLink(event: MouseEvent) {
  if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return
  const link = event.currentTarget
  close()
  if (link instanceof HTMLAnchorElement && link.hash === window.location.hash) emit('activateCurrent')
}

function onKeydown(event: KeyboardEvent) {
  if (event.key === 'Tab') { containDialogTab(event); return }
  if (event.defaultPrevented || event.isComposing || event.keyCode === 229 || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return
  const fromInput = event.target === input.value
  const current = event.target instanceof HTMLAnchorElement ? event.target : null
  if (!fromInput && !current) return
  if (!['ArrowDown', 'ArrowUp', 'Home', 'End', 'Enter'].includes(event.key)) return
  const links = Array.from(results.value?.querySelectorAll<HTMLAnchorElement>('a.navigation-result') ?? [])
  if (!links.length) return
  const index = current ? links.indexOf(current) : -1
  let target: HTMLElement | undefined
  switch (event.key) {
    case 'ArrowDown': target = links[index + 1]; break
    case 'ArrowUp': target = fromInput ? links.at(-1) : links[index - 1] ?? input.value; break
    case 'Home': if (!fromInput) target = links[0]; break
    case 'End': if (!fromInput) target = links.at(-1); break
    case 'Enter':
      if (fromInput && links[0]) {
        event.preventDefault()
        links[0].click()
      }
      return
  }
  if (target) {
    event.preventDefault()
    target.focus()
  }
}
</script>

<template>
  <dialog ref="dialog" class="app-dialog navigation-dialog" aria-labelledby="navigation-dialog-title"
          @keydown="onKeydown" @close="query = ''" @click="event => event.target === dialog && close()">
    <header class="dialog-heading">
      <h2 id="navigation-dialog-title">查找功能</h2>
      <button class="icon-button" type="button" aria-label="关闭功能查找" @click="close"><Icon name="close" /></button>
    </header>
    <div class="navigation-dialog-search">
      <div class="navigation-search-field">
        <Icon name="search" />
        <label class="visually-hidden" for="navigation-query">功能名称</label>
        <input id="navigation-query" class="navigation-query" ref="input" v-model="query" placeholder="搜索功能、场景或关键词" autocomplete="off" autofocus aria-describedby="navigation-search-status navigation-keyboard-help">
        <button v-if="query" class="icon-button" type="button" aria-label="清空搜索" @click="clearQuery"><Icon name="close" /></button>
      </div>
      <p id="navigation-search-status" role="status">{{ normalizedQuery ? `找到 ${matches.length} 项匹配结果` : '常用入口' }}</p>
    </div>
    <nav ref="results" class="dialog-body navigation-results" aria-label="功能查找结果">
      <section v-for="([group, items], index) in groups" :key="group" :aria-labelledby="`navigation-group-${index}`" class="navigation-group">
        <h3 :id="`navigation-group-${index}`">{{ group }}</h3>
        <a v-for="item in items" :key="item.path" :href="href(item)" class="navigation-result" @click="activateLink">
          <Icon :name="item.icon" :label="item.label" /><span class="navigation-result-label">{{ item.label }}</span><Icon name="arrow" />
        </a>
      </section>
      <p v-if="!matches.length" class="empty-state">没有匹配的功能，换个关键词试试。</p>
    </nav>
    <footer id="navigation-keyboard-help" class="navigation-shortcuts">
      <span><kbd>↑</kbd><kbd>↓</kbd> 移动</span><span><kbd>Enter</kbd> 打开</span><span><kbd>Esc</kbd> 关闭</span>
    </footer>
  </dialog>
</template>

<style scoped>
.navigation-dialog {
  --dialog-width: 620px;
  max-height: min(640px, calc(100dvh - 2 * var(--dialog-gap)));
}
.navigation-dialog-search { flex: none; padding: 14px var(--dialog-inset) 10px; }
.navigation-search-field {
  display: flex;
  align-items: center;
  gap: 10px;
  padding-inline: var(--control-padding) 4px;
  min-height: calc(var(--control-height) + 2px);
  border: 1px solid var(--control-stroke);
  border-radius: var(--control-radius);
  background: var(--input-surface);
}
.navigation-search-field:focus-within { border-color: var(--focus); box-shadow: var(--control-focus-shadow); }
.navigation-search-field:has(input:focus-visible) { outline: 3px solid var(--focus); outline-offset: 2px; }
.navigation-search-field > .icon { flex: none; color: var(--accent); }
.navigation-dialog .navigation-search-field > .navigation-query {
  padding: 10px 0;
  border: 0;
  border-radius: 0;
  outline: none;
  background: transparent;
  color: var(--ink);
  box-shadow: none;
}
.navigation-search-field > button { flex: none; min-width: var(--control-height); min-height: var(--control-height); }
.navigation-dialog-search > p { margin: 8px 0 0; color: var(--secondary); font-size: 13px; }
.navigation-results { padding: 2px calc(var(--dialog-inset) - 6px) 12px; scroll-padding: 8px; }
.navigation-group + .navigation-group { margin-top: 12px; padding-top: 8px; border-top: 1px solid var(--line); }
.navigation-group h3 { margin: 0; padding: 6px 10px; color: var(--secondary); font-size: 12px; font-weight: 650; }
.navigation-result {
  display: grid;
  grid-template-columns: 18px minmax(0, 1fr) 16px;
  align-items: center;
  gap: 12px;
  min-height: var(--control-height);
  padding: 7px 10px;
  border: 1px solid transparent;
  border-radius: var(--control-radius);
  color: var(--ink);
  text-decoration: none;
}
.navigation-result-label { overflow-wrap: anywhere; }
.navigation-result > .icon { width: 16px; height: 16px; color: var(--accent); }
.navigation-result:hover,
.navigation-result:focus-visible,
.navigation-dialog:has(input:focus) .navigation-group:first-child .navigation-result:first-of-type {
  border-color: var(--line);
  background: var(--accent-soft);
}
.navigation-shortcuts {
  display: flex;
  flex: none;
  flex-wrap: wrap;
  gap: 6px 16px;
  padding: 9px var(--dialog-inset);
  border-top: 1px solid var(--line);
  background: var(--surface-subtle);
  color: var(--secondary);
  font-size: 12px;
}
.navigation-shortcuts span { display: inline-flex; align-items: center; gap: 4px; }
.navigation-shortcuts kbd {
  min-width: 21px;
  padding: 0 4px;
  border: 1px solid var(--input-line);
  border-radius: 4px;
  color: var(--ink);
  font: inherit;
  text-align: center;
}
</style>
