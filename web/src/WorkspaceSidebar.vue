<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from 'vue'
import { roleLabels, type Workspace } from './api'
import Brand from './Brand.vue'
import Icon from './Icon.vue'
import { activeWorkspaceNavigation, canOpenNavigationEntry, workspaceNavigationGroups, type NavigationEntry, type WorkspaceNavBranch } from './navigation'

const props = defineProps<{ workspace: Workspace; username: string; routePath: string; home: string; href: (item: NavigationEntry) => string }>()
const emit = defineEmits<{ activateCurrent: [] }>()
const menuButton = ref<HTMLButtonElement>()
const nav = ref<HTMLElement>()
const mobileOpen = ref(false)
const groups = computed(() => workspaceNavigationGroups.map(group => ({ ...group,
  items: group.items.flatMap<NavigationEntry | WorkspaceNavBranch>(item => {
    if (!('children' in item)) return canOpenNavigationEntry(item, props.workspace.role) ? [item] : []
    const children = item.children.filter(child => canOpenNavigationEntry(child, props.workspace.role))
    return children.length ? [{ ...item, children }] : []
  }),
})).filter(group => group.items.length))
const active = computed(() => activeWorkspaceNavigation(props.routePath, props.workspace.role))
const storageKey = 'scarlet-workspace-nav-open-v1'
const mobileLayout = window.matchMedia('(max-width: 43.99rem)')
const disclosureKeys = new Set(workspaceNavigationGroups.flatMap(group => [group.id, ...group.items.flatMap(item => 'children' in item ? [submenuId(item)] : [])]))

function loadGroups(): string[] {
  try {
    const stored: unknown = JSON.parse(localStorage.getItem(storageKey) || '[]')
    return Array.isArray(stored) ? stored.filter((id): id is string => disclosureKeys.has(id)) : []
  } catch { return [] }
}
const expanded = ref(new Set(loadGroups()))
watch([active, () => props.workspace.slug], ([entry, slug], previous) => {
  // Opening a route reveals its parent even when the user collapsed it earlier.
  if (entry) expanded.value.add(entry.group.id)
  if (entry?.parent) expanded.value.add(submenuId(entry.parent))
  if (previous && slug !== previous[1]) mobileOpen.value = false
}, { immediate: true })
watch(() => props.routePath, () => { mobileOpen.value = false })

function toggleGroup(id: string) {
  if (expanded.value.has(id)) expanded.value.delete(id)
  else expanded.value.add(id)
  try { localStorage.setItem(storageKey, JSON.stringify([...expanded.value])) } catch { /* Navigation remains usable in this tab. */ }
}

function focusCurrentNavigation() {
  const container = nav.value
  const current = container?.querySelector<HTMLElement>('a[aria-current]')
  if (!container || !current) return
  const windowBounds = container.getBoundingClientRect(), linkBounds = current.getBoundingClientRect()
  if (!linkBounds.height) return
  if (linkBounds.top < windowBounds.top) container.scrollTop -= windowBounds.top - linkBounds.top
  else if (linkBounds.bottom > windowBounds.bottom) container.scrollTop += linkBounds.bottom - windowBounds.bottom
}
watch(active, async () => { if (!mobileLayout.matches) { await nextTick(); focusCurrentNavigation() } }, { flush: 'post', immediate: true })

function closeMenu(restoreFocus = false) {
  if (!mobileOpen.value) return
  mobileOpen.value = false
  if (restoreFocus) menuButton.value?.focus()
}
async function toggleMenu() {
  if (mobileOpen.value) { closeMenu(true); return }
  mobileOpen.value = true
  await nextTick()
  focusCurrentNavigation()
}
function escapeMenu(event: KeyboardEvent) {
  if (!mobileOpen.value) return
  event.preventDefault(); event.stopPropagation()
  closeMenu(true)
}
function followLink(event: MouseEvent) {
  if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return
  closeMenu()
  if (event.currentTarget instanceof HTMLAnchorElement && event.currentTarget.hash === window.location.hash) emit('activateCurrent')
}
function current(path: string) { return active.value?.item.path === path ? (active.value.exact ? 'page' : 'location') : undefined }
function submenuId(item: WorkspaceNavBranch) { return 'workspace-nav-submenu-' + item.id.replaceAll(/[/?=&]/g, '-') }
function closeOnLayoutChange() { if (!mobileLayout.matches) closeMenu() }
mobileLayout.addEventListener('change', closeOnLayoutChange)
onUnmounted(() => mobileLayout.removeEventListener('change', closeOnLayoutChange))
</script>

<template>
  <aside class="sidebar workspace-sidebar" :class="{ 'sidebar-open': mobileOpen }" @keydown.esc="escapeMenu">
    <Brand class="console-brand" :href="home" subtitle="AI 安全工作台" @click="followLink" />
    <button ref="menuButton" class="mobile-menu button button-secondary" type="button" aria-controls="workspace-navigation"
            :aria-expanded="mobileOpen" @click="toggleMenu">
      <Icon :name="mobileOpen ? 'close' : 'menu'" />菜单
    </button>
    <nav id="workspace-navigation" ref="nav" class="sidebar-nav workspace-nav" aria-label="工作区导航">
      <ul class="workspace-nav-groups">
        <li v-for="group in groups" :key="group.id" class="workspace-nav-group" :class="{ 'is-current-group': active?.group.id === group.id }">
          <button type="button" class="workspace-nav-disclosure workspace-nav-disclosure-full" :aria-expanded="expanded.has(group.id)"
                  :aria-controls="'workspace-nav-' + group.id" @click="toggleGroup(group.id)">
            <span class="workspace-nav-symbol"><Icon :name="group.icon" :label="group.label" /></span>
            <span class="workspace-nav-label" :title="group.label">{{ group.label }}</span>
            <Icon name="chevron" />
          </button>
          <ul v-show="expanded.has(group.id)" :id="'workspace-nav-' + group.id" class="workspace-nav-entries" :aria-label="group.label">
            <li v-for="item in group.items" :key="'children' in item ? item.id : item.path"
                :class="{ 'is-current-branch': 'children' in item && active?.parent?.id === item.id }">
              <template v-if="'children' in item">
                <button type="button" class="workspace-nav-disclosure workspace-nav-disclosure-branch" :aria-expanded="expanded.has(submenuId(item))"
                        :aria-controls="submenuId(item)" @click="toggleGroup(submenuId(item))">
                  <Icon :name="item.icon" :label="item.label" />
                  <span class="workspace-nav-label" :title="item.label">{{ item.label }}</span>
                  <Icon name="chevron" />
                </button>
                <ul v-show="expanded.has(submenuId(item))" :id="submenuId(item)" class="workspace-nav-entries workspace-nav-tasks" :aria-label="item.label + '子菜单'">
                  <li v-for="page in item.children" :key="page.path">
                    <a :href="href(page)" :aria-current="current(page.path)" @click="followLink"><Icon :name="page.icon" :label="page.label" /><span class="workspace-nav-label" :title="page.label">{{ page.label }}</span></a>
                  </li>
                </ul>
              </template>
              <a v-else :href="href(item)" :aria-current="current(item.path)" @click="followLink"><Icon :name="item.icon" :label="item.label" /><span class="workspace-nav-label" :title="item.label">{{ item.label }}</span></a>
            </li>
          </ul>
        </li>
      </ul>
    </nav>
    <div class="sidebar-footer">
      <a href="#/" class="sidebar-workspace" @click="followLink"><Icon name="workspace" /><span><strong>{{ workspace.name }}</strong><small>{{ workspace.slug }} · 切换工作区</small></span><Icon name="chevron" /></a>
      <div class="sidebar-identity"><span class="account-avatar"><Icon name="user" /></span><span><strong>{{ username }}</strong><small>{{ roleLabels[workspace.role] || workspace.role }}</small></span></div>
    </div>
  </aside>
</template>

<style scoped>
.workspace-sidebar {
  --workspace-nav-inset: 24px;
  --workspace-nav-chevron-width: 44px;
  --workspace-nav-entry-height: 40px;
}
.workspace-sidebar :is(.workspace-nav-groups, .workspace-nav-entries) { list-style: none; margin: 0; padding: 0; }
.workspace-sidebar .workspace-nav-group { min-width: 0; }
.workspace-sidebar .workspace-nav-disclosure {
  display: flex;
  align-items: center;
  padding: 0;
  border: 0;
  background: transparent;
  color: var(--nav-text);
  cursor: pointer;
}
.workspace-sidebar .workspace-nav-disclosure:hover { background: var(--nav-hover); }
.workspace-sidebar .workspace-nav-disclosure-full {
  width: 100%;
  gap: 9px;
  min-width: 0;
  min-height: 48px;
  padding-inline: var(--workspace-nav-inset) calc((var(--workspace-nav-chevron-width) - 14px) / 2);
  border-radius: 0 var(--control-radius) var(--control-radius) 0;
  font-size: var(--type-body);
  font-weight: 700;
  line-height: 1.55;
  text-align: start;
}
.workspace-sidebar .workspace-nav-label {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.workspace-sidebar .workspace-nav-symbol {
  display: grid;
  flex: none;
  place-items: center;
  inline-size: 28px;
  block-size: 28px;
  border: 1px solid color-mix(in srgb, var(--nav-marker) 18%, transparent);
  border-radius: 7px;
  background: color-mix(in srgb, var(--nav-marker) 7%, var(--nav-surface));
}
.workspace-sidebar .workspace-nav-symbol > .icon { display: inline-grid; inline-size: 21px; block-size: 21px; }
.workspace-sidebar .is-current-group > .workspace-nav-disclosure-full .workspace-nav-symbol {
  border-color: color-mix(in srgb, var(--nav-marker) 68%, var(--line));
  background: var(--accent-soft);
}
.workspace-sidebar .workspace-nav-disclosure > .icon { width: 18px; height: 18px; flex: none; }
.workspace-sidebar .workspace-nav-disclosure > .icon:last-child { width: 14px; height: 14px; }
.workspace-sidebar .workspace-nav-disclosure[aria-expanded="true"] > .icon:last-child { transform: rotate(90deg); }
.workspace-sidebar .is-current-group > .workspace-nav-disclosure-full { color: var(--accent); }
.workspace-sidebar .workspace-nav-entries {
  margin-block-end: 6px;
  margin-inline-start: var(--workspace-nav-inset);
  border-inline-start: 1px solid var(--line);
}
.workspace-sidebar .is-current-branch > .workspace-nav-disclosure-branch { color: var(--accent); }
.workspace-sidebar .workspace-nav-tasks { margin-inline-start: 12px; }
.workspace-sidebar .workspace-nav-entries :is(a, .workspace-nav-disclosure-branch) {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 8px 6px 18px;
  min-height: var(--workspace-nav-entry-height);
  font-size: 12px;
  line-height: 1.35;
  font-weight: 550;
}
.workspace-sidebar .workspace-nav-entries .workspace-nav-disclosure-branch {
  width: 100%;
  padding-inline-end: calc((var(--workspace-nav-chevron-width) - 14px) / 2);
  border-radius: 0 var(--control-radius) var(--control-radius) 0;
  text-align: start;
}
.workspace-sidebar .workspace-nav a > .icon { display: inline-grid; flex: none; }
.workspace-sidebar .workspace-nav-entries :is(a > .icon, .workspace-nav-disclosure-branch > .icon:first-child) { inline-size: 15px; block-size: 15px; }
:global(:root[data-theme="dark"] .workspace-sidebar .workspace-nav-entries a[aria-current] > .icon) {
  background: var(--nav-surface);
  border-radius: 3px;
  outline: 2px solid var(--nav-surface);
}
.workspace-sidebar .sidebar-workspace > .icon { flex: none; inline-size: 16px; block-size: 16px; }
.workspace-sidebar .sidebar-identity > .account-avatar { display: grid; place-items: center; flex: none; }
.workspace-sidebar .sidebar-identity .account-avatar > .icon { display: inline-grid; inline-size: 15px; block-size: 15px; }
.workspace-sidebar .sidebar-workspace strong, .workspace-sidebar .sidebar-identity strong { overflow-wrap: anywhere; }
.workspace-sidebar .workspace-nav { overscroll-behavior: contain; }
@media (max-width: 43.99rem) {
  .desktop-design .workspace-sidebar { position: sticky; top: 0; z-index: 9; }
  .desktop-design .workspace-sidebar.sidebar-open .workspace-nav { max-block-size: min(53dvh, 28rem); overflow-y: auto; }
  .desktop-design .workspace-sidebar.sidebar-open .sidebar-footer { margin: 0; padding: 6px 4px 0; }
  .workspace-sidebar {
    --workspace-nav-inset: 10px;
    --workspace-nav-entry-height: 44px;
  }
  .workspace-sidebar .workspace-nav-entries :is(a, .workspace-nav-disclosure-branch) { font-size: 13px; }
}
</style>
