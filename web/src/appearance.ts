import { readonly, ref } from 'vue'

type Theme = 'dark' | 'light'

const storageKey = 'scarlet-console-theme'
const theme = ref<Theme>('dark')
export const consoleTheme = readonly(theme)

function applyTheme(value: Theme) {
  theme.value = value
  document.documentElement.dataset.theme = value
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', value === 'light' ? '#eef4fc' : '#0a1423')
}

export function initializeTheme() {
  let saved: string | null = null
  try {
    saved = window.localStorage.getItem(storageKey)
  } catch {
    // Storage can be unavailable in a restricted browser session.
  }
  applyTheme(saved === 'light' ? 'light' : 'dark')
}

export function toggleTheme() {
  const nextTheme = theme.value === 'dark' ? 'light' : 'dark'
  applyTheme(nextTheme)
  try {
    window.localStorage.setItem(storageKey, nextTheme)
  } catch {
    // The theme is still applied for this session.
  }
}
