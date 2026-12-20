import { useCallback, useEffect, useSyncExternalStore } from 'react'

export type ThemeMode = 'light' | 'dark' | 'system'
export type ContentLayout = 'full-width' | 'centered'
export type UIFont = 'atkinson' | 'geist'
export type TextSize = '100' | '112.5' | '125'

interface Preferences {
  theme_mode: ThemeMode
  sidebar_collapsed: boolean
  content_layout: ContentLayout
  ui_font: UIFont
  text_size: TextSize
}

const KEYS = {
  theme_mode: 'artex-theme',
  sidebar_collapsed: 'sidebar-collapsed',
  content_layout: 'artex-content-layout',
  ui_font: 'artex-font',
  text_size: 'artex-text-size',
} as const

function read(): Preferences {
  let theme: string | null = null
  let collapsed: string | null = null
  let layout: string | null = null
  let font: string | null = null
  let size: string | null = null
  try {
    theme = localStorage.getItem(KEYS.theme_mode)
    collapsed = localStorage.getItem(KEYS.sidebar_collapsed)
    layout = localStorage.getItem(KEYS.content_layout)
    font = localStorage.getItem(KEYS.ui_font)
    size = localStorage.getItem(KEYS.text_size)
  } catch {}
  return {
    theme_mode: theme === 'light' || theme === 'dark' || theme === 'system' ? theme : 'system',
    sidebar_collapsed: collapsed === 'true',
    content_layout: layout === 'centered' ? 'centered' : 'full-width',
    ui_font: font === 'geist' ? 'geist' : 'atkinson',
    text_size: size === '112.5' || size === '125' ? size : '100',
  }
}

let state = read()
const listeners = new Set<() => void>()

function set<K extends keyof Preferences>(key: K, value: Preferences[K]) {
  if (state[key] === value) return
  state = { ...state, [key]: value }
  try { localStorage.setItem(KEYS[key], String(value)) } catch {}
  listeners.forEach(l => l())
}

function subscribe(listener: () => void) {
  listeners.add(listener)
  return () => { listeners.delete(listener) }
}

function getSnapshot() {
  return state
}

export function applyTheme(mode: ThemeMode) {
  const dark = mode === 'system' ? window.matchMedia('(prefers-color-scheme: dark)').matches : mode === 'dark'
  document.documentElement.classList.toggle('dark', dark)
}

export function applyTypography(font: UIFont, size: TextSize) {
  const root = document.documentElement
  if (font === 'geist') root.dataset.font = 'geist'
  else delete root.dataset.font
  root.style.fontSize = size === '100' ? '' : `${size}%`
}

export function usePreferences() {
  const prefs = useSyncExternalStore(subscribe, getSnapshot)

  useEffect(() => {
    applyTheme(prefs.theme_mode)
    if (prefs.theme_mode !== 'system') return
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const onChange = () => applyTheme('system')
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [prefs.theme_mode])

  useEffect(() => {
    applyTypography(prefs.ui_font, prefs.text_size)
  }, [prefs.ui_font, prefs.text_size])

  const setThemeMode = useCallback((v: ThemeMode) => set('theme_mode', v), [])
  const setSidebarCollapsed = useCallback((v: boolean) => set('sidebar_collapsed', v), [])
  const setContentLayout = useCallback((v: ContentLayout) => set('content_layout', v), [])
  const setUIFont = useCallback((v: UIFont) => set('ui_font', v), [])
  const setTextSize = useCallback((v: TextSize) => set('text_size', v), [])

  return { ...prefs, setThemeMode, setSidebarCollapsed, setContentLayout, setUIFont, setTextSize }
}
