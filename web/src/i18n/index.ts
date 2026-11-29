import { computed, ref, watch } from 'vue'

export type AppLocale = 'en' | 'zh-CN'

const STORAGE_KEY = 'cobweb_locale'

/**
 * Detects preferred language from the browser.
 * Rule: Use Simplified Chinese ('zh-CN') ONLY if the browser's primary language is Chinese ('zh*');
 * if the browser language is English, another language, or missing/unavailable, default to English ('en').
 */
export function detectBrowserLocale(): AppLocale {
  if (typeof navigator === 'undefined') {
    return 'en'
  }
  const candidates: string[] = []
  if (Array.isArray(navigator.languages) && navigator.languages.length > 0) {
    for (const item of navigator.languages) {
      if (item && item.trim()) {
        candidates.push(item.trim())
        break // Respect primary browser language preference
      }
    }
  }
  if (candidates.length === 0 && typeof navigator.language === 'string' && navigator.language.trim()) {
    candidates.push(navigator.language.trim())
  }
  const primary = (candidates[0] || '').toLowerCase()
  if (primary.startsWith('zh')) {
    return 'zh-CN'
  }
  return 'en'
}

function readInitialLocale(): AppLocale {
  try {
    const saved = localStorage.getItem(STORAGE_KEY)
    if (saved === 'en' || saved === 'zh-CN') {
      return saved
    }
  } catch {
    // Ignore storage restrictions
  }
  return detectBrowserLocale()
}

export const locale = ref<AppLocale>(readInitialLocale())
export const isZh = computed(() => locale.value === 'zh-CN')

function syncDocumentMeta(lang: AppLocale) {
  if (typeof document === 'undefined') return
  document.documentElement.lang = lang
  document.title =
    lang === 'zh-CN'
      ? 'Cobweb 蛛网 · 分布式蜜罐与安全监测平台'
      : 'Cobweb · Distributed Honeypot & Threat Monitoring Platform'
}

syncDocumentMeta(locale.value)
watch(locale, (val) => syncDocumentMeta(val))

if (typeof window !== 'undefined') {
  window.addEventListener('languagechange', () => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY)
      if (saved !== 'en' && saved !== 'zh-CN') {
        locale.value = detectBrowserLocale()
      }
    } catch {
      locale.value = detectBrowserLocale()
    }
  })
}

export function setLocale(next: AppLocale | 'auto') {
  if (next === 'auto') {
    try {
      localStorage.removeItem(STORAGE_KEY)
    } catch {
      // ignore
    }
    locale.value = detectBrowserLocale()
    return
  }
  locale.value = next
  try {
    localStorage.setItem(STORAGE_KEY, next)
  } catch {
    // ignore
  }
}

export function toggleLocale() {
  setLocale(locale.value === 'en' ? 'zh-CN' : 'en')
}

/**
 * Reactive bilingual helper: returns `zh` when active locale is 'zh-CN', otherwise defaults to `en`.
 * Automatically tracks `locale.value` inside Vue templates and computed properties.
 */
export function L(en: string, zh: string): string {
  return locale.value === 'zh-CN' ? zh : en
}

const DEFAULT_ZH_SYS_NAMES = new Set([
  'Cobweb 蛛网 · 分布式蜜罐与安全监测中心',
  'NetTrap 分布式蜜罐与安全监测中心',
  'NetTrap 内网蜜罐与安全监测平台'
])

export function displaySystemName(raw?: string): string {
  const trimmed = (raw || '').trim()
  if (!trimmed || DEFAULT_ZH_SYS_NAMES.has(trimmed)) {
    return L('Cobweb · Distributed Honeypot & Threat Monitoring Center', 'Cobweb 蛛网 · 分布式蜜罐与安全监测中心')
  }
  return trimmed
}
