import { ElMessage } from 'element-plus'

export function formatTime(val?: string | null): string {
  if (!val) return '-'
  const d = new Date(val)
  if (Number.isNaN(d.getTime())) return String(val)
  return d.toLocaleString('zh-CN', { hour12: false })
}

export function formatBytes(bytes?: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB']
  let i = 0
  let n = bytes
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024
    i++
  }
  return `${n.toFixed(i === 0 ? 0 : 2)} ${units[i]}`
}

export function levelTagType(level?: string): 'info' | 'primary' | 'warning' | 'danger' | 'success' {
  switch ((level || '').toUpperCase()) {
    case 'CRITICAL':
    case 'HIGH':
      return 'danger'
    case 'MEDIUM':
      return 'warning'
    case 'LOW':
      return 'primary'
    default:
      return 'info'
  }
}

export function riskColor(level?: string): string {
  switch ((level || '').toUpperCase()) {
    case 'CRITICAL':
      return '#ef4444'
    case 'HIGH':
      return '#f97316'
    case 'MEDIUM':
      return '#eab308'
    default:
      return '#22c55e'
  }
}

export function alertStatusLabel(st?: string): string {
  switch (st) {
    case 'unhandled':
      return '未处理'
    case 'processing':
      return '处理中'
    case 'resolved':
      return '已处理'
    case 'ignored':
      return '已忽略'
    default:
      return st || '-'
  }
}

export async function copyText(text: string, label = '字段') {
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success(`${label}已复制到剪贴板`)
  } catch {
    ElMessage.warning('当前浏览器环境限制剪贴板写入')
  }
}
