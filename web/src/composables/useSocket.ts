import { onBeforeUnmount, ref } from 'vue'

export function useSocket(topic: 'events' | 'alerts' | 'ip-profiles', onMessage: (data: any) => void) {
  const connected = ref(false)
  const paused = ref(false)
  let ws: WebSocket | null = null
  let retryTimer: number | null = null
  let unmounted = false

  function connect() {
    if (unmounted) return
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const url = `${proto}//${window.location.host}/api/ws/${topic}`
    ws = new WebSocket(url)

    ws.onopen = () => {
      connected.value = true
    }

    ws.onmessage = (ev) => {
      if (paused.value) return
      try {
        const parsed = JSON.parse(ev.data)
        onMessage(parsed.data ?? parsed)
      } catch {
        // ignore malformed frame
      }
    }

    ws.onclose = () => {
      connected.value = false
      if (!unmounted) {
        retryTimer = window.setTimeout(connect, 3000)
      }
    }

    ws.onerror = () => {
      connected.value = false
    }
  }

  connect()

  onBeforeUnmount(() => {
    unmounted = true
    if (retryTimer !== null) clearTimeout(retryTimer)
    if (ws) ws.close()
  })

  return { connected, paused }
}
