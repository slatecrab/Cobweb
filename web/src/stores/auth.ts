import { defineStore } from 'pinia'
import { api, setCSRFToken } from '../api/client'

export const useAuthStore = defineStore('auth', {
  state: () => ({
    checked: false,
    initialized: true,
    user: null as any | null,
    systemName: 'Cobweb 蛛网 · 分布式蜜罐与安全监测中心'
  }),
  actions: {
    async bootstrap() {
      try {
        const st = await api.getSetupStatus()
        this.initialized = st.initialized
        if (st.system_name) {
          this.systemName = st.system_name
        }
        if (!st.initialized) {
          this.user = null
          this.checked = true
          return
        }
        const me = await api.me()
        this.user = me.user
        if (me.csrf_token) {
          setCSRFToken(me.csrf_token)
        }
        if (me.system_name) {
          this.systemName = me.system_name
        }
      } catch {
        this.user = null
      } finally {
        this.checked = true
      }
    },
    async login(username: string, password: string) {
      const res = await api.login({ username, password })
      this.user = res.user
      if (res.csrf_token) {
        setCSRFToken(res.csrf_token)
      }
      this.initialized = true
    },
    async logout() {
      try {
        await api.logout()
      } finally {
        this.user = null
        setCSRFToken('')
      }
    }
  }
})
