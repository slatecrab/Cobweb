import { createRouter, createWebHashHistory } from 'vue-router'
import { useAuthStore } from '../stores/auth'
import MainLayout from '../layouts/MainLayout.vue'

export const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    { path: '/setup', component: () => import('../views/SetupView.vue'), meta: { public: true } },
    { path: '/login', component: () => import('../views/LoginView.vue'), meta: { public: true } },
    {
      path: '/',
      component: MainLayout,
      redirect: '/dashboard',
      children: [
        { path: 'dashboard', component: () => import('../views/DashboardView.vue') },
        { path: 'probes', component: () => import('../views/ProbesView.vue') },
        { path: 'monitor', component: () => import('../views/MonitorView.vue') },
        { path: 'events', component: () => import('../views/EventsView.vue') },
        { path: 'alerts', component: () => import('../views/AlertsView.vue') },
        { path: 'ip-profiles', component: () => import('../views/IPProfilesView.vue') },
        { path: 'ip-profiles/:ip', component: () => import('../views/IPProfileDetailView.vue') },
        { path: 'timeline', component: () => import('../views/TimelineView.vue') },
        { path: 'listeners', component: () => import('../views/ListenersView.vue') },
        { path: 'rules', component: () => import('../views/RulesView.vue') },
        { path: 'notifications', component: () => import('../views/NotificationsView.vue') },
        { path: 'security', component: () => import('../views/SecurityView.vue') },
        { path: 'settings', component: () => import('../views/SettingsView.vue') }
      ]
    }
  ]
})

router.beforeEach(async (to) => {
  const auth = useAuthStore()
  if (!auth.checked) {
    await auth.bootstrap()
  }
  if (!auth.initialized) {
    if (to.path !== '/setup') return '/setup'
    return true
  }
  if (to.path === '/setup') {
    return auth.user ? '/dashboard' : '/login'
  }
  if (!to.meta.public && !auth.user) {
    return '/login'
  }
  if (to.path === '/login' && auth.user) {
    return '/dashboard'
  }
  return true
})
