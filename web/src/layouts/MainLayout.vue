<template>
  <el-container style="height: 100vh">
    <el-aside width="228px" style="background:#0c1324;border-right:1px solid #1e2d4a;display:flex;flex-direction:column">
      <div style="padding:18px 16px;border-bottom:1px solid #1e2d4a;display:flex;align-items:center;gap:10px">
        <div style="width:32px;height:32px;border-radius:8px;background:linear-gradient(135deg,#0ea5e9,#2563eb);display:flex;align-items:center;justify-content:center;font-weight:800;color:#fff">
          CW
        </div>
        <div style="overflow:hidden">
          <div style="font-weight:700;font-size:15px;color:#f8fafc;white-space:nowrap;text-overflow:ellipsis;overflow:hidden">Cobweb 蛛网</div>
          <div style="font-size:11px;color:#64748b">分布式蜜罐安全中心</div>
        </div>
      </div>

      <el-menu
        :default-active="route.path.startsWith('/ip-profiles') ? '/ip-profiles' : route.path"
        router
        background-color="#0c1324"
        text-color="#94a3b8"
        active-text-color="#38bdf8"
        style="border-right:none;flex:1;overflow-y:auto"
      >
        <el-menu-item index="/dashboard"><el-icon><DataBoard /></el-icon><span>全局视图看板</span></el-menu-item>
        <el-menu-item index="/probes"><el-icon><Cpu /></el-icon><span>探针节点看板</span></el-menu-item>
        <el-menu-item index="/monitor"><el-icon><Monitor /></el-icon><span>实时监控</span></el-menu-item>
        <el-menu-item index="/events"><el-icon><Document /></el-icon><span>事件日志</span></el-menu-item>
        <el-menu-item index="/alerts"><el-icon><BellFilled /></el-icon><span>告警中心</span></el-menu-item>
        <el-menu-item index="/ip-profiles"><el-icon><UserFilled /></el-icon><span>IP 画像</span></el-menu-item>
        <el-menu-item index="/timeline"><el-icon><Clock /></el-icon><span>行为时间线</span></el-menu-item>
        <el-menu-item index="/listeners"><el-icon><Connection /></el-icon><span>探针监听端口</span></el-menu-item>
        <el-menu-item index="/rules"><el-icon><Aim /></el-icon><span>规则与白名单</span></el-menu-item>
        <el-menu-item index="/notifications"><el-icon><Message /></el-icon><span>通知管理</span></el-menu-item>
        <el-menu-item index="/security"><el-icon><Lock /></el-icon><span>安全检查</span></el-menu-item>
        <el-menu-item index="/settings"><el-icon><Setting /></el-icon><span>系统设置</span></el-menu-item>
      </el-menu>
    </el-aside>

    <el-container>
      <el-header height="54px" style="background:#0e1629;border-bottom:1px solid #1e2d4a;display:flex;align-items:center;justify-content:space-between;padding:0 20px">
        <div style="display:flex;align-items:center;gap:12px">
          <span style="font-size:14px;color:#cbd5e1;font-weight:500">{{ auth.systemName }}</span>
          <el-tag size="small" type="success" effect="plain">探针通道: TLS 50006 (指纹防劫持)</el-tag>
        </div>
        <div style="display:flex;align-items:center;gap:14px">
          <el-tag size="small" type="success" effect="dark">管理员: {{ auth.user?.username }}</el-tag>
          <el-button size="small" type="danger" plain @click="onLogout">退出登录</el-button>
        </div>
      </el-header>

      <el-main style="padding:18px 22px;overflow-y:auto;background:var(--soc-bg-main)">
        <router-view />
      </el-main>
    </el-container>
  </el-container>
</template>

<script setup lang="ts">
import { useRoute, useRouter } from 'vue-router'
import { Aim, BellFilled, Clock, Connection, Cpu, DataBoard, Document, Lock, Message, Monitor, Setting, UserFilled } from '@element-plus/icons-vue'
import { useAuthStore } from '../stores/auth'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

async function onLogout() {
  await auth.logout()
  router.replace('/login')
}
</script>
