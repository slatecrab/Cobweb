<template>
  <div v-loading="loading">
    <div class="soc-page-header">
      <h2 class="soc-page-title">系统设置、生命周期与备份审计</h2>
      <el-button size="small" @click="loadAll">刷新状态</el-button>
    </div>

    <el-tabs class="soc-card">
      <el-tab-pane label="系统参数与风险评分配置">
        <el-descriptions :column="3" border size="small" style="margin-bottom:16px">
          <el-descriptions-item label="系统品牌 / 版本">
            {{ sysStatus.version?.display_name || 'Cobweb 蛛网' }} v{{ sysStatus.version?.version }} ({{ sysStatus.version?.os }}/{{ sysStatus.version?.arch }})
          </el-descriptions-item>
          <el-descriptions-item label="Web 监听地址">
            {{ sysStatus.server_bind }}:{{ sysStatus.server_port }} ({{ webHttpsEnabled ? '强制 HTTPS' : 'HTTP/HTTPS 双栈' }})
          </el-descriptions-item>
          <el-descriptions-item label="运行内存 / 协程">{{ Number(sysStatus.memory_alloc_mb || 0).toFixed(2) }} MB / {{ sysStatus.goroutines }} Goroutines</el-descriptions-item>
          <el-descriptions-item label="50006 探针通道加密" :span="3">
            <span style="color:#22c55e;margin-right:8px">{{ sysStatus.probe_hub_tls ? 'TLS 1.2+ 已启用' : '明文 HTTP' }}</span>
            <span v-if="sysStatus.tls_fingerprint" class="soc-mono" style="font-size:12px;color:#38bdf8">{{ sysStatus.tls_fingerprint }}</span>
          </el-descriptions-item>
        </el-descriptions>

        <el-form :model="settingsForm" label-width="215px" style="max-width:740px">
          <el-form-item label="Web 控制台一键强制 HTTPS">
            <el-switch v-model="webHttpsEnabled" @change="onToggleHTTPS" />
            <span style="margin-left:10px;font-size:12px;color:#94a3b8">开启后无需重启进程，访问 http:// 将自动跳转至自签名 https:// 加密连接</span>
          </el-form-item>
          <el-form-item label="探针失联离线自动告警推送">
            <el-switch v-model="probeOfflineAlert" />
            <span style="margin-left:10px;font-size:12px;color:#94a3b8">探针心跳超时变更为离线时，自动产生高危告警并推送到钉钉/飞书/Webhook</span>
          </el-form-item>
          <el-form-item label="系统显示名称"><el-input v-model="settingsForm.system_name" /></el-form-item>
          <el-form-item label="系统时区"><el-input v-model="settingsForm.timezone" /></el-form-item>
          <el-form-item label="普通事件保留天数"><el-input v-model="settingsForm.retention_event_days" /></el-form-item>
          <el-form-item label="安全告警保留天数"><el-input v-model="settingsForm.retention_alert_days" /></el-form-item>
          <el-form-item label="审计日志保留天数"><el-input v-model="settingsForm.retention_audit_days" /></el-form-item>
          <el-form-item label="风险分值衰减半衰期(小时)"><el-input v-model="settingsForm.risk_half_life_hours" /></el-form-item>
          <el-form-item label="多端口扫描初始分值"><el-input v-model="settingsForm.score_multi_port_scan" /></el-form-item>
          <el-form-item label="多服务连续探测初始分值"><el-input v-model="settingsForm.score_multi_service_scan" /></el-form-item>
          <el-form-item>
            <el-button type="primary" @click="saveSettings">保存系统参数</el-button>
          </el-form-item>
        </el-form>
      </el-tab-pane>

      <el-tab-pane label="数据库健康、日志清理与备份恢复">
        <el-descriptions :column="3" border size="small" style="margin-bottom:16px">
          <el-descriptions-item label="SQLite 状态">
            <el-tag size="small" :type="sysStatus.database?.healthy ? 'success' : 'danger'">
              {{ sysStatus.database?.integrity }} ({{ sysStatus.database?.journal_mode }})
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="数据库总体积">{{ formatBytes(sysStatus.database?.total_bytes) }}</el-descriptions-item>
          <el-descriptions-item label="容量使用率">{{ Number(sysStatus.database?.usage_percent || 0).toFixed(2) }}%</el-descriptions-item>
        </el-descriptions>

        <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:16px">
          <el-button type="primary" @click="createNewBackup">创建一致性在线备份 (VACUUM INTO)</el-button>
          <el-button type="warning" @click="triggerCleanup('events', -1)">按保留期清理事件日志</el-button>
          <el-button type="danger" plain @click="triggerCleanup('events', 0)">立即清空历史事件日志</el-button>
        </div>

        <h4 style="margin:10px 0 8px">数据库备份列表</h4>
        <el-table :data="backups" size="small" style="margin-bottom:16px">
          <el-table-column prop="name" label="备份文件名" />
          <el-table-column label="大小" width="130">
            <template #default="{ row }">{{ formatBytes(row.size_bytes) }}</template>
          </el-table-column>
          <el-table-column label="创建时间" width="180">
            <template #default="{ row }">{{ formatTime(row.created_at) }}</template>
          </el-table-column>
          <el-table-column label="操作" width="120">
            <template #default="{ row }">
              <el-button link type="warning" @click="restoreBackup(row.name)">校验并恢复</el-button>
            </template>
          </el-table-column>
        </el-table>

        <h4 style="margin:10px 0 8px">后台任务记录 (清理 / 导出)</h4>
        <el-table :data="tasks" size="small" max-height="220">
          <el-table-column prop="task_type" label="任务类型" width="110" />
          <el-table-column prop="status" label="状态" width="100" />
          <el-table-column label="启动时间" width="175">
            <template #default="{ row }">{{ formatTime(row.started_at) }}</template>
          </el-table-column>
          <el-table-column label="结果明细">
            <template #default="{ row }">{{ JSON.stringify(row.result || {}) }}</template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane label="管理员密码与登录会话">
        <el-form :model="pwForm" label-width="120px" style="max-width:440px;margin-bottom:22px">
          <el-form-item label="当前密码"><el-input v-model="pwForm.old_password" type="password" show-password /></el-form-item>
          <el-form-item label="新密码"><el-input v-model="pwForm.new_password" type="password" show-password placeholder="至少8位，含字母和数字" /></el-form-item>
          <el-form-item>
            <el-button type="primary" @click="updatePassword">修改密码</el-button>
          </el-form-item>
        </el-form>

        <h4 style="margin:10px 0 8px">当前活跃登录会话</h4>
        <el-table :data="sessions" size="small">
          <el-table-column prop="id" label="会话摘要" width="160" />
          <el-table-column prop="ip_address" label="登录 IP" width="145" />
          <el-table-column prop="user_agent" label="浏览器 UA" show-overflow-tooltip />
          <el-table-column label="过期时间" width="170">
            <template #default="{ row }">{{ formatTime(row.expires_at) }}</template>
          </el-table-column>
          <el-table-column label="操作" width="110">
            <template #default="{ row }">
              <el-tag v-if="row.is_current" size="small" type="success">当前会话</el-tag>
              <el-button v-else link type="danger" @click="revokeSession(row.id)">强制下线</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane label="系统安全审计日志">
        <div class="soc-toolbar">
          <el-input v-model="auditKeyword" placeholder="搜索管理员 / 操作 / IP" clearable style="width:240px" />
          <el-button type="primary" @click="loadAudits">查询审计</el-button>
        </div>
        <el-table :data="audits" size="small">
          <el-table-column label="时间" width="165">
            <template #default="{ row }">{{ formatTime(row.created_at) }}</template>
          </el-table-column>
          <el-table-column prop="username" label="操作用户" width="120" />
          <el-table-column prop="action" label="动作" width="150" />
          <el-table-column prop="resource" label="目标资源" width="140" />
          <el-table-column prop="source_ip" label="来源 IP" width="135" />
          <el-table-column prop="status" label="结果" width="90" />
          <el-table-column prop="detail" label="审计详情" show-overflow-tooltip />
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api, notifyError } from '../api/client'
import { formatBytes, formatTime } from '../utils/format'

const loading = ref(false)
const sysStatus = ref<any>({})
const webHttpsEnabled = ref(false)
const probeOfflineAlert = ref(true)
const backups = ref<any[]>([])
const tasks = ref<any[]>([])
const sessions = ref<any[]>([])
const audits = ref<any[]>([])
const auditKeyword = ref('')

const settingsForm = reactive<Record<string, string>>({
  system_name: '',
  timezone: '',
  retention_event_days: '30',
  retention_alert_days: '90',
  retention_audit_days: '180',
  risk_half_life_hours: '24',
  score_multi_port_scan: '15',
  score_multi_service_scan: '25'
})

const pwForm = reactive({ old_password: '', new_password: '' })

async function loadAll() {
  loading.value = true
  try {
    const [st, cfg, bks, tks, sess] = await Promise.all([
      api.getSystemStatus(),
      api.getSettings(),
      api.listBackups(),
      api.listTasks(),
      api.listSessions()
    ])
    sysStatus.value = st
    webHttpsEnabled.value = Boolean(st.web_https_enabled)
    Object.assign(settingsForm, cfg.values || {})
    probeOfflineAlert.value = (cfg.values?.probe_offline_alert_enabled ?? 'true') !== 'false'
    backups.value = bks || []
    tasks.value = tks || []
    sessions.value = sess || []
    await loadAudits()
  } catch (e) {
    notifyError(e, '加载系统设置失败')
  } finally {
    loading.value = false
  }
}

async function loadAudits() {
  const res = await api.listAuditLogs({ page: 1, page_size: 50, keyword: auditKeyword.value })
  audits.value = res.items || []
}

async function onToggleHTTPS(val: any) {
  const enabled = Boolean(val)
  try {
    await api.toggleWebHTTPS(enabled)
    ElMessage.success(enabled ? '已开启 Web 强制 HTTPS！如浏览器提示自签名证书，点击继续前往即可' : '已切换回 HTTP/HTTPS 兼容模式')
    if (enabled && window.location.protocol === 'http:') {
      window.location.href = `https://${window.location.host}${window.location.pathname}${window.location.hash}`
    }
  } catch (e) {
    webHttpsEnabled.value = !enabled
    notifyError(e, '切换 HTTPS 状态失败')
  }
}

async function saveSettings() {
  try {
    await api.updateSettings({
      ...settingsForm,
      probe_offline_alert_enabled: probeOfflineAlert.value ? 'true' : 'false'
    })
    ElMessage.success('系统参数已保存生效')
    await loadAll()
  } catch (e) {
    notifyError(e, '保存设置失败')
  }
}

async function createNewBackup() {
  try {
    const bk = await api.createBackup()
    ElMessage.success(`备份已创建: ${bk.name}`)
    await loadAll()
  } catch (e) {
    notifyError(e, '创建备份失败')
  }
}

async function restoreBackup(name: string) {
  try {
    await ElMessageBox.confirm(`确认使用一致性备份 [${name}] 恢复业务数据吗？`, '恢复确认', { type: 'warning' })
    await api.restoreBackup(name)
    ElMessage.success('数据库恢复完成')
    await loadAll()
  } catch (e) {
    if (e !== 'cancel') notifyError(e, '恢复备份失败')
  }
}

async function triggerCleanup(target: string, beforeDays: number) {
  try {
    await api.runCleanup({ target, before_days: beforeDays })
    ElMessage.success('后台日志清理任务已启动')
    setTimeout(loadAll, 600)
  } catch (e) {
    notifyError(e, '启动清理任务失败')
  }
}

async function updatePassword() {
  if (!pwForm.old_password || !pwForm.new_password) {
    ElMessage.warning('请填写当前密码与新密码')
    return
  }
  try {
    await api.changePassword(pwForm)
    pwForm.old_password = ''
    pwForm.new_password = ''
    ElMessage.success('管理员密码已更新，其余会话已自动注销')
    await loadAll()
  } catch (e) {
    notifyError(e, '密码修改失败')
  }
}

async function revokeSession(id: string) {
  try {
    await api.revokeSession(id)
    ElMessage.success('会话已注销')
    await loadAll()
  } catch (e) {
    notifyError(e, '注销会话失败')
  }
}

onMounted(loadAll)
</script>
