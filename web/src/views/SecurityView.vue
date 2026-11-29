<template>
  <div v-loading="loading">
    <div class="soc-page-header">
      <h2 class="soc-page-title">{{ L('Deployment Environment & Security Baseline Audit', '部署环境与系统安全检查') }}</h2>
      <div style="display:flex;gap:8px">
        <el-button type="primary" :loading="running" @click="runCheck">{{ L('Run Security Audit Now', '立即执行安全自检') }}</el-button>
        <el-button @click="loadChecks">{{ L('Refresh', '刷新结果') }}</el-button>
      </div>
    </div>

    <div class="soc-stat-grid">
      <div class="soc-stat-item">
        <span class="soc-stat-label">{{ L('Passed Checks', '安全通过项') }}</span>
        <span class="soc-stat-value" style="color:#22c55e">{{ summary.safe || 0 }}</span>
      </div>
      <div class="soc-stat-item">
        <span class="soc-stat-label">{{ L('Warnings', '注意提醒项') }}</span>
        <span class="soc-stat-value" style="color:#eab308">{{ summary.warning || 0 }}</span>
      </div>
      <div class="soc-stat-item">
        <span class="soc-stat-label">{{ L('High Risks', '高危风险项') }}</span>
        <span class="soc-stat-value" style="color:#ef4444">{{ summary.risk || 0 }}</span>
      </div>
      <div class="soc-stat-item">
        <span class="soc-stat-label">{{ L('Unknown', '无法检测项') }}</span>
        <span class="soc-stat-value" style="color:#94a3b8">{{ summary.unknown || 0 }}</span>
      </div>
    </div>

    <div class="soc-card" style="margin-bottom:14px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
        <h4 style="margin:0">{{ L('Security Checklist', '安全检查清单') }} ({{ L('Last Checked', '最近检查') }}: {{ formatTime(checkedAt) }})</h4>
        <el-radio-group v-model="statusFilter" size="small">
          <el-radio-button value="">{{ L('All', '全部') }}</el-radio-button>
          <el-radio-button value="risk">{{ L('Risks Only', '仅风险项') }}</el-radio-button>
          <el-radio-button value="warning">{{ L('Warnings', '仅注意项') }}</el-radio-button>
          <el-radio-button value="safe">{{ L('Passed', '安全项') }}</el-radio-button>
        </el-radio-group>
      </div>

      <el-table :data="filteredItems" size="small" :empty-text="L('No security audit report generated yet', '尚未生成安全检查结果')">
        <el-table-column prop="check_name" :label="L('Check Item', '检查项目')" width="210" />
        <el-table-column :label="L('Result', '检查结果')" width="115">
          <template #default="{ row }">
            <el-tag size="small" :type="statusTag(row.status)">{{ statusLabel(row.status) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="description" :label="L('Current State', '当前状态描述')" min-width="220" />
        <el-table-column prop="risk_detail" :label="L('Risk Detail', '风险说明')" min-width="210" />
        <el-table-column prop="suggestion" :label="L('Hardening Suggestion', '安全加固建议')" min-width="240" />
      </el-table>
    </div>

    <div class="soc-card">
      <h4 style="margin:0 0 10px">{{ L('Audit Batch History', '历史安全巡检批次') }}</h4>
      <el-table :data="history" size="small">
        <el-table-column prop="batch_id" :label="L('Batch ID', '批次 ID')" width="290" />
        <el-table-column :label="L('Checked At', '检查时间')" width="175">
          <template #default="{ row }">{{ formatTime(row.checked_at) }}</template>
        </el-table-column>
        <el-table-column prop="safe" :label="L('Passed', '安全')" width="95" />
        <el-table-column prop="warning" :label="L('Warning', '注意')" width="95" />
        <el-table-column prop="risk" :label="L('Risk', '风险')" width="95" />
        <el-table-column prop="unknown" :label="L('Unknown', '无法检测')" />
      </el-table>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api, notifyError } from '../api/client'
import { L } from '../i18n'
import { formatTime } from '../utils/format'

const loading = ref(false)
const running = ref(false)
const items = ref<any[]>([])
const summary = ref<any>({})
const checkedAt = ref('')
const history = ref<any[]>([])
const statusFilter = ref('')

function statusLabel(st: string) {
  switch (st) {
    case 'safe': return L('Passed', '安全')
    case 'warning': return L('Warning', '注意')
    case 'risk': return L('Risk', '风险')
    default: return L('Unknown', '无法检测')
  }
}

function statusTag(st: string) {
  switch (st) {
    case 'safe': return 'success'
    case 'warning': return 'warning'
    case 'risk': return 'danger'
    default: return 'info'
  }
}

const filteredItems = computed(() => {
  if (!statusFilter.value) return items.value
  return items.value.filter((x) => x.status === statusFilter.value)
})

async function loadChecks() {
  loading.value = true
  try {
    const [res, hist] = await Promise.all([api.getSecurityChecks(), api.getSecurityHistory()])
    items.value = res.items || []
    summary.value = res.summary || {}
    checkedAt.value = res.checked_at || ''
    history.value = hist || []
  } catch (e) {
    notifyError(e, L('Failed to load security audit report', '加载安全检查报告失败'))
  } finally {
    loading.value = false
  }
}

async function runCheck() {
  running.value = true
  try {
    const res = await api.runSecurityChecks()
    items.value = res.items || []
    summary.value = res.summary || {}
    checkedAt.value = res.checked_at || ''
    history.value = await api.getSecurityHistory()
    ElMessage.success(L('Security baseline audit completed', '系统安全检查已完成'))
  } catch (e) {
    notifyError(e, L('Security audit failed', '执行安全检查失败'))
  } finally {
    running.value = false
  }
}

onMounted(loadChecks)
</script>
