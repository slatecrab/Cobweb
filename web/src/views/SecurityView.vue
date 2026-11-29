<template>
  <div v-loading="loading">
    <div class="soc-page-header">
      <h2 class="soc-page-title">部署环境与系统安全检查</h2>
      <div style="display:flex;gap:8px">
        <el-button type="primary" :loading="running" @click="runCheck">立即执行安全自检</el-button>
        <el-button @click="loadChecks">刷新结果</el-button>
      </div>
    </div>

    <div class="soc-stat-grid">
      <div class="soc-stat-item">
        <span class="soc-stat-label">安全通过项</span>
        <span class="soc-stat-value" style="color:#22c55e">{{ summary.safe || 0 }}</span>
      </div>
      <div class="soc-stat-item">
        <span class="soc-stat-label">注意提醒项</span>
        <span class="soc-stat-value" style="color:#eab308">{{ summary.warning || 0 }}</span>
      </div>
      <div class="soc-stat-item">
        <span class="soc-stat-label">高危风险项</span>
        <span class="soc-stat-value" style="color:#ef4444">{{ summary.risk || 0 }}</span>
      </div>
      <div class="soc-stat-item">
        <span class="soc-stat-label">无法检测项</span>
        <span class="soc-stat-value" style="color:#94a3b8">{{ summary.unknown || 0 }}</span>
      </div>
    </div>

    <div class="soc-card" style="margin-bottom:14px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
        <h4 style="margin:0">安全检查清单 (最近检查: {{ formatTime(checkedAt) }})</h4>
        <el-radio-group v-model="statusFilter" size="small">
          <el-radio-button value="">全部</el-radio-button>
          <el-radio-button value="risk">仅风险项</el-radio-button>
          <el-radio-button value="warning">仅注意项</el-radio-button>
          <el-radio-button value="safe">安全项</el-radio-button>
        </el-radio-group>
      </div>

      <el-table :data="filteredItems" size="small" empty-text="尚未生成安全检查结果">
        <el-table-column prop="check_name" label="检查项目" width="210" />
        <el-table-column label="检查结果" width="110">
          <template #default="{ row }">
            <el-tag size="small" :type="statusTag(row.status)">{{ statusLabel(row.status) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="description" label="当前状态描述" min-width="220" />
        <el-table-column prop="risk_detail" label="风险说明" min-width="210" />
        <el-table-column prop="suggestion" label="安全加固建议" min-width="240" />
      </el-table>
    </div>

    <div class="soc-card">
      <h4 style="margin:0 0 10px">历史安全巡检批次</h4>
      <el-table :data="history" size="small">
        <el-table-column prop="batch_id" label="批次 ID" width="290" />
        <el-table-column label="检查时间" width="175">
          <template #default="{ row }">{{ formatTime(row.checked_at) }}</template>
        </el-table-column>
        <el-table-column prop="safe" label="安全" width="90" />
        <el-table-column prop="warning" label="注意" width="90" />
        <el-table-column prop="risk" label="风险" width="90" />
        <el-table-column prop="unknown" label="无法检测" />
      </el-table>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api, notifyError } from '../api/client'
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
    case 'safe': return '安全'
    case 'warning': return '注意'
    case 'risk': return '风险'
    default: return '无法检测'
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
    notifyError(e, '加载安全检查报告失败')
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
    ElMessage.success('系统安全检查已完成')
  } catch (e) {
    notifyError(e, '执行安全检查失败')
  } finally {
    running.value = false
  }
}

onMounted(loadChecks)
</script>
