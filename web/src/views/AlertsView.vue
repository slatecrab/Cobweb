<template>
  <div>
    <div class="soc-page-header">
      <h2 class="soc-page-title">{{ L('Security Alert Center', '安全告警中心 (全探针汇聚)') }}</h2>
      <div style="display:flex;gap:8px">
        <el-button size="small" type="success" plain :loading="exporting" @click="doExportCSV">{{ L('Export CSV', '导出 CSV 报表') }}</el-button>
        <el-button size="small" type="primary" plain @click="loadList">{{ L('Refresh', '刷新列表') }}</el-button>
      </div>
    </div>

    <div class="soc-card" style="margin-bottom:14px">
      <div class="soc-toolbar" style="margin-bottom:0">
        <el-select v-model="filters.probe_id" :placeholder="L('All Probes', '全部探针节点')" clearable style="width:190px">
          <el-option v-for="p in probes" :key="p.probe_id" :label="`${p.probe_name} (${p.ip_address})`" :value="p.probe_id" />
        </el-select>
        <el-select v-model="filters.status" :placeholder="L('Status', '处理状态')" clearable style="width:140px">
          <el-option :label="L('Unhandled', '未处理')" value="unhandled" />
          <el-option :label="L('Processing', '处理中')" value="processing" />
          <el-option :label="L('Resolved', '已处理')" value="resolved" />
          <el-option :label="L('Ignored', '已忽略')" value="ignored" />
        </el-select>
        <el-select v-model="filters.level" :placeholder="L('Severity', '告警等级')" clearable style="width:135px">
          <el-option v-for="lv in ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']" :key="lv" :label="lv" :value="lv" />
        </el-select>
        <el-input v-model="filters.source_ip" :placeholder="L('Source IP', '来源 IP')" clearable style="width:160px" />
        <el-input v-model="filters.keyword" :placeholder="L('Search title / rule / summary', '搜索告警标题 / 规则 / 摘要')" clearable style="width:230px" />
        <el-button type="primary" @click="onSearch">{{ L('Filter', '筛选') }}</el-button>
        <el-button @click="onReset">{{ L('Reset', '重置') }}</el-button>
      </div>
    </div>

    <div class="soc-card" v-loading="loading">
      <el-table :data="items" size="small" :empty-text="L('No matching alerts', '当前没有匹配的告警记录')">
        <el-table-column prop="id" label="ID" width="65" />
        <el-table-column :label="L('Last Seen', '最近发生时间')" width="155">
          <template #default="{ row }">{{ formatTime(row.last_seen) }}</template>
        </el-table-column>
        <el-table-column :label="L('Probe', '上报探针')" width="135" show-overflow-tooltip>
          <template #default="{ row }">
            <el-tag size="small" type="info" effect="plain">{{ row.probe_name || row.probe_id }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="L('Level', '等级')" width="85">
          <template #default="{ row }">
            <el-tag size="small" :type="levelTagType(row.alert_level)">{{ row.alert_level }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="title" :label="L('Alert Title', '告警标题')" min-width="175" show-overflow-tooltip />
        <el-table-column :label="L('Source IP', '来源 IP')" width="135">
          <template #default="{ row }">
            <a class="soc-link soc-mono" @click="router.push(`/ip-profiles/${encodeURIComponent(row.source_ip)}`)">{{ row.source_ip }}</a>
          </template>
        </el-table-column>
        <el-table-column :label="L('Ports', '关联端口')" width="140">
          <template #default="{ row }">{{ (row.ports || []).join(', ') || row.destination_port }}</template>
        </el-table-column>
        <el-table-column prop="event_count" :label="L('Events', '事件数')" width="80" />
        <el-table-column :label="L('Score', '风险分')" width="80">
          <template #default="{ row }">{{ Number(row.risk_score).toFixed(1) }}</template>
        </el-table-column>
        <el-table-column :label="L('Status', '状态')" width="100">
          <template #default="{ row }">
            <el-tag size="small" :type="row.alert_status === 'unhandled' ? 'danger' : row.alert_status === 'resolved' ? 'success' : 'warning'">
              {{ alertStatusLabel(row.alert_status) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="L('Action', '操作')" width="125" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" @click="openAlert(row.id)">{{ L('Triage', '详情与处置') }}</el-button>
          </template>
        </el-table-column>
      </el-table>

      <div style="display:flex;justify-content:flex-end;margin-top:14px">
        <el-pagination
          v-model:current-page="page"
          v-model:page-size="pageSize"
          :page-sizes="[20, 50, 100]"
          layout="total, sizes, prev, pager, next"
          :total="total"
          @current-change="loadList"
          @size-change="onSearch"
        />
      </div>
    </div>

    <el-drawer v-model="drawerVisible" :title="L('Alert Detail & Triage', '告警详情与安全处置')" size="760px" destroy-on-close>
      <div v-loading="detailLoading">
        <template v-if="detail && detail.alert">
          <el-descriptions :column="2" border size="small">
            <el-descriptions-item :label="L('Alert Title', '告警名称')" :span="2">
              <strong>{{ detail.alert.title }}</strong>
            </el-descriptions-item>
            <el-descriptions-item :label="L('Reporting Probe', '上报探针节点')" :span="2">
              {{ detail.alert.probe_name || detail.alert.probe_id }} ({{ detail.alert.probe_ip || '-' }})
            </el-descriptions-item>
            <el-descriptions-item :label="L('Severity', '告警等级')">
              <el-tag size="small" :type="levelTagType(detail.alert.alert_level)">{{ detail.alert.alert_level }}</el-tag>
            </el-descriptions-item>
            <el-descriptions-item :label="L('Status', '当前状态')">{{ alertStatusLabel(detail.alert.alert_status) }}</el-descriptions-item>
            <el-descriptions-item :label="L('Source IP', '来源 IP')">
              <a class="soc-link soc-mono" @click="router.push(`/ip-profiles/${encodeURIComponent(detail.alert.source_ip)}`)">{{ detail.alert.source_ip }}</a>
            </el-descriptions-item>
            <el-descriptions-item :label="L('Matched Rule', '命中规则')">{{ detail.alert.rule_name || '-' }}</el-descriptions-item>
            <el-descriptions-item :label="L('Ports', '关联端口')">{{ (detail.alert.ports || []).join(', ') || detail.alert.destination_port }}</el-descriptions-item>
            <el-descriptions-item :label="L('Services', '关联服务')">{{ (detail.alert.services || []).join(', ') || '-' }}</el-descriptions-item>
            <el-descriptions-item :label="L('Aggregated Events', '聚合事件数')">{{ detail.alert.event_count }}</el-descriptions-item>
            <el-descriptions-item :label="L('Risk Score', '当前风险评分')">{{ Number(detail.alert.risk_score).toFixed(2) }}</el-descriptions-item>
            <el-descriptions-item :label="L('Time Window', '时间范围')" :span="2">
              {{ formatTime(detail.alert.first_seen) }} ~ {{ formatTime(detail.alert.last_seen) }}
            </el-descriptions-item>
            <el-descriptions-item :label="L('Summary', '行为摘要')" :span="2">{{ detail.alert.summary }}</el-descriptions-item>
          </el-descriptions>

          <div class="soc-card" style="margin:14px 0">
            <h4 style="margin:0 0 10px">{{ L('Update Triage Status & Notes', '更新处置状态与备注') }}</h4>
            <div style="display:flex;gap:10px;margin-bottom:10px">
              <el-select v-model="handleForm.status" style="width:165px">
                <el-option :label="L('Unhandled', '未处理')" value="unhandled" />
                <el-option :label="L('Processing', '处理中')" value="processing" />
                <el-option :label="L('Resolved', '已处理')" value="resolved" />
                <el-option :label="L('Ignored', '已忽略')" value="ignored" />
              </el-select>
              <el-input v-model="handleForm.notes" :placeholder="L('Enter investigation conclusion or notes...', '填写研判结论或处置备注...')" />
              <el-button type="primary" :loading="savingHandle" @click="submitHandle">{{ L('Save', '保存处置') }}</el-button>
            </div>

            <div v-if="detail.alert.handle_history && detail.alert.handle_history.length" style="font-size:12px;color:#94a3b8">
              <div v-for="(h, idx) in detail.alert.handle_history" :key="idx">
                [{{ formatTime(h.handled_at) }}] {{ h.operator }} → <strong>{{ alertStatusLabel(h.status) }}</strong>: {{ h.note || '-' }}
              </div>
            </div>
          </div>

          <el-tabs>
            <el-tab-pane :label="`${L('Related Events', '关联原始日志')} (${(detail.related_events || []).length})`">
              <el-table :data="detail.related_events || []" size="small" max-height="280">
                <el-table-column :label="L('Time', '时间')" width="155">
                  <template #default="{ row }">{{ formatTime(row.timestamp) }}</template>
                </el-table-column>
                <el-table-column prop="probe_name" :label="L('Probe', '探针')" width="110" show-overflow-tooltip />
                <el-table-column prop="destination_port" :label="L('Port', '端口')" width="75" />
                <el-table-column prop="service_name" :label="L('Service', '服务')" width="95" />
                <el-table-column prop="request_summary" :label="L('Summary', '摘要')" show-overflow-tooltip />
                <el-table-column :label="L('Log', '日志')" width="75">
                  <template #default="{ row }">
                    <el-button link type="primary" @click="router.push({ path: '/events', query: { event_id: row.event_id } })">{{ L('Open', '跳转') }}</el-button>
                  </template>
                </el-table-column>
              </el-table>
            </el-tab-pane>

            <el-tab-pane :label="L('Attack Timeline', '关联攻击时间线')">
              <el-timeline style="margin-top:10px;padding-left:8px">
                <el-timeline-item
                  v-for="t in detail.timeline || []"
                  :key="t.id"
                  :timestamp="formatTime(t.occurred_at)"
                  placement="top"
                >
                  <el-tag size="small" :type="levelTagType(t.event_level)" style="margin-right:8px">{{ t.event_level }}</el-tag>
                  <span>{{ t.summary }}</span>
                </el-timeline-item>
              </el-timeline>
            </el-tab-pane>
          </el-tabs>
        </template>
      </div>
    </el-drawer>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { api, notifyError } from '../api/client'
import { L } from '../i18n'
import { alertStatusLabel, formatTime, levelTagType } from '../utils/format'

const route = useRoute()
const router = useRouter()
const loading = ref(false)
const exporting = ref(false)
const probes = ref<any[]>([])
const items = ref<any[]>([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(20)
const filters = reactive({
  probe_id: (route.query.probe_id as string) || '',
  status: '',
  level: '',
  source_ip: '',
  keyword: ''
})

const drawerVisible = ref(false)
const detailLoading = ref(false)
const savingHandle = ref(false)
const detail = ref<any>(null)
const handleForm = reactive({ id: 0, status: 'processing', notes: '' })

async function loadList() {
  loading.value = true
  try {
    const res = await api.listAlerts({ page: page.value, page_size: pageSize.value, ...filters })
    items.value = res.items || []
    total.value = res.total || 0
  } catch (e) {
    notifyError(e, L('Failed to load alerts', '加载告警列表失败'))
  } finally {
    loading.value = false
  }
}

function onSearch() {
  page.value = 1
  loadList()
}

function onReset() {
  filters.probe_id = ''
  filters.status = ''
  filters.level = ''
  filters.source_ip = ''
  filters.keyword = ''
  onSearch()
}

async function doExportCSV() {
  exporting.value = true
  try {
    const resp = await api.exportAlerts({ ...filters })
    const blob = new Blob([resp.data], { type: 'text/csv;charset=utf-8' })
    const link = document.createElement('a')
    link.href = URL.createObjectURL(blob)
    link.download = `cobweb-alerts.csv`
    link.click()
    URL.revokeObjectURL(link.href)
  } catch (e) {
    notifyError(e, L('Failed to export alerts CSV', '导出告警 CSV 失败'))
  } finally {
    exporting.value = false
  }
}

async function openAlert(id: number) {
  drawerVisible.value = true
  detailLoading.value = true
  try {
    const res = await api.getAlertDetail(id)
    detail.value = res
    handleForm.id = id
    handleForm.status = res.alert.alert_status
    handleForm.notes = res.alert.notes || ''
  } catch (e) {
    notifyError(e, L('Failed to load alert detail', '加载告警详情失败'))
  } finally {
    detailLoading.value = false
  }
}

async function submitHandle() {
  savingHandle.value = true
  try {
    await api.updateAlert(handleForm.id, { status: handleForm.status, notes: handleForm.notes })
    ElMessage.success(L('Alert triage saved', '告警状态已更新'))
    await openAlert(handleForm.id)
    await loadList()
  } catch (e) {
    notifyError(e, L('Failed to save triage', '保存告警处置失败'))
  } finally {
    savingHandle.value = false
  }
}

onMounted(async () => {
  try {
    const pRes = await api.listProbes()
    probes.value = pRes.items || []
  } catch {
    // ignore
  }
  loadList()
  if (route.query.id) {
    const id = Number(route.query.id)
    if (id > 0) openAlert(id)
  }
})
</script>
