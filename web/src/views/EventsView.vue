<template>
  <div>
    <div class="soc-page-header">
      <h2 class="soc-page-title">{{ L('Security Event Logs & Multi-Probe Analytics', '安全事件日志查询与多探针聚合分析') }}</h2>
      <div style="display:flex;gap:8px">
        <el-button size="small" type="success" plain :loading="exporting" @click="doExport('csv')">{{ L('Export CSV', '导出 CSV') }}</el-button>
        <el-button size="small" type="primary" plain :loading="exporting" @click="doExport('json')">{{ L('Export JSON', '导出 JSON') }}</el-button>
      </div>
    </div>

    <div class="soc-card" style="margin-bottom:14px">
      <div class="soc-toolbar">
        <el-select v-model="filters.probe_id" :placeholder="L('All Probes', '全部探针节点')" clearable style="width:185px">
          <el-option v-for="p in probes" :key="p.probe_id" :label="`${p.probe_name} (${p.ip_address})`" :value="p.probe_id" />
        </el-select>
        <el-input v-model="filters.source_ip" :placeholder="L('Source IP', '来源 IP')" clearable style="width:150px" />
        <el-input v-model="filters.port" :placeholder="L('Port', '目标端口')" clearable style="width:105px" />
        <el-input v-model="filters.service" :placeholder="L('Service', '服务名称')" clearable style="width:130px" />
        <el-select v-model="filters.event_type" :placeholder="L('Event Type', '事件类型')" clearable style="width:165px">
          <el-option v-for="t in eventTypes" :key="t" :label="t" :value="t" />
        </el-select>
        <el-select v-model="filters.event_level" :placeholder="L('Severity', '事件等级')" clearable style="width:125px">
          <el-option v-for="lv in ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']" :key="lv" :label="lv" :value="lv" />
        </el-select>
        <el-input v-model="filters.keyword" :placeholder="L('URI / UA / Rule / Keyword', 'URI / UA / 规则 / 关键词')" clearable style="width:195px" />
        <el-date-picker
          v-model="timeRange"
          type="datetimerange"
          :range-separator="L('to', '至')"
          :start-placeholder="L('Start Time', '开始时间')"
          :end-placeholder="L('End Time', '结束时间')"
          style="width:330px"
        />
        <el-button type="primary" @click="onSearch">{{ L('Search', '筛选查询') }}</el-button>
        <el-button @click="onReset">{{ L('Reset', '重置') }}</el-button>
      </div>

      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;flex-wrap:wrap;gap:6px">
        <span style="font-size:13px;color:#94a3b8">{{ L('Multi-Dimensional Log Aggregation', '多维日志聚合分析视图') }}</span>
        <el-radio-group v-model="aggGroupBy" size="small" @change="loadAggregation">
          <el-radio-button value="probe">{{ L('By Probe', '按探针节点') }}</el-radio-button>
          <el-radio-button value="ip">{{ L('By Source IP', '按来源 IP') }}</el-radio-button>
          <el-radio-button value="port">{{ L('By Port', '按端口') }}</el-radio-button>
          <el-radio-button value="service">{{ L('By Service', '按服务') }}</el-radio-button>
          <el-radio-button value="event_type">{{ L('By Type', '按事件类型') }}</el-radio-button>
          <el-radio-button value="event_level">{{ L('By Level', '按等级') }}</el-radio-button>
          <el-radio-button value="rule">{{ L('By Rule', '按命中规则') }}</el-radio-button>
          <el-radio-button value="time">{{ L('Hourly Trend', '按小时趋势') }}</el-radio-button>
        </el-radio-group>
      </div>
      <div ref="aggChartEl" style="width:100%;height:190px" />
    </div>

    <div class="soc-card" v-loading="loading">
      <el-table :data="items" size="small" :empty-text="L('No matching security events found', '暂无符合条件的安全事件日志')">
        <el-table-column :label="L('Time', '时间')" width="158">
          <template #default="{ row }">{{ formatTime(row.timestamp) }}</template>
        </el-table-column>
        <el-table-column :label="L('Probe', '所属探针')" width="135" show-overflow-tooltip>
          <template #default="{ row }">
            <el-tag size="small" type="info" effect="plain">{{ row.probe_name || row.probe_id }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="L('Level', '等级')" width="82">
          <template #default="{ row }">
            <el-tag size="small" :type="levelTagType(row.event_level)">{{ row.event_level }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="event_type" :label="L('Event Type', '事件类型')" width="145" show-overflow-tooltip />
        <el-table-column :label="L('Source IP', '来源 IP')" width="140">
          <template #default="{ row }">
            <a class="soc-link soc-mono" @click="router.push(`/ip-profiles/${encodeURIComponent(row.source_ip)}`)">{{ row.source_ip }}</a>
          </template>
        </el-table-column>
        <el-table-column prop="destination_port" :label="L('Port', '目标端口')" width="85" />
        <el-table-column prop="service_name" :label="L('Service', '服务')" width="100" />
        <el-table-column prop="request_summary" :label="L('Request & Behavior Summary', '请求与行为摘要')" min-width="210" show-overflow-tooltip />
        <el-table-column prop="detection_rule" :label="L('Matched Rule', '命中规则')" width="135" show-overflow-tooltip />
        <el-table-column :label="L('Action', '操作')" width="75" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" @click="openDetail(row.event_id)">{{ L('Detail', '详情') }}</el-button>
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

    <EventDetailDrawer v-model="drawerVisible" :event-id="selectedEventId" />
  </div>
</template>

<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import * as echarts from 'echarts'
import { api, notifyError } from '../api/client'
import { L } from '../i18n'
import { formatTime, levelTagType } from '../utils/format'
import EventDetailDrawer from '../components/EventDetailDrawer.vue'

const route = useRoute()
const router = useRouter()
const loading = ref(false)
const exporting = ref(false)
const probes = ref<any[]>([])
const items = ref<any[]>([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(20)
const timeRange = ref<[Date, Date] | null>(null)
const aggGroupBy = ref('probe')

const drawerVisible = ref(false)
const selectedEventId = ref('')
const aggChartEl = ref<HTMLElement | null>(null)
let aggChart: echarts.ECharts | null = null

const eventTypes = [
  'TCP Connection', 'Service Probe', 'HTTP Request', 'SSH Probe', 'FTP Probe',
  'SMB Probe', 'RDP Probe', 'Redis Probe', 'MSSQL Probe', 'MySQL Probe',
  'PostgreSQL Probe', 'Oracle Probe', 'Nacos Probe',
  'Multi-Port Scan', 'High Frequency Access', 'Web Path Scan', 'Protocol Anomaly',
  'Suspicious Behavior', 'Suspicious Attack', 'Custom Rule Match'
]

const filters = reactive({
  probe_id: (route.query.probe_id as string) || '',
  source_ip: (route.query.source_ip as string) || '',
  port: (route.query.port as string) || '',
  service: '',
  event_type: '',
  event_level: '',
  tag: '',
  keyword: ''
})

function buildQueryParams() {
  const params: Record<string, any> = {
    page: page.value,
    page_size: pageSize.value,
    ...filters
  }
  if (timeRange.value && timeRange.value.length === 2) {
    params.start_time = timeRange.value[0].toISOString()
    params.end_time = timeRange.value[1].toISOString()
  }
  return params
}

async function loadList() {
  loading.value = true
  try {
    const res = await api.listEvents(buildQueryParams())
    items.value = res.items || []
    total.value = res.total || 0
  } catch (e) {
    notifyError(e, L('Failed to query events', '查询事件日志失败'))
  } finally {
    loading.value = false
  }
}

async function loadAggregation() {
  try {
    const res = await api.aggregateEvents({ ...buildQueryParams(), group_by: aggGroupBy.value, limit: 15 })
    await nextTick()
    if (!aggChartEl.value) return
    if (!aggChart) aggChart = echarts.init(aggChartEl.value)
    const buckets = res.buckets || []
    aggChart.setOption({
      tooltip: { trigger: 'axis' },
      grid: { left: 48, right: 20, top: 18, bottom: 28 },
      xAxis: { type: 'category', data: buckets.map((b: any) => b.label || b.key || '-'), axisLabel: { color: '#94a3b8' } },
      yAxis: { type: 'value', axisLabel: { color: '#94a3b8' }, splitLine: { lineStyle: { color: '#1e293b' } } },
      series: [{ type: aggGroupBy.value === 'time' ? 'line' : 'bar', data: buckets.map((b: any) => b.count), itemStyle: { color: '#38bdf8' } }]
    })
  } catch (e) {
    notifyError(e, L('Failed to load aggregation chart', '加载聚合图表失败'))
  }
}

function onSearch() {
  page.value = 1
  loadList()
  loadAggregation()
}

function onReset() {
  filters.probe_id = ''
  filters.source_ip = ''
  filters.port = ''
  filters.service = ''
  filters.event_type = ''
  filters.event_level = ''
  filters.tag = ''
  filters.keyword = ''
  timeRange.value = null
  onSearch()
}

async function doExport(format: 'csv' | 'json') {
  exporting.value = true
  try {
    const resp = await api.exportEvents({ ...buildQueryParams(), format })
    const blob = new Blob([resp.data], { type: format === 'csv' ? 'text/csv;charset=utf-8' : 'application/json' })
    const link = document.createElement('a')
    link.href = URL.createObjectURL(blob)
    link.download = `cobweb-events.${format}`
    link.click()
    URL.revokeObjectURL(link.href)
  } catch (e) {
    notifyError(e, L('Failed to export events', '导出日志失败'))
  } finally {
    exporting.value = false
  }
}

function openDetail(id: string) {
  selectedEventId.value = id
  drawerVisible.value = true
}

onMounted(async () => {
  try {
    const pRes = await api.listProbes()
    probes.value = pRes.items || []
  } catch {
    // ignore
  }
  loadList()
  loadAggregation()
  if (route.query.event_id) {
    openDetail(String(route.query.event_id))
  }
})
onBeforeUnmount(() => {
  if (aggChart) aggChart.dispose()
})
</script>
