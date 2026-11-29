<template>
  <div v-loading="loading">
    <div class="soc-page-header">
      <h2 class="soc-page-title">{{ L('Security Posture Dashboard', '全网蜜罐安全态势看板 (Dashboard)') }}</h2>
      <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
        <el-select v-model="selectedProbe" :placeholder="L('All Probes (Aggregated)', '全部探针节点汇总')" clearable size="small" style="width:230px" @change="loadAll">
          <el-option :label="L('All Probes (Aggregated)', '全部探针节点汇总')" value="" />
          <el-option
            v-for="p in probesList"
            :key="p.probe_id"
            :label="`${p.probe_name} (${p.ip_address})`"
            :value="p.probe_id"
          />
        </el-select>
        <el-radio-group v-model="trendHours" size="small" @change="loadTrends">
          <el-radio-button :value="24">{{ L('24 Hours', '近 24 小时') }}</el-radio-button>
          <el-radio-button :value="168">{{ L('7 Days', '近 7 天') }}</el-radio-button>
          <el-radio-button :value="720">{{ L('30 Days', '近 30 天') }}</el-radio-button>
        </el-radio-group>
        <el-button size="small" type="primary" plain @click="loadAll">{{ L('Refresh', '刷新看板') }}</el-button>
      </div>
    </div>

    <el-alert v-if="errorMsg" :title="errorMsg" type="error" show-icon style="margin-bottom:14px" />

    <div class="soc-stat-grid">
      <div class="soc-stat-item" style="cursor:pointer" @click="router.push('/probes')">
        <span class="soc-stat-label">{{ L(`Online / Total Probes (Port ${overview.probe_hub_port || 50006})`, `在线探针 / 总探针 (端口 ${overview.probe_hub_port || 50006})`) }}</span>
        <span class="soc-stat-value" style="color:#22c55e">{{ overview.online_probes || 0 }} / {{ overview.total_probes || 0 }}</span>
      </div>
      <div class="soc-stat-item">
        <span class="soc-stat-label">{{ L('Running / Total Listeners', '运行监听器 / 总数') }}</span>
        <span class="soc-stat-value" style="color:#38bdf8">{{ overview.running_listeners || 0 }} / {{ overview.total_listeners || 0 }}</span>
      </div>
      <div class="soc-stat-item">
        <span class="soc-stat-label">{{ L('Events Today / Total', '今日捕获事件 / 累计') }}</span>
        <span class="soc-stat-value">{{ overview.today_events || 0 }} <small style="font-size:13px;color:#94a3b8">/ {{ overview.total_events || 0 }}</small></span>
      </div>
      <div class="soc-stat-item">
        <span class="soc-stat-label">{{ L('Alerts Today / Total', '今日告警 / 累计') }}</span>
        <span class="soc-stat-value" style="color:#f59e0b">{{ overview.today_alerts || 0 }} <small style="font-size:13px;color:#94a3b8">/ {{ overview.total_alerts || 0 }}</small></span>
      </div>
      <div class="soc-stat-item">
        <span class="soc-stat-label">{{ L('Pending High/Critical Alerts', '待处置高危告警') }}</span>
        <span class="soc-stat-value" style="color:#ef4444">{{ overview.high_alerts || 0 }}</span>
      </div>
      <div class="soc-stat-item">
        <span class="soc-stat-label">{{ L('24h Active IPs / High-Risk IPs', '24h 活跃源 IP / 高风险 IP') }}</span>
        <span class="soc-stat-value" style="color:#fb7185">
          {{ overview.active_ips || 0 }}
          <small style="font-size:13px;color:#94a3b8">/ {{ overview.high_risk_ips || 0 }} {{ L('High', '高危') }}</small>
        </span>
      </div>
    </div>

    <el-row :gutter="14" style="margin-bottom:14px">
      <el-col :xs="24" :lg="14">
        <div class="soc-card">
          <h4 style="margin:0 0 10px">{{ L('Event & Alert Hourly Trend', '事件与告警时间趋势 (预聚合秒级响应)') }}</h4>
          <div ref="trendChartEl" style="width:100%;height:260px" />
        </div>
      </el-col>
      <el-col :xs="24" :lg="10">
        <div class="soc-card">
          <h4 style="margin:0 0 10px">{{ L('Attack Event Type Distribution', '攻击事件类型分布') }}</h4>
          <div ref="typeChartEl" style="width:100%;height:260px" />
        </div>
      </el-col>
    </el-row>

    <el-row :gutter="14" style="margin-bottom:14px">
      <el-col :xs="24" :md="8">
        <div class="soc-card">
          <h4 style="margin:0 0 10px">{{ L('Top Targeted Ports', 'TOP 被探测端口') }}</h4>
          <div ref="portChartEl" style="width:100%;height:230px" />
        </div>
      </el-col>
      <el-col :xs="24" :md="8">
        <div class="soc-card">
          <h4 style="margin:0 0 10px">{{ L('Top Targeted Services', 'TOP 被探测服务') }}</h4>
          <div ref="svcChartEl" style="width:100%;height:230px" />
        </div>
      </el-col>
      <el-col :xs="24" :md="8">
        <div class="soc-card">
          <h4 style="margin:0 0 10px">{{ L('Top Source IPs by Volume', 'TOP 来源 IP 事件量') }}</h4>
          <el-table :data="topIPs" size="small" max-height="230">
            <el-table-column :label="L('Source IP', '来源 IP')">
              <template #default="{ row }">
                <a class="soc-link soc-mono" @click="router.push(`/ip-profiles/${encodeURIComponent(row.key)}`)">{{ row.key }}</a>
              </template>
            </el-table-column>
            <el-table-column prop="count" :label="L('Events', '事件数')" width="90" />
          </el-table>
        </div>
      </el-col>
    </el-row>

    <el-row :gutter="14" style="margin-bottom:14px">
      <el-col :xs="24" :lg="12">
        <div class="soc-card">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
            <h4 style="margin:0">{{ L('Dynamic IP Risk Leaderboard', 'IP 动态风险排行榜') }}</h4>
            <el-button link type="primary" @click="router.push('/ip-profiles')">{{ L('All Profiles', '全部画像') }}</el-button>
          </div>
          <el-table :data="riskRanking" size="small" max-height="260">
            <el-table-column :label="L('Source IP', '来源 IP')" min-width="130">
              <template #default="{ row }">
                <a class="soc-link soc-mono" @click="router.push(`/ip-profiles/${encodeURIComponent(row.source_ip)}`)">{{ row.source_ip }}</a>
              </template>
            </el-table-column>
            <el-table-column :label="L('Risk Score', '风险分值')" width="125">
              <template #default="{ row }">
                <a class="soc-link" :style="{ color: riskColor(row.risk_level), fontWeight: 700 }" @click="openScore(row.source_ip)">
                  {{ Number(row.current_risk_score).toFixed(1) }} ({{ row.risk_level }})
                </a>
              </template>
            </el-table-column>
            <el-table-column :label="L('Probes Hit', '命中探针数')" width="100">
              <template #default="{ row }">{{ (row.probe_ids || []).length }}</template>
            </el-table-column>
            <el-table-column prop="total_events" :label="L('Events', '事件数')" width="80" />
          </el-table>
        </div>
      </el-col>

      <el-col :xs="24" :lg="12">
        <div class="soc-card">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
            <h4 style="margin:0">{{ L('Connected Probe Nodes', '接入探针节点实时态势') }}</h4>
            <el-button link type="primary" @click="router.push('/probes')">{{ L('Manage Probes', '进入探针看板') }}</el-button>
          </div>
          <el-table :data="probesList" size="small" max-height="260" :empty-text="L('Waiting for probes to connect via port 50006...', '等待探针通过 50006 端口接入...')">
            <el-table-column prop="probe_name" :label="L('Probe Node', '探针节点')" min-width="135" show-overflow-tooltip />
            <el-table-column prop="ip_address" :label="L('Node IP', '节点 IP')" width="125" />
            <el-table-column :label="L('Status', '状态')" width="85">
              <template #default="{ row }">
                <el-tag size="small" :type="row.status === 'online' ? 'success' : 'danger'">
                  {{ row.status === 'online' ? L('Online', '在线') : L('Offline', '离线') }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="L('Listeners', '端口监听')" width="90">
              <template #default="{ row }">{{ row.running_listeners }}/{{ row.total_listeners }}</template>
            </el-table-column>
            <el-table-column prop="server_events" :label="L('Events', '累计事件')" width="85" />
          </el-table>
        </div>
      </el-col>
    </el-row>

    <el-row :gutter="14">
      <el-col :xs="24" :lg="12">
        <div class="soc-card">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
            <h4 style="margin:0">{{ L('Recent Captured Events', '最近捕获事件') }}</h4>
            <el-button link type="primary" @click="router.push({ path: '/events', query: selectedProbe ? { probe_id: selectedProbe } : {} })">
              {{ L('View All', '查看全部') }}
            </el-button>
          </div>
          <el-table :data="overview.recent_events || []" size="small">
            <el-table-column :label="L('Time', '时间')" width="150">
              <template #default="{ row }">{{ formatTime(row.timestamp) }}</template>
            </el-table-column>
            <el-table-column prop="probe_name" :label="L('Probe', '探针')" width="110" show-overflow-tooltip />
            <el-table-column :label="L('Source IP', '来源 IP')" width="125">
              <template #default="{ row }">
                <a class="soc-link soc-mono" @click="openEvent(row.event_id)">{{ row.source_ip }}</a>
              </template>
            </el-table-column>
            <el-table-column prop="destination_port" :label="L('Port', '端口')" width="65" />
            <el-table-column prop="request_summary" :label="L('Summary', '行为摘要')" show-overflow-tooltip />
          </el-table>
        </div>
      </el-col>

      <el-col :xs="24" :lg="12">
        <div class="soc-card">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
            <h4 style="margin:0">{{ L('Recent Security Alerts', '最近安全告警') }}</h4>
            <el-button link type="primary" @click="router.push({ path: '/alerts', query: selectedProbe ? { probe_id: selectedProbe } : {} })">
              {{ L('Alert Center', '进入告警中心') }}
            </el-button>
          </div>
          <el-table :data="overview.recent_alerts || []" size="small">
            <el-table-column :label="L('Time', '时间')" width="150">
              <template #default="{ row }">{{ formatTime(row.last_seen) }}</template>
            </el-table-column>
            <el-table-column prop="probe_name" :label="L('Probe', '探针')" width="110" show-overflow-tooltip />
            <el-table-column :label="L('Level', '等级')" width="80">
              <template #default="{ row }">
                <el-tag size="small" :type="levelTagType(row.alert_level)">{{ row.alert_level }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="source_ip" :label="L('Source IP', '来源 IP')" width="120" />
            <el-table-column prop="title" :label="L('Alert Title', '告警标题')" show-overflow-tooltip />
          </el-table>
        </div>
      </el-col>
    </el-row>

    <EventDetailDrawer v-model="eventDrawerVisible" :event-id="selectedEventId" />
    <ScoreDetailDialog v-model="scoreDialogVisible" :ip="selectedScoreIp" />
  </div>
</template>

<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import * as echarts from 'echarts'
import { api } from '../api/client'
import { L, locale } from '../i18n'
import { formatTime, levelTagType, riskColor } from '../utils/format'
import EventDetailDrawer from '../components/EventDetailDrawer.vue'
import ScoreDetailDialog from '../components/ScoreDetailDialog.vue'

const router = useRouter()
const loading = ref(false)
const errorMsg = ref('')
const trendHours = ref(24)
const selectedProbe = ref('')

const overview = ref<any>({})
const probesList = ref<any[]>([])
const trends = ref<any[]>([])
const topIPs = ref<any[]>([])
const topPorts = ref<any[]>([])
const topServices = ref<any[]>([])
const riskRanking = ref<any[]>([])

const eventDrawerVisible = ref(false)
const selectedEventId = ref('')
const scoreDialogVisible = ref(false)
const selectedScoreIp = ref('')

const trendChartEl = ref<HTMLElement | null>(null)
const typeChartEl = ref<HTMLElement | null>(null)
const portChartEl = ref<HTMLElement | null>(null)
const svcChartEl = ref<HTMLElement | null>(null)
let charts: echarts.ECharts[] = []

watch(locale, () => renderCharts())

async function loadTrends() {
  trends.value = await api.dashboardTrends(trendHours.value, selectedProbe.value)
  renderCharts()
}

async function loadAll() {
  loading.value = true
  errorMsg.value = ''
  try {
    const pid = selectedProbe.value
    const [ov, tr, ips, ports, svcs, rk] = await Promise.all([
      api.dashboardOverview(pid),
      api.dashboardTrends(trendHours.value, pid),
      api.dashboardTopIPs(8, pid),
      api.dashboardTopPorts(8, pid),
      api.dashboardTopServices(8, pid),
      api.dashboardRiskRanking(8, pid)
    ])
    overview.value = ov
    probesList.value = ov.probes || []
    trends.value = tr
    topIPs.value = ips
    topPorts.value = ports
    topServices.value = svcs
    riskRanking.value = rk
    await nextTick()
    renderCharts()
  } catch (e: any) {
    errorMsg.value = e.message || L('Failed to load dashboard metrics', '加载态势数据失败')
  } finally {
    loading.value = false
  }
}

function initOrGet(el: HTMLElement | null): echarts.ECharts | null {
  if (!el) return null
  const existing = echarts.getInstanceByDom(el)
  if (existing) return existing
  const inst = echarts.init(el)
  charts.push(inst)
  return inst
}

function renderCharts() {
  const tc = initOrGet(trendChartEl.value)
  if (tc) {
    const evLabel = L('Events', '探测事件')
    const alLabel = L('Alerts', '安全告警')
    tc.setOption({
      tooltip: { trigger: 'axis' },
      legend: { data: [evLabel, alLabel], textStyle: { color: '#cbd5e1' } },
      grid: { left: 42, right: 18, top: 32, bottom: 28 },
      xAxis: { type: 'category', data: trends.value.map((x) => x.time), axisLabel: { color: '#94a3b8' } },
      yAxis: { type: 'value', axisLabel: { color: '#94a3b8' }, splitLine: { lineStyle: { color: '#1e293b' } } },
      series: [
        { name: evLabel, type: 'line', smooth: true, data: trends.value.map((x) => x.events), itemStyle: { color: '#38bdf8' }, areaStyle: { opacity: 0.15 } },
        { name: alLabel, type: 'line', smooth: true, data: trends.value.map((x) => x.alerts), itemStyle: { color: '#ef4444' } }
      ]
    })
  }

  const ec = initOrGet(typeChartEl.value)
  if (ec) {
    const stats = overview.value.event_type_stats || []
    ec.setOption({
      tooltip: { trigger: 'item' },
      series: [
        {
          type: 'pie',
          radius: ['40%', '70%'],
          label: { color: '#cbd5e1' },
          data: stats.length ? stats.map((s: any) => ({ name: s.key, value: s.count })) : [{ name: L('No Events', '暂无事件'), value: 0 }]
        }
      ]
    })
  }

  const pc = initOrGet(portChartEl.value)
  if (pc) {
    pc.setOption({
      tooltip: { trigger: 'axis' },
      grid: { left: 48, right: 16, top: 16, bottom: 28 },
      xAxis: { type: 'category', data: topPorts.value.map((p) => p.key), axisLabel: { color: '#94a3b8' } },
      yAxis: { type: 'value', axisLabel: { color: '#94a3b8' }, splitLine: { lineStyle: { color: '#1e293b' } } },
      series: [{ type: 'bar', data: topPorts.value.map((p) => p.count), itemStyle: { color: '#0ea5e9', borderRadius: [4, 4, 0, 0] } }]
    })
  }

  const sc = initOrGet(svcChartEl.value)
  if (sc) {
    sc.setOption({
      tooltip: { trigger: 'axis' },
      grid: { left: 68, right: 16, top: 16, bottom: 28 },
      xAxis: { type: 'value', axisLabel: { color: '#94a3b8' }, splitLine: { lineStyle: { color: '#1e293b' } } },
      yAxis: { type: 'category', data: topServices.value.map((s) => s.key), axisLabel: { color: '#94a3b8' } },
      series: [{ type: 'bar', data: topServices.value.map((s) => s.count), itemStyle: { color: '#8b5cf6' } }]
    })
  }
}

function openEvent(id: string) {
  selectedEventId.value = id
  eventDrawerVisible.value = true
}

function openScore(ip: string) {
  selectedScoreIp.value = ip
  scoreDialogVisible.value = true
}

const resizeFn = () => charts.forEach((c) => c.resize())
onMounted(() => {
  loadAll()
  window.addEventListener('resize', resizeFn)
})
onBeforeUnmount(() => {
  window.removeEventListener('resize', resizeFn)
  charts.forEach((c) => c.dispose())
})
</script>
