<template>
  <div v-loading="loading">
    <div class="soc-page-header">
      <div style="display:flex;align-items:center;gap:12px">
        <el-button size="small" @click="router.push('/ip-profiles')">返回列表</el-button>
        <h2 class="soc-page-title soc-mono">IP 行为画像详情: {{ ip }}</h2>
        <el-tag v-if="profile" :type="levelTagType(profile.risk_level)" effect="dark">{{ profile.risk_level }}</el-tag>
      </div>

      <div style="display:flex;gap:8px;align-items:center">
        <el-radio-group v-model="rangeKey" size="small" @change="loadAll">
          <el-radio-button value="24h">最近 24 小时</el-radio-button>
          <el-radio-button value="7d">最近 7 天</el-radio-button>
          <el-radio-button value="30d">最近 30 天</el-radio-button>
        </el-radio-group>
        <el-button size="small" type="primary" plain @click="scoreVisible = true">查看评分拆解</el-button>
      </div>
    </div>

    <template v-if="profile">
      <div class="soc-stat-grid">
        <div class="soc-stat-item" style="cursor:pointer" @click="scoreVisible = true">
          <span class="soc-stat-label">当前动态风险分值 (点击拆解)</span>
          <span class="soc-stat-value" :style="{ color: riskColor(profile.risk_level) }">
            {{ Number(profile.current_risk_score).toFixed(2) }} / 100
          </span>
        </div>
        <div class="soc-stat-item">
          <span class="soc-stat-label">累计事件 / 范围事件</span>
          <span class="soc-stat-value">{{ profile.total_events }} <small style="font-size:13px;color:#94a3b8">/ {{ aggregation?.total_events || 0 }}</small></span>
        </div>
        <div class="soc-stat-item">
          <span class="soc-stat-label">累计告警 / 认证尝试</span>
          <span class="soc-stat-value" style="color:#f59e0b">{{ profile.total_alerts }} <small style="font-size:13px;color:#94a3b8">/ {{ profile.authentication_attempt_count }} 次认证</small></span>
        </div>
        <div class="soc-stat-item">
          <span class="soc-stat-label">访问端口数 / 服务数</span>
          <span class="soc-stat-value" style="color:#38bdf8">{{ profile.distinct_ports_count }} / {{ profile.distinct_services_count }}</span>
        </div>
        <div class="soc-stat-item">
          <span class="soc-stat-label">首次 / 最近发现</span>
          <span style="font-size:12px;color:#cbd5e1">{{ formatTime(profile.first_seen) }}</span>
          <span style="font-size:12px;color:#38bdf8">{{ formatTime(profile.last_seen) }}</span>
        </div>
      </div>

      <div class="soc-card" style="margin-bottom:14px">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
          <div>
            <strong style="margin-right:10px">行为标签:</strong>
            <el-tag
              v-for="td in profile.tag_details || []"
              :key="td.tag"
              :closable="td.source_type === 'custom'"
              :type="td.source_type === 'custom' ? 'warning' : 'primary'"
              style="margin-right:6px"
              @close="removeTag(td.tag)"
            >
              {{ td.tag }}
            </el-tag>
          </div>
          <div style="display:flex;gap:8px">
            <el-input v-model="newTag" size="small" placeholder="新增自定义标签" style="width:160px" />
            <el-button size="small" type="primary" @click="addTag">添加标签</el-button>
          </div>
        </div>
      </div>

      <el-row :gutter="14" style="margin-bottom:14px">
        <el-col :xs="24" :lg="12">
          <div class="soc-card">
            <h4 style="margin:0 0 10px">历史风险分值走势</h4>
            <div ref="riskChartEl" style="width:100%;height:230px" />
          </div>
        </el-col>
        <el-col :xs="24" :lg="12">
          <div class="soc-card">
            <h4 style="margin:0 0 10px">端口访问趋势与事件类型分布</h4>
            <div ref="portTrendEl" style="width:100%;height:230px" />
          </div>
        </el-col>
      </el-row>

      <el-tabs class="soc-card">
        <el-tab-pane :label="`攻击行为时间线 (${timeline.length})`">
          <el-timeline style="margin-top:10px">
            <el-timeline-item v-for="t in timeline" :key="t.id" :timestamp="formatTime(t.occurred_at)" placement="top">
              <el-tag size="small" :type="levelTagType(t.event_level)" style="margin-right:8px">{{ t.event_level }}</el-tag>
              <el-tag v-if="t.folded" size="small" type="warning" style="margin-right:8px">聚合折叠 {{ t.event_count }} 次</el-tag>
              <span>{{ t.summary }}</span>
            </el-timeline-item>
          </el-timeline>
        </el-tab-pane>

        <el-tab-pane :label="`最近事件 (${events.length})`">
          <el-table :data="events" size="small">
            <el-table-column label="时间" width="160">
              <template #default="{ row }">{{ formatTime(row.timestamp) }}</template>
            </el-table-column>
            <el-table-column prop="event_type" label="事件类型" width="150" />
            <el-table-column prop="destination_port" label="端口" width="80" />
            <el-table-column prop="service_name" label="服务" width="100" />
            <el-table-column prop="request_summary" label="摘要" show-overflow-tooltip />
          </el-table>
        </el-tab-pane>

        <el-tab-pane :label="`告警记录 (${alerts.length})`">
          <el-table :data="alerts" size="small">
            <el-table-column label="时间" width="160">
              <template #default="{ row }">{{ formatTime(row.last_seen) }}</template>
            </el-table-column>
            <el-table-column prop="alert_level" label="等级" width="90" />
            <el-table-column prop="title" label="告警标题" />
            <el-table-column prop="rule_name" label="关联规则" width="160" />
            <el-table-column prop="event_count" label="关联事件" width="90" />
          </el-table>
        </el-tab-pane>

        <el-tab-pane label="访问端口与服务明细">
          <el-table :data="portStats" size="small">
            <el-table-column prop="port" label="目标端口" width="100" />
            <el-table-column prop="service_name" label="模拟服务" width="140" />
            <el-table-column prop="count" label="访问次数" width="120" />
            <el-table-column prop="last_seen" label="最近访问时间" />
          </el-table>
        </el-tab-pane>
      </el-tabs>
    </template>

    <ScoreDetailDialog v-model="scoreVisible" :ip="ip" />
  </div>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import * as echarts from 'echarts'
import { api, notifyError } from '../api/client'
import { formatTime, levelTagType, riskColor } from '../utils/format'
import ScoreDetailDialog from '../components/ScoreDetailDialog.vue'

const route = useRoute()
const router = useRouter()
const ip = computed(() => decodeURIComponent(String(route.params.ip || '')))

const loading = ref(false)
const rangeKey = ref('30d')
const profile = ref<any>(null)
const aggregation = ref<any>(null)
const alerts = ref<any[]>([])
const events = ref<any[]>([])
const timeline = ref<any[]>([])
const riskHist = ref<any[]>([])
const portStats = ref<any[]>([])
const portTrend = ref<any[]>([])
const newTag = ref('')
const scoreVisible = ref(false)

const riskChartEl = ref<HTMLElement | null>(null)
const portTrendEl = ref<HTMLElement | null>(null)
let riskChart: echarts.ECharts | null = null
let portChart: echarts.ECharts | null = null

async function loadAll() {
  loading.value = true
  try {
    const [profRes, evRes, tlRes, rhRes, pRes] = await Promise.all([
      api.getIPProfile(ip.value, { range: rangeKey.value }),
      api.getIPEvents(ip.value, { page: 1, page_size: 30 }),
      api.getIPTimeline(ip.value, { fold: true }),
      api.getIPRiskHistory(ip.value),
      api.getIPPorts(ip.value)
    ])
    profile.value = profRes.profile
    aggregation.value = profRes.aggregation
    alerts.value = profRes.alerts || []
    events.value = evRes.items || []
    timeline.value = tlRes || []
    riskHist.value = rhRes || []
    portStats.value = pRes.ports || []
    portTrend.value = pRes.trend || []
    await nextTick()
    renderCharts()
  } catch (e) {
    notifyError(e, '加载 IP 画像详情失败')
  } finally {
    loading.value = false
  }
}

function renderCharts() {
  if (riskChartEl.value) {
    if (!riskChart) riskChart = echarts.init(riskChartEl.value)
    riskChart.setOption({
      tooltip: { trigger: 'axis' },
      grid: { left: 40, right: 16, top: 20, bottom: 28 },
      xAxis: { type: 'category', data: riskHist.value.map((x) => formatTime(x.created_at)), axisLabel: { color: '#94a3b8' } },
      yAxis: { type: 'value', max: 100, axisLabel: { color: '#94a3b8' }, splitLine: { lineStyle: { color: '#1e293b' } } },
      series: [{ type: 'line', smooth: true, data: riskHist.value.map((x) => x.score_after), itemStyle: { color: '#ef4444' }, areaStyle: { opacity: 0.2 } }]
    })
  }
  if (portTrendEl.value) {
    if (!portChart) portChart = echarts.init(portTrendEl.value)
    portChart.setOption({
      tooltip: { trigger: 'axis' },
      legend: { data: ['访问次数', '不同端口数'], textStyle: { color: '#cbd5e1' } },
      grid: { left: 40, right: 16, top: 28, bottom: 28 },
      xAxis: { type: 'category', data: portTrend.value.map((x) => x.time), axisLabel: { color: '#94a3b8' } },
      yAxis: { type: 'value', axisLabel: { color: '#94a3b8' }, splitLine: { lineStyle: { color: '#1e293b' } } },
      series: [
        { name: '访问次数', type: 'bar', data: portTrend.value.map((x) => x.events), itemStyle: { color: '#38bdf8' } },
        { name: '不同端口数', type: 'line', data: portTrend.value.map((x) => x.distinct_ports), itemStyle: { color: '#a78bfa' } }
      ]
    })
  }
}

async function addTag() {
  if (!newTag.value.trim()) return
  try {
    await api.addIPTag(ip.value, { tag: newTag.value.trim(), reason: '手动添加' })
    newTag.value = ''
    ElMessage.success('标签已添加')
    await loadAll()
  } catch (e) {
    notifyError(e, '添加标签失败')
  }
}

async function removeTag(tag: string) {
  try {
    await api.removeIPTag(ip.value, tag)
    ElMessage.success('标签已移除')
    await loadAll()
  } catch (e) {
    notifyError(e, '移除标签失败')
  }
}

onMounted(loadAll)
onBeforeUnmount(() => {
  if (riskChart) riskChart.dispose()
  if (portChart) portChart.dispose()
})
</script>
