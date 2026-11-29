<template>
  <div v-loading="loading">
    <div class="soc-page-header">
      <div style="display:flex;align-items:center;gap:12px">
        <el-button size="small" @click="router.push('/ip-profiles')">{{ L('Back to List', '返回列表') }}</el-button>
        <h2 class="soc-page-title soc-mono">{{ L('IP Profile Detail', 'IP 行为画像详情') }}: {{ ip }}</h2>
        <el-tag v-if="profile" :type="levelTagType(profile.risk_level)" effect="dark">{{ profile.risk_level }}</el-tag>
      </div>

      <div style="display:flex;gap:8px;align-items:center">
        <el-radio-group v-model="rangeKey" size="small" @change="loadAll">
          <el-radio-button value="24h">{{ L('Last 24h', '最近 24 小时') }}</el-radio-button>
          <el-radio-button value="7d">{{ L('Last 7d', '最近 7 天') }}</el-radio-button>
          <el-radio-button value="30d">{{ L('Last 30d', '最近 30 天') }}</el-radio-button>
        </el-radio-group>
        <el-button size="small" type="primary" plain @click="scoreVisible = true">{{ L('Score Breakdown', '查看评分拆解') }}</el-button>
      </div>
    </div>

    <template v-if="profile">
      <div class="soc-stat-grid">
        <div class="soc-stat-item" style="cursor:pointer" @click="scoreVisible = true">
          <span class="soc-stat-label">{{ L('Dynamic Risk Score (Click for Breakdown)', '当前动态风险分值 (点击拆解)') }}</span>
          <span class="soc-stat-value" :style="{ color: riskColor(profile.risk_level) }">
            {{ Number(profile.current_risk_score).toFixed(2) }} / 100
          </span>
        </div>
        <div class="soc-stat-item">
          <span class="soc-stat-label">{{ L('Total / Window Events', '累计事件 / 范围事件') }}</span>
          <span class="soc-stat-value">{{ profile.total_events }} <small style="font-size:13px;color:#94a3b8">/ {{ aggregation?.total_events || 0 }}</small></span>
        </div>
        <div class="soc-stat-item">
          <span class="soc-stat-label">{{ L('Alerts / Auth Attempts', '累计告警 / 认证尝试') }}</span>
          <span class="soc-stat-value" style="color:#f59e0b">
            {{ profile.total_alerts }}
            <small style="font-size:13px;color:#94a3b8">/ {{ profile.authentication_attempt_count }} {{ L('auths', '次认证') }}</small>
          </span>
        </div>
        <div class="soc-stat-item">
          <span class="soc-stat-label">{{ L('Distinct Ports / Services', '访问端口数 / 服务数') }}</span>
          <span class="soc-stat-value" style="color:#38bdf8">{{ profile.distinct_ports_count }} / {{ profile.distinct_services_count }}</span>
        </div>
        <div class="soc-stat-item">
          <span class="soc-stat-label">{{ L('First / Last Seen', '首次 / 最近发现') }}</span>
          <span style="font-size:12px;color:#cbd5e1">{{ formatTime(profile.first_seen) }}</span>
          <span style="font-size:12px;color:#38bdf8">{{ formatTime(profile.last_seen) }}</span>
        </div>
      </div>

      <div class="soc-card" style="margin-bottom:14px">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
          <div>
            <strong style="margin-right:10px">{{ L('Behavior Tags:', '行为标签:') }}</strong>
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
            <el-input v-model="newTag" size="small" :placeholder="L('Add custom tag', '新增自定义标签')" style="width:165px" />
            <el-button size="small" type="primary" @click="addTag">{{ L('Add Tag', '添加标签') }}</el-button>
          </div>
        </div>
      </div>

      <el-row :gutter="14" style="margin-bottom:14px">
        <el-col :xs="24" :lg="12">
          <div class="soc-card">
            <h4 style="margin:0 0 10px">{{ L('Risk Score History', '历史风险分值走势') }}</h4>
            <div ref="riskChartEl" style="width:100%;height:230px" />
          </div>
        </el-col>
        <el-col :xs="24" :lg="12">
          <div class="soc-card">
            <h4 style="margin:0 0 10px">{{ L('Port Access Trend', '端口访问趋势与事件分布') }}</h4>
            <div ref="portTrendEl" style="width:100%;height:230px" />
          </div>
        </el-col>
      </el-row>

      <el-tabs class="soc-card">
        <el-tab-pane :label="`${L('Attack Timeline', '攻击行为时间线')} (${timeline.length})`">
          <el-timeline style="margin-top:10px">
            <el-timeline-item v-for="t in timeline" :key="t.id" :timestamp="formatTime(t.occurred_at)" placement="top">
              <el-tag size="small" :type="levelTagType(t.event_level)" style="margin-right:8px">{{ t.event_level }}</el-tag>
              <el-tag v-if="t.folded" size="small" type="warning" style="margin-right:8px">
                {{ L(`Folded ${t.event_count}x`, `聚合折叠 ${t.event_count} 次`) }}
              </el-tag>
              <span>{{ t.summary }}</span>
            </el-timeline-item>
          </el-timeline>
        </el-tab-pane>

        <el-tab-pane :label="`${L('Recent Events', '最近事件')} (${events.length})`">
          <el-table :data="events" size="small">
            <el-table-column :label="L('Time', '时间')" width="160">
              <template #default="{ row }">{{ formatTime(row.timestamp) }}</template>
            </el-table-column>
            <el-table-column prop="event_type" :label="L('Event Type', '事件类型')" width="150" />
            <el-table-column prop="destination_port" :label="L('Port', '端口')" width="80" />
            <el-table-column prop="service_name" :label="L('Service', '服务')" width="100" />
            <el-table-column prop="request_summary" :label="L('Summary', '摘要')" show-overflow-tooltip />
          </el-table>
        </el-tab-pane>

        <el-tab-pane :label="`${L('Alerts', '告警记录')} (${alerts.length})`">
          <el-table :data="alerts" size="small">
            <el-table-column :label="L('Time', '时间')" width="160">
              <template #default="{ row }">{{ formatTime(row.last_seen) }}</template>
            </el-table-column>
            <el-table-column prop="alert_level" :label="L('Level', '等级')" width="90" />
            <el-table-column prop="title" :label="L('Alert Title', '告警标题')" />
            <el-table-column prop="rule_name" :label="L('Rule', '关联规则')" width="160" />
            <el-table-column prop="event_count" :label="L('Events', '关联事件')" width="90" />
          </el-table>
        </el-tab-pane>

        <el-tab-pane :label="L('Targeted Ports & Services', '访问端口与服务明细')">
          <el-table :data="portStats" size="small">
            <el-table-column prop="port" :label="L('Port', '目标端口')" width="100" />
            <el-table-column prop="service_name" :label="L('Simulated Service', '模拟服务')" width="150" />
            <el-table-column prop="count" :label="L('Hits', '访问次数')" width="120" />
            <el-table-column prop="last_seen" :label="L('Last Seen', '最近访问时间')" />
          </el-table>
        </el-tab-pane>
      </el-tabs>
    </template>

    <ScoreDetailDialog v-model="scoreVisible" :ip="ip" />
  </div>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import * as echarts from 'echarts'
import { api, notifyError } from '../api/client'
import { L, locale } from '../i18n'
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

watch(locale, () => renderCharts())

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
    notifyError(e, L('Failed to load IP profile details', '加载 IP 画像详情失败'))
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
    const hitsLbl = L('Hits', '访问次数')
    const portsLbl = L('Distinct Ports', '不同端口数')
    portChart.setOption({
      tooltip: { trigger: 'axis' },
      legend: { data: [hitsLbl, portsLbl], textStyle: { color: '#cbd5e1' } },
      grid: { left: 40, right: 16, top: 28, bottom: 28 },
      xAxis: { type: 'category', data: portTrend.value.map((x) => x.time), axisLabel: { color: '#94a3b8' } },
      yAxis: { type: 'value', axisLabel: { color: '#94a3b8' }, splitLine: { lineStyle: { color: '#1e293b' } } },
      series: [
        { name: hitsLbl, type: 'bar', data: portTrend.value.map((x) => x.events), itemStyle: { color: '#38bdf8' } },
        { name: portsLbl, type: 'line', data: portTrend.value.map((x) => x.distinct_ports), itemStyle: { color: '#a78bfa' } }
      ]
    })
  }
}

async function addTag() {
  if (!newTag.value.trim()) return
  try {
    await api.addIPTag(ip.value, { tag: newTag.value.trim(), reason: L('Manual tag', '手动添加') })
    newTag.value = ''
    ElMessage.success(L('Tag added', '标签已添加'))
    await loadAll()
  } catch (e) {
    notifyError(e, L('Failed to add tag', '添加标签失败'))
  }
}

async function removeTag(tag: string) {
  try {
    await api.removeIPTag(ip.value, tag)
    ElMessage.success(L('Tag removed', '标签已移除'))
    await loadAll()
  } catch (e) {
    notifyError(e, L('Failed to remove tag', '移除标签失败'))
  }
}

onMounted(loadAll)
onBeforeUnmount(() => {
  if (riskChart) riskChart.dispose()
  if (portChart) portChart.dispose()
})
</script>
