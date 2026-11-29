<template>
  <el-dialog v-model="visible" :title="`${L('Dynamic Risk Score Breakdown', '动态风险评分拆解')} - ${ip}`" width="760px" destroy-on-close>
    <div v-loading="loading">
      <el-empty v-if="!loading && !data" :description="L('No score details available', '暂无评分详情')" />
      <template v-else-if="data">
        <div class="soc-stat-grid" style="grid-template-columns: repeat(4, 1fr)">
          <div class="soc-stat-item">
            <span class="soc-stat-label">{{ L('Current Score', '当前实时分值') }}</span>
            <span class="soc-stat-value" :style="{ color: riskColor(data.risk_level) }">
              {{ Number(data.current_score).toFixed(2) }}
            </span>
          </div>
          <div class="soc-stat-item">
            <span class="soc-stat-label">{{ L('Risk Level', '风险等级') }}</span>
            <span class="soc-stat-value" :style="{ color: riskColor(data.risk_level) }">{{ data.risk_level }}</span>
          </div>
          <div class="soc-stat-item">
            <span class="soc-stat-label">{{ L('Peak Score', '历史峰值') }}</span>
            <span class="soc-stat-value">{{ Number(data.max_risk_score).toFixed(2) }}</span>
          </div>
          <div class="soc-stat-item">
            <span class="soc-stat-label">{{ L('Decay Half-Life', '衰减半衰期') }}</span>
            <span class="soc-stat-value">{{ data.decay_info?.half_life_hours }}h</span>
          </div>
        </div>

        <el-descriptions :column="2" border size="small" style="margin-bottom:14px">
          <el-descriptions-item :label="L('Pending Time Decay', '待结算时间衰减')">
            -{{ Number(data.decay_info?.pending_decay_points || 0).toFixed(2) }} {{ L('pts', '分') }}
          </el-descriptions-item>
          <el-descriptions-item :label="L('Hours Since Last Seen', '距最近活动时长')">
            {{ data.decay_info?.hours_since_last_seen }} {{ L('hrs', '小时') }}
          </el-descriptions-item>
          <el-descriptions-item :label="L('Score Thresholds', '等级区间')" :span="2">
            LOW 0~{{ data.thresholds?.low_max }} | MEDIUM ≤{{ data.thresholds?.medium_max }} | HIGH ≤{{ data.thresholds?.high_max }} | CRITICAL ≤{{ data.thresholds?.max_score }}
          </el-descriptions-item>
        </el-descriptions>

        <h4 style="margin:10px 0 8px">{{ L('Score Contribution by Behavior', '各行为分值贡献来源') }}</h4>
        <el-table :data="breakdownRows" size="small" style="margin-bottom:14px">
          <el-table-column prop="behavior" :label="L('Behavior Category', '行为分类')" />
          <el-table-column prop="score" :label="L('Cumulative Score', '累计贡献分值')" width="170" />
        </el-table>

        <h4 style="margin:10px 0 8px">{{ L('Historical Risk Score Trend', '历史风险分值变化曲线') }}</h4>
        <div ref="chartEl" style="width:100%;height:220px" />
      </template>
    </div>
  </el-dialog>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import * as echarts from 'echarts'
import { api, notifyError } from '../api/client'
import { L, locale } from '../i18n'
import { formatTime, riskColor } from '../utils/format'

const props = defineProps<{ modelValue: boolean; ip: string }>()
const emit = defineEmits(['update:modelValue'])

const visible = ref(false)
const loading = ref(false)
const data = ref<any>(null)
const chartEl = ref<HTMLElement | null>(null)
let chart: echarts.ECharts | null = null

const breakdownRows = computed(() => {
  const bd = data.value?.score_breakdown || {}
  return Object.keys(bd).map((k) => ({ behavior: k, score: Number(bd[k]).toFixed(2) }))
})

watch(
  () => props.modelValue,
  async (val) => {
    visible.value = val
    if (val && props.ip) {
      loading.value = true
      try {
        data.value = await api.getIPScoreDetail(props.ip)
        await nextTick()
        renderChart()
      } catch (e) {
        notifyError(e, L('Failed to load risk score details', '加载风险评分详情失败'))
      } finally {
        loading.value = false
      }
    }
  }
)

watch(locale, () => {
  if (visible.value && data.value) renderChart()
})

watch(visible, (val) => emit('update:modelValue', val))

function renderChart() {
  if (!chartEl.value || !data.value) return
  if (!chart) chart = echarts.init(chartEl.value)
  const hist = data.value.history || []
  chart.setOption({
    tooltip: { trigger: 'axis' },
    grid: { left: 40, right: 20, top: 20, bottom: 30 },
    xAxis: {
      type: 'category',
      data: hist.map((h: any) => formatTime(h.created_at)),
      axisLabel: { color: '#94a3b8', fontSize: 11 }
    },
    yAxis: {
      type: 'value',
      max: 100,
      axisLabel: { color: '#94a3b8' },
      splitLine: { lineStyle: { color: '#1e293b' } }
    },
    series: [
      {
        name: L('Risk Score', '风险分值'),
        type: 'line',
        smooth: true,
        data: hist.map((h: any) => h.score_after),
        areaStyle: { opacity: 0.2 },
        itemStyle: { color: '#f97316' }
      }
    ]
  })
}

onBeforeUnmount(() => {
  if (chart) chart.dispose()
})
</script>
