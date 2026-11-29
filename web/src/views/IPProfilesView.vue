<template>
  <div>
    <div class="soc-page-header">
      <h2 class="soc-page-title">{{ L('Source IP Profiles & Lateral Movement Tracking', '来源 IP 行为画像与横向扫描追踪') }}</h2>
      <el-button size="small" type="primary" plain @click="loadList">{{ L('Refresh', '刷新画像') }}</el-button>
    </div>

    <div class="soc-card" style="margin-bottom:14px">
      <div class="soc-toolbar" style="margin-bottom:0">
        <el-select v-model="filters.probe_id" :placeholder="L('Filter by Probe', '按命中探针筛选')" clearable style="width:190px">
          <el-option v-for="p in probes" :key="p.probe_id" :label="`${p.probe_name} (${p.ip_address})`" :value="p.probe_id" />
        </el-select>
        <el-input v-model="filters.keyword" :placeholder="L('Search IP / Service / Summary', '搜索来源 IP / 服务 / 最近摘要')" clearable style="width:230px" />
        <el-select v-model="filters.risk_level" :placeholder="L('Risk Level', '风险等级')" clearable style="width:150px">
          <el-option :label="L('CRITICAL', '严重 (CRITICAL)')" value="CRITICAL" />
          <el-option :label="L('HIGH', '高风险 (HIGH)')" value="HIGH" />
          <el-option :label="L('MEDIUM', '中风险 (MEDIUM)')" value="MEDIUM" />
          <el-option :label="L('LOW', '低风险 (LOW)')" value="LOW" />
        </el-select>
        <el-select v-model="filters.tag" :placeholder="L('Behavior Tag', '行为标签过滤')" clearable allow-create filterable style="width:185px">
          <el-option v-for="tg in builtinTags" :key="tg" :label="tg" :value="tg" />
        </el-select>
        <el-select v-model="filters.sort_by" style="width:170px">
          <el-option :label="L('Sort by Risk Score', '按风险评分排序')" value="risk_score" />
          <el-option :label="L('Sort by Last Seen', '按最近活跃排序')" value="last_seen" />
          <el-option :label="L('Sort by Event Count', '按事件总数排序')" value="total_events" />
          <el-option :label="L('Sort by Distinct Ports', '按探测端口数排序')" value="distinct_ports" />
        </el-select>
        <el-button type="primary" @click="onSearch">{{ L('Search', '查询') }}</el-button>
      </div>
    </div>

    <div class="soc-card" v-loading="loading">
      <el-table :data="items" size="small" :empty-text="L('No source IP profiles recorded yet', '尚未记录任何来源 IP 画像')">
        <el-table-column :label="L('Source IP', '来源 IP')" width="145">
          <template #default="{ row }">
            <a class="soc-link soc-mono" @click="router.push(`/ip-profiles/${encodeURIComponent(row.source_ip)}`)">{{ row.source_ip }}</a>
          </template>
        </el-table-column>
        <el-table-column :label="L('Dynamic Risk Score', '动态风险评分')" width="150">
          <template #default="{ row }">
            <a class="soc-link" :style="{ color: riskColor(row.risk_level), fontWeight: 700 }" @click="openScore(row.source_ip)">
              {{ Number(row.current_risk_score).toFixed(1) }} ({{ row.risk_level }})
            </a>
          </template>
        </el-table-column>
        <el-table-column :label="L('Probes Hit', '命中探针数')" width="110">
          <template #default="{ row }">
            <el-tag size="small" :type="(row.probe_ids || []).length >= 2 ? 'danger' : 'info'">
              {{ (row.probe_ids || []).length }} {{ L('nodes', '个节点') }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="total_events" :label="L('Events', '总事件数')" width="90" />
        <el-table-column prop="total_alerts" :label="L('Alerts', '总告警数')" width="90" />
        <el-table-column prop="distinct_ports_count" :label="L('Ports', '端口数')" width="85" />
        <el-table-column :label="L('Probed Services', '探测服务')" width="170" show-overflow-tooltip>
          <template #default="{ row }">{{ (row.distinct_services || []).join(', ') }}</template>
        </el-table-column>
        <el-table-column :label="L('Behavior Tags', '行为画像标签')" min-width="210">
          <template #default="{ row }">
            <el-tag v-for="t in row.behavior_tags || []" :key="t" size="small" style="margin:2px 4px 2px 0" effect="plain">
              {{ t }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="L('Last Seen', '最近发现时间')" width="158">
          <template #default="{ row }">{{ formatTime(row.last_seen) }}</template>
        </el-table-column>
        <el-table-column :label="L('Detail', '详情')" width="85" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" @click="router.push(`/ip-profiles/${encodeURIComponent(row.source_ip)}`)">{{ L('Inspect', '进入画像') }}</el-button>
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

    <ScoreDetailDialog v-model="scoreVisible" :ip="scoreIp" />
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, notifyError } from '../api/client'
import { useSocket } from '../composables/useSocket'
import { L } from '../i18n'
import { formatTime, riskColor } from '../utils/format'
import ScoreDetailDialog from '../components/ScoreDetailDialog.vue'

const router = useRouter()
const loading = ref(false)
const probes = ref<any[]>([])
const items = ref<any[]>([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(20)
const scoreVisible = ref(false)
const scoreIp = ref('')

const builtinTags = [
  'Port Scanner', 'Cross-Probe Lateral', 'Web Scanner', 'SSH Probe', 'Redis Probe',
  'SMB Probe', 'RDP Probe', 'Database Probe', 'High Frequency', 'Multi-Service', 'Suspicious'
]

const filters = reactive({
  probe_id: '',
  keyword: '',
  risk_level: '',
  tag: '',
  sort_by: 'risk_score'
})

useSocket('ip-profiles', (updated) => {
  const idx = items.value.findIndex((x) => x.source_ip === updated.source_ip)
  if (idx >= 0) items.value[idx] = updated
})

async function loadList() {
  loading.value = true
  try {
    const res = await api.listIPProfiles({ page: page.value, page_size: pageSize.value, ...filters })
    items.value = res.items || []
    total.value = res.total || 0
  } catch (e) {
    notifyError(e, L('Failed to load IP profiles', '加载 IP 画像列表失败'))
  } finally {
    loading.value = false
  }
}

function onSearch() {
  page.value = 1
  loadList()
}

function openScore(ip: string) {
  scoreIp.value = ip
  scoreVisible.value = true
}

onMounted(async () => {
  try {
    const pRes = await api.listProbes()
    probes.value = pRes.items || []
  } catch {
    // ignore
  }
  loadList()
})
</script>
