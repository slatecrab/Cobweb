<template>
  <div>
    <div class="soc-page-header">
      <div style="display:flex;align-items:center;gap:12px">
        <h2 class="soc-page-title">{{ L('Live Threat Stream', '实时威胁监控流') }}</h2>
        <el-tag :type="evConnected && !paused ? 'success' : 'warning'" effect="dark">
          {{ paused ? L('Paused', '已暂停接收') : evConnected ? L('WebSocket Live', 'WebSocket 实时连接中') : L('Reconnecting...', '正在重连...') }}
        </el-tag>
      </div>

      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <el-select v-model="probeFilter" :placeholder="L('All Probes', '全部探针节点')" clearable style="width:185px" @change="loadInitial">
          <el-option v-for="p in probes" :key="p.probe_id" :label="p.probe_name" :value="p.probe_id" />
        </el-select>
        <el-input v-model="keyword" :placeholder="L('Filter IP / Port / Service / Summary', '筛选来源 IP / 端口 / 服务 / 摘要')" clearable style="width:235px" />
        <el-select v-model="levelFilter" :placeholder="L('All Levels', '全部等级')" clearable style="width:130px">
          <el-option v-for="lv in ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']" :key="lv" :label="lv" :value="lv" />
        </el-select>
        <el-button :type="paused ? 'success' : 'warning'" @click="togglePause">
          {{ paused ? L('Resume Stream', '恢复实时流') : L('Pause Stream', '暂停刷新') }}
        </el-button>
        <el-button @click="loadInitial">{{ L('Resync', '重新同步') }}</el-button>
        <el-button type="danger" plain @click="clearStreams">{{ L('Clear View', '清空视图') }}</el-button>
      </div>
    </div>

    <el-row :gutter="14">
      <el-col :xs="24" :lg="15">
        <div class="soc-card">
          <h4 style="margin:0 0 10px">{{ L('Live Event Stream', '实时探测事件流') }} ({{ filteredEvents.length }})</h4>
          <el-table :data="filteredEvents" size="small" height="620" :empty-text="L('Waiting for live telemetry from probes...', '等待各探针节点上报实时探测流量...')">
            <el-table-column :label="L('Time', '时间')" width="152">
              <template #default="{ row }">{{ formatTime(row.timestamp) }}</template>
            </el-table-column>
            <el-table-column prop="probe_name" :label="L('Probe', '所属探针')" width="115" show-overflow-tooltip>
              <template #default="{ row }">{{ row.probe_name || row.probe_id }}</template>
            </el-table-column>
            <el-table-column :label="L('Level', '等级')" width="80">
              <template #default="{ row }">
                <el-tag size="small" :type="levelTagType(row.event_level)">{{ row.event_level }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="L('Source IP', '来源 IP')" width="130">
              <template #default="{ row }">
                <a class="soc-link soc-mono" @click="router.push(`/ip-profiles/${encodeURIComponent(row.source_ip)}`)">{{ row.source_ip }}</a>
              </template>
            </el-table-column>
            <el-table-column prop="destination_port" :label="L('Port', '端口')" width="75" />
            <el-table-column prop="service_name" :label="L('Service', '服务')" width="95" />
            <el-table-column prop="request_summary" :label="L('Summary', '摘要')" min-width="170" show-overflow-tooltip />
            <el-table-column :label="L('Detail', '详情')" width="70" fixed="right">
              <template #default="{ row }">
                <el-button link type="primary" @click="openEvent(row.event_id)">{{ L('View', '查看') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-col>

      <el-col :xs="24" :lg="9">
        <div class="soc-card">
          <h4 style="margin:0 0 10px">{{ L('Live Alerts', '实时告警推送') }} ({{ filteredAlerts.length }})</h4>
          <el-table :data="filteredAlerts" size="small" height="620" :empty-text="L('No live alerts', '暂无实时告警')">
            <el-table-column :label="L('Time', '时间')" width="145">
              <template #default="{ row }">{{ formatTime(row.last_seen) }}</template>
            </el-table-column>
            <el-table-column prop="probe_name" :label="L('Probe', '探针')" width="100" show-overflow-tooltip />
            <el-table-column :label="L('Level', '等级')" width="78">
              <template #default="{ row }">
                <el-tag size="small" :type="levelTagType(row.alert_level)">{{ row.alert_level }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="source_ip" :label="L('Source IP', '来源 IP')" width="120" />
            <el-table-column prop="title" :label="L('Alert Title', '告警标题')" show-overflow-tooltip />
            <el-table-column :label="L('Action', '处置')" width="65">
              <template #default="{ row }">
                <el-button link type="primary" @click="router.push({ path: '/alerts', query: { id: String(row.id) } })">{{ L('View', '查看') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-col>
    </el-row>

    <EventDetailDrawer v-model="drawerVisible" :event-id="selectedEventId" />
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, notifyError } from '../api/client'
import { useSocket } from '../composables/useSocket'
import { L } from '../i18n'
import { formatTime, levelTagType } from '../utils/format'
import EventDetailDrawer from '../components/EventDetailDrawer.vue'

const router = useRouter()
const probes = ref<any[]>([])
const events = ref<any[]>([])
const alerts = ref<any[]>([])
const probeFilter = ref('')
const keyword = ref('')
const levelFilter = ref('')
const paused = ref(false)

const drawerVisible = ref(false)
const selectedEventId = ref('')

const { connected: evConnected, paused: evPaused } = useSocket('events', (ev) => {
  events.value.unshift(ev)
  if (events.value.length > 300) events.value.length = 300
})

const { paused: alPaused } = useSocket('alerts', (al) => {
  const idx = alerts.value.findIndex((x) => x.id === al.id)
  if (idx >= 0) alerts.value.splice(idx, 1)
  alerts.value.unshift(al)
  if (alerts.value.length > 150) alerts.value.length = 150
})

function togglePause() {
  paused.value = !paused.value
  evPaused.value = paused.value
  alPaused.value = paused.value
}

function clearStreams() {
  events.value = []
  alerts.value = []
}

async function loadInitial() {
  try {
    const [pRes, evRes, alRes] = await Promise.all([
      api.listProbes(),
      api.listEvents({ page: 1, page_size: 40, probe_id: probeFilter.value }),
      api.listAlerts({ page: 1, page_size: 25, probe_id: probeFilter.value })
    ])
    probes.value = pRes.items || []
    events.value = evRes.items || []
    alerts.value = alRes.items || []
  } catch (e) {
    notifyError(e, L('Failed to load initial stream', '初始化实时列表失败'))
  }
}

const filteredEvents = computed(() => {
  const kw = keyword.value.trim().toLowerCase()
  return events.value.filter((ev) => {
    if (probeFilter.value && ev.probe_id !== probeFilter.value) return false
    if (levelFilter.value && ev.event_level !== levelFilter.value) return false
    if (!kw) return true
    return (
      String(ev.source_ip).toLowerCase().includes(kw) ||
      String(ev.destination_port).includes(kw) ||
      String(ev.service_name || '').toLowerCase().includes(kw) ||
      String(ev.request_summary || '').toLowerCase().includes(kw)
    )
  })
})

const filteredAlerts = computed(() => {
  const kw = keyword.value.trim().toLowerCase()
  return alerts.value.filter((al) => {
    if (probeFilter.value && al.probe_id !== probeFilter.value) return false
    if (levelFilter.value && al.alert_level !== levelFilter.value) return false
    if (!kw) return true
    return String(al.source_ip).toLowerCase().includes(kw) || String(al.title || '').toLowerCase().includes(kw)
  })
})

function openEvent(id: string) {
  selectedEventId.value = id
  drawerVisible.value = true
}

onMounted(loadInitial)
</script>
