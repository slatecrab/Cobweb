<template>
  <div>
    <div class="soc-page-header">
      <h2 class="soc-page-title">{{ L('Chronological Attack Timeline', '攻击行为纵向时间线') }}</h2>
      <div style="display:flex;gap:10px;align-items:center">
        <el-switch v-model="filters.fold" :active-text="L('Fold consecutive duplicate probes', '自动折叠连续重复事件')" @change="loadTimeline" />
        <el-button size="small" type="primary" plain @click="loadTimeline">{{ L('Refresh', '刷新时间线') }}</el-button>
      </div>
    </div>

    <div class="soc-card" style="margin-bottom:14px">
      <div class="soc-toolbar" style="margin-bottom:0">
        <el-select v-model="filters.probe_id" :placeholder="L('All Probes', '全部探针节点')" clearable style="width:185px">
          <el-option v-for="p in probes" :key="p.probe_id" :label="`${p.probe_name} (${p.ip_address})`" :value="p.probe_id" />
        </el-select>
        <el-input v-model="filters.source_ip" :placeholder="L('Source IP', '来源 IP')" clearable style="width:155px" />
        <el-input v-model="filters.port" :placeholder="L('Port', '目标端口')" clearable style="width:105px" />
        <el-select v-model="filters.event_level" :placeholder="L('Severity', '事件等级')" clearable style="width:125px">
          <el-option v-for="lv in ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']" :key="lv" :label="lv" :value="lv" />
        </el-select>
        <el-select v-model="filters.order" style="width:140px">
          <el-option :label="L('Newest First', '最新在前')" value="desc" />
          <el-option :label="L('Oldest First', '最早在前')" value="asc" />
        </el-select>
        <el-checkbox v-model="filters.only_alerted">{{ L('Alerts Only', '仅含关联告警') }}</el-checkbox>
        <el-date-picker
          v-model="timeRange"
          type="datetimerange"
          :range-separator="L('to', '至')"
          :start-placeholder="L('Start Time', '开始时间')"
          :end-placeholder="L('End Time', '结束时间')"
          style="width:320px"
        />
        <el-button type="primary" @click="loadTimeline">{{ L('Filter', '筛选') }}</el-button>
      </div>
    </div>

    <div class="soc-card" v-loading="loading">
      <el-empty v-if="!loading && items.length === 0" :description="L('No timeline records found', '暂无攻击时间线记录')" />
      <el-timeline v-else style="padding-left:8px">
        <el-timeline-item
          v-for="item in items"
          :key="item.id"
          :timestamp="item.folded ? `${formatTime(item.occurred_at)} ~ ${formatTime(item.end_at)}` : formatTime(item.occurred_at)"
          placement="top"
          :type="item.entry_type === 'alert' ? 'danger' : 'primary'"
        >
          <div style="background:#152038;border:1px solid #24355a;border-radius:8px;padding:12px">
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                <el-tag size="small" type="info" effect="plain">{{ item.probe_name || item.probe_id }}</el-tag>
                <el-tag size="small" :type="levelTagType(item.event_level)">{{ item.event_level }}</el-tag>
                <el-tag v-if="item.entry_type === 'alert'" size="small" type="danger" effect="dark">{{ L('Alert Milestone', '告警里程碑') }}</el-tag>
                <el-tag v-if="item.folded" size="small" type="warning">
                  {{ L(`Folded ${item.event_count} hits`, `折叠 ${item.event_count} 次重复访问`) }}
                </el-tag>
                <a class="soc-link soc-mono" @click="router.push(`/ip-profiles/${encodeURIComponent(item.source_ip)}`)">{{ item.source_ip }}</a>
                <span v-if="item.destination_port" style="color:#94a3b8">→ {{ L('Port', '端口') }} {{ item.destination_port }} ({{ item.service_name }})</span>
                <el-tag v-if="item.rule_name" size="small" type="info">{{ item.rule_name }}</el-tag>
              </div>

              <div style="display:flex;gap:8px">
                <el-button v-if="item.folded" size="small" type="warning" plain @click="expandNode(item.id)">
                  {{ expandedMap[item.id] ? L('Collapse', '收起明细') : L(`Expand (${item.event_count})`, `展开 ${item.event_count} 条明细`) }}
                </el-button>
                <el-button v-if="item.entry_type === 'event' && !item.folded" size="small" link type="primary" @click="openEvent(item.ref_id)">
                  {{ L('Event Detail', '事件详情') }}
                </el-button>
                <el-button v-if="item.alert_id > 0" size="small" link type="danger" @click="router.push({ path: '/alerts', query: { id: String(item.alert_id) } })">
                  {{ L(`Alert #${item.alert_id}`, `跳转告警 #${item.alert_id}`) }}
                </el-button>
              </div>
            </div>

            <div style="margin-top:8px;color:#e2e8f0;font-size:13px">{{ item.summary }}</div>

            <div v-if="expandedMap[item.id]" style="margin-top:10px">
              <el-table :data="expandedMap[item.id]" size="small" max-height="240">
                <el-table-column :label="L('Time', '时间')" width="160">
                  <template #default="{ row }">{{ formatTime(row.timestamp) }}</template>
                </el-table-column>
                <el-table-column prop="probe_name" :label="L('Probe', '探针')" width="115" />
                <el-table-column prop="request_summary" :label="L('Detail Summary', '明细摘要')" show-overflow-tooltip />
                <el-table-column :label="L('Log', '日志')" width="75">
                  <template #default="{ row }">
                    <el-button link type="primary" @click="openEvent(row.event_id)">{{ L('View', '查看') }}</el-button>
                  </template>
                </el-table-column>
              </el-table>
            </div>
          </div>
        </el-timeline-item>
      </el-timeline>
    </div>

    <EventDetailDrawer v-model="eventVisible" :event-id="eventId" />
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, notifyError } from '../api/client'
import { L } from '../i18n'
import { formatTime, levelTagType } from '../utils/format'
import EventDetailDrawer from '../components/EventDetailDrawer.vue'

const router = useRouter()
const loading = ref(false)
const probes = ref<any[]>([])
const items = ref<any[]>([])
const timeRange = ref<[Date, Date] | null>(null)
const expandedMap = reactive<Record<number, any[] | null>>({})

const eventVisible = ref(false)
const eventId = ref('')

const filters = reactive({
  probe_id: '',
  source_ip: '',
  port: '',
  event_level: '',
  order: 'desc',
  only_alerted: false,
  fold: true
})

async function loadTimeline() {
  loading.value = true
  try {
    const params: Record<string, any> = {
      probe_id: filters.probe_id,
      source_ip: filters.source_ip,
      port: filters.port,
      event_level: filters.event_level,
      order: filters.order,
      only_alerted: filters.only_alerted ? '1' : '',
      fold: filters.fold ? 'true' : 'false'
    }
    if (timeRange.value && timeRange.value.length === 2) {
      params.start_time = timeRange.value[0].toISOString()
      params.end_time = timeRange.value[1].toISOString()
    }
    items.value = await api.listTimeline(params)
  } catch (e) {
    notifyError(e, L('Failed to load timeline', '加载时间线失败'))
  } finally {
    loading.value = false
  }
}

async function expandNode(id: number) {
  if (expandedMap[id]) {
    delete expandedMap[id]
    return
  }
  try {
    const res = await api.getTimelineDetail(id)
    expandedMap[id] = res.expanded_events || []
  } catch (e) {
    notifyError(e, L('Failed to expand folded events', '展开折叠节点失败'))
  }
}

function openEvent(id: string) {
  eventId.value = id
  eventVisible.value = true
}

onMounted(async () => {
  try {
    const pRes = await api.listProbes()
    probes.value = pRes.items || []
  } catch {
    // ignore
  }
  loadTimeline()
})
</script>
