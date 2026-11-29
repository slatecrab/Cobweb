<template>
  <el-drawer v-model="visible" title="安全事件详情" size="680px" destroy-on-close>
    <div v-loading="loading">
      <el-empty v-if="!loading && !detail" description="未获取到事件详情" />
      <template v-else-if="detail && detail.event">
        <el-tabs v-model="activeTab">
          <el-tab-pane label="结构化详情" name="structured">
            <el-descriptions :column="2" border size="small">
              <el-descriptions-item label="事件ID" :span="2">
                <span class="soc-mono">{{ detail.event.event_id }}</span>
                <el-button link type="primary" size="small" @click="copyText(detail.event.event_id, 'Event ID')">复制</el-button>
              </el-descriptions-item>
              <el-descriptions-item label="捕获探针节点" :span="2">
                <el-tag size="small" type="info">{{ detail.event.probe_name || detail.event.probe_id || 'local' }}</el-tag>
                <span v-if="detail.event.probe_ip" class="soc-mono" style="margin-left:8px;color:#94a3b8">({{ detail.event.probe_ip }})</span>
              </el-descriptions-item>
              <el-descriptions-item label="事件时间">{{ formatTime(detail.event.timestamp) }}</el-descriptions-item>
              <el-descriptions-item label="事件等级">
                <el-tag :type="levelTagType(detail.event.event_level)" size="small">{{ detail.event.event_level }}</el-tag>
              </el-descriptions-item>
              <el-descriptions-item label="事件类型">{{ detail.event.event_type }}</el-descriptions-item>
              <el-descriptions-item label="协议 / 服务">{{ detail.event.protocol }} / {{ detail.event.service_name }}</el-descriptions-item>
              <el-descriptions-item label="来源地址">
                <a class="soc-link soc-mono" @click="goIP(detail.event.source_ip)">{{ detail.event.source_ip }}</a>:{{ detail.event.source_port }}
                <el-button link type="primary" size="small" @click="copyText(detail.event.source_ip, '来源 IP')">复制</el-button>
              </el-descriptions-item>
              <el-descriptions-item label="目标地址">
                <span class="soc-mono">{{ detail.event.destination_ip }}:{{ detail.event.destination_port }}</span>
              </el-descriptions-item>
              <el-descriptions-item label="风险分值">{{ Number(detail.event.risk_score || 0).toFixed(2) }}</el-descriptions-item>
              <el-descriptions-item label="命中检测规则">{{ detail.event.detection_rule || '-' }}</el-descriptions-item>
              <el-descriptions-item v-if="detail.event.request_uri" label="HTTP 方法与 URI" :span="2">
                <span class="soc-mono">{{ detail.event.request_method }} {{ detail.event.request_uri }}</span>
                <el-button link type="primary" size="small" @click="copyText(detail.event.request_uri, 'URI')">复制</el-button>
              </el-descriptions-item>
              <el-descriptions-item v-if="detail.event.user_agent" label="User-Agent" :span="2">
                {{ detail.event.user_agent }}
              </el-descriptions-item>
              <el-descriptions-item v-if="detail.event.tls_version" label="TLS 握手信息" :span="2">
                {{ detail.event.tls_version }} | SNI: {{ detail.event.tls_sni || '-' }}
              </el-descriptions-item>
              <el-descriptions-item v-if="detail.event.client_banner" label="客户端 Banner" :span="2">
                <span class="soc-mono">{{ detail.event.client_banner }}</span>
              </el-descriptions-item>
              <el-descriptions-item label="请求摘要" :span="2">{{ detail.event.request_summary }}</el-descriptions-item>
              <el-descriptions-item label="原始数据摘要" :span="2">
                <div class="json-viewer">{{ detail.event.raw_data_summary || '-' }}</div>
              </el-descriptions-item>
            </el-descriptions>

            <template v-if="detail.event.headers && Object.keys(detail.event.headers).length">
              <h4 style="margin: 14px 0 8px">请求头 (已脱敏)</h4>
              <div class="json-viewer">{{ JSON.stringify(detail.event.headers, null, 2) }}</div>
            </template>

            <template v-if="detail.ip_profile">
              <h4 style="margin: 14px 0 8px">关联 IP 画像摘要</h4>
              <div class="soc-card" style="display:flex;justify-content:space-between;align-items:center">
                <div>
                  <span class="soc-mono">{{ detail.ip_profile.source_ip }}</span>
                  <el-tag size="small" style="margin-left:8px" :type="levelTagType(detail.ip_profile.risk_level)">
                    {{ detail.ip_profile.risk_level }} ({{ Number(detail.ip_profile.current_risk_score).toFixed(1) }})
                  </el-tag>
                  <span style="margin-left:12px;color:#94a3b8">总事件: {{ detail.ip_profile.total_events }}</span>
                </div>
                <el-button size="small" type="primary" plain @click="goIP(detail.ip_profile.source_ip)">查看完整画像</el-button>
              </div>
            </template>

            <template v-if="detail.related_alerts && detail.related_alerts.length">
              <h4 style="margin: 14px 0 8px">关联告警 ({{ detail.related_alerts.length }})</h4>
              <el-table :data="detail.related_alerts" size="small">
                <el-table-column prop="id" label="ID" width="65" />
                <el-table-column prop="title" label="告警名称" />
                <el-table-column prop="alert_level" label="等级" width="90" />
                <el-table-column label="操作" width="80">
                  <template #default="{ row }">
                    <el-button link type="primary" @click="goAlert(row.id)">查看</el-button>
                  </template>
                </el-table-column>
              </el-table>
            </template>
          </el-tab-pane>

          <el-tab-pane label="JSON 原始结构" name="json">
            <div style="margin-bottom:8px;text-align:right">
              <el-button size="small" @click="copyText(JSON.stringify(detail.event, null, 2), 'JSON')">复制 JSON</el-button>
            </div>
            <div class="json-viewer">{{ JSON.stringify(detail.event, null, 2) }}</div>
          </el-tab-pane>
        </el-tabs>
      </template>
    </div>
  </el-drawer>
</template>

<script setup lang="ts">
import { ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { api, notifyError } from '../api/client'
import { copyText, formatTime, levelTagType } from '../utils/format'

const props = defineProps<{ modelValue: boolean; eventId: string }>()
const emit = defineEmits(['update:modelValue'])

const router = useRouter()
const visible = ref(false)
const loading = ref(false)
const activeTab = ref('structured')
const detail = ref<any>(null)

watch(
  () => props.modelValue,
  async (val) => {
    visible.value = val
    if (val && props.eventId) {
      loading.value = true
      activeTab.value = 'structured'
      try {
        detail.value = await api.getEventDetail(props.eventId)
      } catch (e) {
        notifyError(e, '加载事件详情失败')
      } finally {
        loading.value = false
      }
    }
  }
)

watch(visible, (val) => emit('update:modelValue', val))

function goIP(ip: string) {
  visible.value = false
  router.push(`/ip-profiles/${encodeURIComponent(ip)}`)
}

function goAlert(id: number) {
  visible.value = false
  router.push({ path: '/alerts', query: { id: String(id) } })
}
</script>
