<template>
  <div>
    <div class="soc-page-header">
      <h2 class="soc-page-title">{{ L('Alert Notification Channels & Delivery Logs', '告警推送通知渠道与投递记录') }}</h2>
      <div style="display:flex;gap:8px">
        <el-button size="small" type="primary" @click="openCreate">{{ L('+ Add Channel', '+ 添加通知渠道') }}</el-button>
        <el-button size="small" @click="loadAll">{{ L('Refresh', '刷新') }}</el-button>
      </div>
    </div>

    <div class="soc-card" style="margin-bottom:14px" v-loading="loading">
      <h4 style="margin:0 0 10px">
        {{ L('Configured Channels (Email / Bark / Telegram / ntfy / Gotify / DingTalk / Feishu / Webhook)', '已配置的通知渠道 (邮件 / Bark / Telegram / ntfy / Gotify / 钉钉 / 飞书 / Webhook)') }}
      </h4>
      <el-table :data="channels" size="small" :empty-text="L('No notification channels configured yet', '尚未配置告警通知渠道，点击右上角添加')">
        <el-table-column prop="name" :label="L('Channel Name', '渠道名称')" min-width="145" />
        <el-table-column prop="channel_type" :label="L('Type', '推送类型')" width="125">
          <template #default="{ row }">
            <el-tag size="small" :type="channelTagType(row.channel_type)">
              {{ channelTypeLabel(row.channel_type) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="masked_url" :label="L('Target Endpoint / Recipient', '目标服务 / 接收标识')" min-width="260" show-overflow-tooltip />
        <el-table-column :label="L('Secret / Token', '凭证 / 密钥')" width="130">
          <template #default="{ row }">
            <el-tag size="small" :type="row.has_secret ? 'success' : 'info'">
              {{ row.has_secret ? L('AES Encrypted', 'AES加密已存') : L('None', '未设置') }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="cooldown_seconds" :label="L('Cooldown(s)', '冷却(s)')" width="95" />
        <el-table-column :label="L('Status', '状态')" width="85">
          <template #default="{ row }">
            <el-tag size="small" :type="row.enabled ? 'success' : 'info'">{{ row.enabled ? L('Enabled', '启用') : L('Disabled', '禁用') }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="L('Actions', '操作')" width="215" fixed="right">
          <template #default="{ row }">
            <el-button link type="success" @click="testSend(row.id)">{{ L('Test Push', '发送测试') }}</el-button>
            <el-button link type="primary" @click="openEdit(row)">{{ L('Edit', '编辑') }}</el-button>
            <el-button link type="danger" @click="removeChannel(row)">{{ L('Delete', '删除') }}</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <div class="soc-card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
        <h4 style="margin:0">{{ L('Delivery & Retry Logs', '通知发送与失败重试队列记录') }}</h4>
        <el-select v-model="logStatus" :placeholder="L('All Statuses', '全部状态')" clearable size="small" style="width:150px" @change="loadLogs">
          <el-option :label="L('Success', '发送成功')" value="success" />
          <el-option :label="L('Retrying', '重试等待')" value="retrying" />
          <el-option :label="L('Failed', '发送失败')" value="failed" />
        </el-select>
      </div>
      <el-table :data="logs" size="small" :empty-text="L('No delivery logs yet', '暂无通知发送记录')">
        <el-table-column :label="L('Time', '时间')" width="160">
          <template #default="{ row }">{{ formatTime(row.created_at) }}</template>
        </el-table-column>
        <el-table-column prop="channel_name" :label="L('Channel', '渠道')" width="140" />
        <el-table-column prop="title" :label="L('Title', '通知标题')" min-width="180" show-overflow-tooltip />
        <el-table-column :label="L('Status', '状态')" width="100">
          <template #default="{ row }">
            <el-tag size="small" :type="row.status === 'success' ? 'success' : row.status === 'retrying' ? 'warning' : 'danger'">
              {{ row.status }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="http_status" :label="L('Code', '响应码')" width="80" />
        <el-table-column prop="retry_count" :label="L('Retries', '重试次数')" width="85" />
        <el-table-column prop="error_message" :label="L('Response / Error', '异常或响应信息')" min-width="200" show-overflow-tooltip>
          <template #default="{ row }">{{ row.error_message || row.response_summary }}</template>
        </el-table-column>
        <el-table-column :label="L('Action', '操作')" width="80" fixed="right">
          <template #default="{ row }">
            <el-button v-if="row.status !== 'success'" link type="warning" @click="retryLog(row.id)">{{ L('Retry', '重试') }}</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <el-dialog v-model="dialogVisible" :title="editingId ? L('Edit Notification Channel', '编辑通知渠道') : L('Add Notification Channel', '新增告警通知渠道')" width="650px">
      <el-form :model="form" label-width="145px">
        <el-form-item :label="L('Channel Name', '渠道名称')">
          <el-input v-model="form.name" :placeholder="L('e.g. My iPhone Bark / Homelab Alerts', '例如: 我的 iPhone Bark / 家庭 NAS 告警')" />
        </el-form-item>
        <el-form-item :label="L('Channel Type', '推送渠道类型')">
          <el-select v-model="form.channel_type" style="width:100%">
            <el-option :label="L('Bark (iOS Instant Push · Critical Alert Support)', 'Bark (iOS 苹果手机极速推送 · 支持静音突破响铃)')" value="bark" />
            <el-option :label="L('Telegram Bot (Custom API & Proxy Support)', 'Telegram Bot (支持反代与代理配置)')" value="telegram" />
            <el-option :label="L('ntfy (Self-Hosted / ntfy.sh Push)', 'ntfy (开源自建 / ntfy.sh 手机推送)')" value="ntfy" />
            <el-option :label="L('Gotify (Self-Hosted NAS Push Server)', 'Gotify (NAS 自托管开源推送服务)')" value="gotify" />
            <el-option :label="L('SMTP Email (Gmail / Outlook / QQ / 163 / Custom)', '邮件推送 (SMTP Email · 支持 QQ / 163 / Gmail / 自建)')" value="email" />
            <el-option :label="L('DingTalk Robot', '钉钉群机器人 (DingTalk)')" value="dingtalk" />
            <el-option :label="L('Feishu / Lark Robot', '飞书群机器人 (Feishu)')" value="feishu" />
            <el-option :label="L('Generic HTTP Webhook', '通用 HTTP Webhook')" value="webhook" />
          </el-select>
        </el-form-item>

        <!-- 1. Bark iOS -->
        <template v-if="form.channel_type === 'bark'">
          <el-form-item :label="L('Bark Server', 'Bark 服务地址')">
            <el-input v-model="form.bark_server" :placeholder="L('Default https://api.day.app or self-hosted URL', '默认官方 https://api.day.app 或填写自建 Bark 地址')" />
          </el-form-item>
          <el-form-item label="Bark Device Key">
            <el-input
              v-model="form.secret"
              type="password"
              show-password
              :placeholder="editingId ? L('Leave blank to keep existing Device Key', '留空保持原加密 Device Key 不变') : L('Copy Device Key from iOS Bark App', '打开 iOS Bark App 复制设备专属 Key')"
            />
          </el-form-item>
          <el-form-item :label="L('Interruption Level', '通知提醒级别')">
            <el-select v-model="form.bark_level" style="width:100%">
              <el-option :label="L('timeSensitive (Recommended · Breaks Focus mode)', '时效性通知 timeSensitive (推荐 · 可突破专注模式)')" value="timeSensitive" />
              <el-option :label="L('critical (Breaks Silent / Do Not Disturb)', '重要警报 critical (突破静音/勿扰模式强制响铃)')" value="critical" />
              <el-option :label="L('active (Standard alert)', '普通响铃通知 active')" value="active" />
              <el-option :label="L('passive (Silent delivery)', '静默通知 passive (仅亮屏不响铃)')" value="passive" />
            </el-select>
          </el-form-item>
          <el-form-item :label="L('Sound (Optional)', '自定义铃声 (选填)')">
            <el-input v-model="form.bark_sound" :placeholder="L('e.g. alarm / bell', '例如 alarm / bell，留空使用默认铃声')" />
          </el-form-item>
        </template>

        <!-- 2. Telegram Bot -->
        <template v-else-if="form.channel_type === 'telegram'">
          <el-form-item label="Bot Token">
            <el-input
              v-model="form.secret"
              type="password"
              show-password
              :placeholder="editingId ? L('Leave blank to keep existing Bot Token', '留空保持原 Bot Token 不变') : L('Token from @BotFather, e.g. 123456789:AAH...', '由 @BotFather 创建获得的 Token，如 123456789:AAH...')"
            />
          </el-form-item>
          <el-row :gutter="12">
            <el-col :span="14">
              <el-form-item label="Chat ID">
                <el-input v-model="form.tg_chat_id" :placeholder="L('User or Group ID (e.g. -100123456789)', '个人 ID 或群组 ID (如 -100123456789)')" />
              </el-form-item>
            </el-col>
            <el-col :span="10">
              <el-form-item :label="L('Topic ID', '话题ID')" label-width="75px">
                <el-input v-model="form.tg_topic_id" :placeholder="L('Optional', '选填')" />
              </el-form-item>
            </el-col>
          </el-row>
          <el-form-item :label="L('API Base URL', 'API 地址')">
            <el-input v-model="form.tg_api_base" :placeholder="L('Default https://api.telegram.org', '默认 https://api.telegram.org (也可填自建反代地址)')" />
          </el-form-item>
          <el-form-item :label="L('Proxy (Optional)', '网络代理 (选填)')">
            <el-input v-model="form.proxy_url" :placeholder="L('e.g. http://127.0.0.1:7890 or socks5://192.168.1.2:7890', '可填 http://127.0.0.1:7890 或 socks5://192.168.1.2:7890')" />
          </el-form-item>
        </template>

        <!-- 3. ntfy -->
        <template v-else-if="form.channel_type === 'ntfy'">
          <el-form-item :label="L('ntfy Server', 'ntfy 服务地址')">
            <el-input v-model="form.ntfy_server" :placeholder="L('https://ntfy.sh or self-hosted http://192.168.1.10:8095', '官方 https://ntfy.sh 或 NAS 自建如 http://192.168.1.10:8095')" />
          </el-form-item>
          <el-form-item :label="L('Topic', '订阅主题 Topic')">
            <el-input v-model="form.ntfy_topic" :placeholder="L('e.g. cobweb-alerts', '手机 ntfy App 订阅的主题名，如 cobweb-home-alert')" />
          </el-form-item>
          <el-form-item :label="L('Auth Token (Opt)', '访问凭证 (选填)')">
            <el-input
              v-model="form.secret"
              type="password"
              show-password
              :placeholder="editingId ? L('Leave blank to keep existing token', '留空保持原凭证不变') : L('tk_xxx token or user:pass for private topics', '私有主题可填 tk_xxx 令牌或 用户名:密码')"
            />
          </el-form-item>
        </template>

        <!-- 4. Gotify -->
        <template v-else-if="form.channel_type === 'gotify'">
          <el-form-item :label="L('Gotify Server', 'Gotify 服务地址')">
            <el-input v-model="form.gotify_server" :placeholder="L('e.g. http://192.168.1.10:8070', '例如 http://192.168.1.10:8070 或 https://gotify.example.com')" />
          </el-form-item>
          <el-form-item label="App Token">
            <el-input
              v-model="form.secret"
              type="password"
              show-password
              :placeholder="editingId ? L('Leave blank to keep existing App Token', '留空保持原 App Token 不变') : L('App Token created in Gotify Web UI', '在 Gotify Web 后台 Apps 中创建的 App Token')"
            />
          </el-form-item>
        </template>

        <!-- 5. SMTP Email -->
        <template v-else-if="form.channel_type === 'email'">
          <el-form-item :label="L('Mail Presets', '常用邮箱快捷预设')">
            <div style="display:flex;gap:6px;flex-wrap:wrap">
              <el-button size="small" @click="applyMailPreset('smtp.gmail.com', '587', 'starttls')">Gmail</el-button>
              <el-button size="small" @click="applyMailPreset('smtp.office365.com', '587', 'starttls')">Outlook</el-button>
              <el-button size="small" @click="applyMailPreset('smtp.qq.com', '465', 'ssl')">QQ Mail</el-button>
              <el-button size="small" @click="applyMailPreset('smtp.163.com', '465', 'ssl')">163 Mail</el-button>
              <el-button size="small" @click="applyMailPreset('smtp.126.com', '465', 'ssl')">126 Mail</el-button>
            </div>
          </el-form-item>
          <el-row :gutter="12">
            <el-col :span="14">
              <el-form-item :label="L('SMTP Host', 'SMTP 服务器')">
                <el-input v-model="form.smtp_host" placeholder="e.g. smtp.gmail.com" />
              </el-form-item>
            </el-col>
            <el-col :span="10">
              <el-form-item :label="L('Port', '端口')" label-width="60px">
                <el-input v-model="form.smtp_port" placeholder="465 / 587" />
              </el-form-item>
            </el-col>
          </el-row>
          <el-form-item :label="L('Encryption', '连接加密方式')">
            <el-radio-group v-model="form.smtp_tls" size="small">
              <el-radio-button value="ssl">{{ L('SSL/TLS (465)', 'SSL/TLS (465推荐)') }}</el-radio-button>
              <el-radio-button value="starttls">{{ L('STARTTLS (587)', 'STARTTLS (587推荐)') }}</el-radio-button>
              <el-radio-button value="none">{{ L('Plain (Relay)', '不加密 (本地中继)') }}</el-radio-button>
            </el-radio-group>
          </el-form-item>
          <el-form-item :label="L('Sender Email', '发件邮箱账号')">
            <el-input v-model="form.smtp_user" placeholder="e.g. alert@example.com" />
          </el-form-item>
          <el-form-item :label="L('SMTP App Password', 'SMTP 授权码/密码')">
            <el-input
              v-model="form.secret"
              type="password"
              show-password
              :placeholder="editingId ? L('Leave blank to keep existing password', '留空表示保持原授权码不变') : L('SMTP password or App Password', '填邮箱 SMTP 密码或授权码')"
            />
          </el-form-item>
          <el-form-item :label="L('Recipients', '收件人邮箱')">
            <el-input v-model="form.smtp_to" :placeholder="L('Comma-separated emails, e.g. sec@a.com,ops@b.com', '多个收件邮箱用英文逗号分隔，如 a@qq.com,b@163.com')" />
          </el-form-item>
        </template>

        <!-- 6~8. DingTalk / Feishu / Generic Webhook -->
        <template v-else>
          <el-form-item label="Webhook URL">
            <el-input v-model="form.webhook_url" placeholder="https://..." />
          </el-form-item>
          <el-form-item :label="L('Signing Secret', '加签密钥 Secret')">
            <el-input
              v-model="form.secret"
              type="password"
              show-password
              :placeholder="editingId ? L('Leave blank to keep existing secret', '留空保持原密钥不变') : L('Optional, encrypted with AES-256-GCM', '选填，将使用 AES-256-GCM 加密存储')"
            />
          </el-form-item>
        </template>

        <el-form-item :label="L('Allow Private LAN', '允许局域网内网地址')">
          <el-switch v-model="form.allow_lan" />
          <span style="margin-left:8px;font-size:12px;color:#94a3b8">
            {{ L('Enable for self-hosted LAN Gotify / ntfy / Bark / SMTP servers', '若推送至家庭 NAS / 局域网自建的 Gotify、ntfy、Bark 或邮局请开启') }}
          </span>
        </el-form-item>

        <el-form-item :label="L('Min Alert Level', '最低推送等级')">
          <el-select v-model="form.minLevel">
            <el-option v-for="lv in ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']" :key="lv" :label="lv" :value="lv" />
          </el-select>
        </el-form-item>
        <el-form-item :label="L('Min Risk Score', '最低风险评分')"><el-input-number v-model="form.minRiskScore" :min="0" :max="100" /></el-form-item>
        <el-form-item :label="L('Cooldown (sec)', '重复抑制冷却(秒)')"><el-input-number v-model="form.cooldown_seconds" :min="0" :max="3600" /></el-form-item>
        <el-form-item :label="L('Enabled', '启用渠道')"><el-switch v-model="form.enabled" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">{{ L('Cancel', '取消') }}</el-button>
        <el-button type="primary" @click="saveChannel">{{ L('Save Channel', '保存配置') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api, notifyError } from '../api/client'
import { L } from '../i18n'
import { formatTime } from '../utils/format'

const loading = ref(false)
const channels = ref<any[]>([])
const logs = ref<any[]>([])
const logStatus = ref('')
const dialogVisible = ref(false)
const editingId = ref<number | null>(null)

const form = reactive({
  name: '',
  channel_type: 'bark',
  webhook_url: '',
  secret: '',
  allow_lan: false,
  proxy_url: '',
  bark_server: 'https://api.day.app',
  bark_level: 'timeSensitive',
  bark_sound: '',
  tg_api_base: 'https://api.telegram.org',
  tg_chat_id: '',
  tg_topic_id: '',
  ntfy_server: 'https://ntfy.sh',
  ntfy_topic: '',
  gotify_server: '',
  smtp_host: 'smtp.gmail.com',
  smtp_port: '587',
  smtp_tls: 'starttls',
  smtp_user: '',
  smtp_to: '',
  minLevel: 'MEDIUM',
  minRiskScore: 0,
  cooldown_seconds: 60,
  enabled: true
})

function channelTypeLabel(t: string) {
  switch (t) {
    case 'bark':
      return 'Bark (iOS)'
    case 'telegram':
      return 'Telegram'
    case 'ntfy':
      return 'ntfy'
    case 'gotify':
      return 'Gotify'
    case 'email':
      return L('Email SMTP', '邮件 SMTP')
    case 'dingtalk':
      return L('DingTalk', '钉钉')
    case 'feishu':
      return L('Feishu', '飞书')
    default:
      return 'Webhook'
  }
}

function channelTagType(t: string): 'primary' | 'success' | 'warning' | 'info' | 'danger' {
  switch (t) {
    case 'bark':
    case 'ntfy':
    case 'gotify':
      return 'success'
    case 'email':
      return 'warning'
    case 'telegram':
      return 'primary'
    default:
      return 'info'
  }
}

function applyMailPreset(host: string, port: string, tls: string) {
  form.smtp_host = host
  form.smtp_port = port
  form.smtp_tls = tls
}

async function loadAll() {
  loading.value = true
  try {
    channels.value = await api.listChannels()
    await loadLogs()
  } catch (e) {
    notifyError(e, L('Failed to load notification channels', '加载通知配置失败'))
  } finally {
    loading.value = false
  }
}

async function loadLogs() {
  const res = await api.listNotifyLogs({ page: 1, page_size: 40, status: logStatus.value })
  logs.value = res.items || []
}

function openCreate() {
  editingId.value = null
  Object.assign(form, {
    name: '',
    channel_type: 'bark',
    webhook_url: '',
    secret: '',
    allow_lan: false,
    proxy_url: '',
    bark_server: 'https://api.day.app',
    bark_level: 'timeSensitive',
    bark_sound: '',
    tg_api_base: 'https://api.telegram.org',
    tg_chat_id: '',
    tg_topic_id: '',
    ntfy_server: 'https://ntfy.sh',
    ntfy_topic: '',
    gotify_server: '',
    smtp_host: 'smtp.gmail.com',
    smtp_port: '587',
    smtp_tls: 'starttls',
    smtp_user: '',
    smtp_to: '',
    minLevel: 'MEDIUM',
    minRiskScore: 0,
    cooldown_seconds: 60,
    enabled: true
  })
  dialogVisible.value = true
}

function openEdit(row: any) {
  editingId.value = row.id
  const rule = (row.rules && row.rules[0]) || {}
  const hdr = row.headers || {}
  Object.assign(form, {
    name: row.name,
    channel_type: row.channel_type,
    webhook_url: row.masked_url,
    secret: '',
    allow_lan: hdr.allow_lan === 'true',
    proxy_url: hdr.proxy_url || '',
    bark_server: hdr.bark_server || 'https://api.day.app',
    bark_level: hdr.bark_level || 'timeSensitive',
    bark_sound: hdr.bark_sound || '',
    tg_api_base: hdr.tg_api_base || 'https://api.telegram.org',
    tg_chat_id: hdr.tg_chat_id || '',
    tg_topic_id: hdr.tg_topic_id || '',
    ntfy_server: hdr.ntfy_server || 'https://ntfy.sh',
    ntfy_topic: hdr.ntfy_topic || '',
    gotify_server: hdr.gotify_server || '',
    smtp_host: hdr.smtp_host || 'smtp.gmail.com',
    smtp_port: hdr.smtp_port || '587',
    smtp_tls: hdr.smtp_tls || 'starttls',
    smtp_user: hdr.smtp_user || '',
    smtp_to: hdr.smtp_to || '',
    minLevel: rule.min_alert_level || 'MEDIUM',
    minRiskScore: rule.min_risk_score || 0,
    cooldown_seconds: row.cooldown_seconds,
    enabled: row.enabled
  })
  dialogVisible.value = true
}

async function saveChannel() {
  const headers: Record<string, string> = {
    allow_lan: form.allow_lan ? 'true' : 'false'
  }
  switch (form.channel_type) {
    case 'bark':
      headers.bark_server = form.bark_server.trim()
      headers.bark_level = form.bark_level
      headers.bark_sound = form.bark_sound.trim()
      break
    case 'telegram':
      headers.tg_api_base = form.tg_api_base.trim()
      headers.tg_chat_id = form.tg_chat_id.trim()
      headers.tg_topic_id = form.tg_topic_id.trim()
      if (form.proxy_url.trim()) headers.proxy_url = form.proxy_url.trim()
      break
    case 'ntfy':
      headers.ntfy_server = form.ntfy_server.trim()
      headers.ntfy_topic = form.ntfy_topic.trim()
      break
    case 'gotify':
      headers.gotify_server = form.gotify_server.trim()
      if (/^https?:\/\/(192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)/.test(headers.gotify_server)) {
        headers.allow_lan = 'true'
      }
      break
    case 'email':
      headers.smtp_host = form.smtp_host.trim()
      headers.smtp_port = String(form.smtp_port).trim()
      headers.smtp_tls = form.smtp_tls
      headers.smtp_user = form.smtp_user.trim()
      headers.smtp_from = form.smtp_user.trim()
      headers.smtp_to = form.smtp_to.trim()
      break
  }

  const payload = {
    name: form.name,
    channel_type: form.channel_type,
    webhook_url: form.webhook_url,
    secret: form.secret,
    headers,
    cooldown_seconds: form.cooldown_seconds,
    enabled: form.enabled,
    rules: [
      {
        name: 'Default Rule',
        min_alert_level: form.minLevel,
        min_risk_score: form.minRiskScore,
        enabled: true
      }
    ]
  }
  try {
    if (editingId.value) {
      await api.updateChannel(editingId.value, payload)
      ElMessage.success(L('Channel updated', '通知渠道已更新'))
    } else {
      await api.createChannel(payload)
      ElMessage.success(L('Channel created', '通知渠道已创建'))
    }
    dialogVisible.value = false
    await loadAll()
  } catch (e) {
    notifyError(e, L('Failed to save channel', '保存通知渠道失败'))
  }
}

async function testSend(id: number) {
  try {
    const res = await api.testChannel(id)
    if (res.status === 'success') {
      ElMessage.success(L('Test notification delivered! Check your device/inbox.', '测试推送已成功送达！请查看手机或邮箱'))
    } else {
      ElMessage.warning(L(`Test executed, status: ${res.status} (${res.error_message || ''})`, `测试已执行，当前状态: ${res.status} (${res.error_message || ''})`))
    }
    await loadLogs()
  } catch (e) {
    notifyError(e, L('Test push failed', '发送测试通知失败'))
  }
}

async function retryLog(id: number) {
  try {
    const res = await api.retryNotifyLog(id)
    ElMessage.info(L(`Retry finished, status: ${res.status}`, `重试完成，状态: ${res.status}`))
    await loadLogs()
  } catch (e) {
    notifyError(e, L('Retry failed', '重试失败'))
  }
}

async function removeChannel(row: any) {
  try {
    await ElMessageBox.confirm(
      L(`Delete notification channel [${row.name}]?`, `确认删除通知渠道 [${row.name}] 吗？`),
      L('Confirm Deletion', '删除确认'),
      { type: 'warning' }
    )
    await api.deleteChannel(row.id)
    ElMessage.success(L('Channel deleted', '已删除渠道'))
    await loadAll()
  } catch (e) {
    if (e !== 'cancel') notifyError(e, L('Delete failed', '删除失败'))
  }
}

onMounted(loadAll)
</script>
