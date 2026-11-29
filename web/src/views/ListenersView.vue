<template>
  <div>
    <div class="soc-page-header">
      <h2 class="soc-page-title">{{ L('Remote Honeypot Listeners & Web Decoy Pages', '探针蜜罐监听器远程管理') }}</h2>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
        <el-select v-model="probeFilter" :placeholder="L('All Probes', '全部探针节点')" clearable size="small" style="width:205px" @change="loadList">
          <el-option v-for="p in probes" :key="p.probe_id" :label="`${p.probe_name} (${p.ip_address})`" :value="p.probe_id" />
        </el-select>
        <el-button size="small" type="success" plain @click="openWebPageDialog()">
          {{ L('Web Decoy Page (HTML)', 'Web 诱捕页面配置 (HTML)') }}
        </el-button>
        <el-button size="small" type="primary" @click="openCreate">{{ L('+ Add Listener', '向探针新增监听器') }}</el-button>
        <el-button size="small" @click="loadList">{{ L('Refresh', '刷新状态') }}</el-button>
      </div>
    </div>

    <div class="soc-card" v-loading="loading">
      <el-table :data="list" size="small" :empty-text="L('No probe listeners yet (listeners sync automatically once a probe connects to 50006)', '暂无探针监听器记录 (探针接入 50006 后会自动同步其默认监听端口)')">
        <el-table-column :label="L('Probe', '所属探针')" width="150" show-overflow-tooltip>
          <template #default="{ row }">
            <el-tag size="small" type="info">{{ row.probe_name || row.probe_id }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="name" :label="L('Listener Name', '监听器名称')" min-width="145" />
        <el-table-column :label="L('Listen Addr', '监听地址')" width="140">
          <template #default="{ row }">
            <span class="soc-mono">{{ row.bind_ip }}:{{ row.port }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="protocol" :label="L('Protocol', '协议')" width="85">
          <template #default="{ row }">{{ String(row.protocol).toUpperCase() }}</template>
        </el-table-column>
        <el-table-column prop="service_name" :label="L('Service', '服务标识')" width="105" />
        <el-table-column :label="L('Status', '运行状态')" width="135">
          <template #default="{ row }">
            <el-tag size="small" :type="statusTag(row.status)">{{ row.status }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="L('Simulated Banner / Web Decoy', '模拟 Banner / Web 诱饵')" min-width="200" show-overflow-tooltip>
          <template #default="{ row }">
            <span>{{ row.banner }}</span>
            <el-tag
              v-if="(row.protocol === 'http' || row.protocol === 'https') && row.custom_page_name"
              size="small"
              type="warning"
              style="margin-left:6px"
            >
              {{ L('Port HTML', '独立页') }}: {{ row.custom_page_name }}
            </el-tag>
            <el-tag
              v-else-if="(row.protocol === 'http' || row.protocol === 'https') && globalCustomFileName"
              size="small"
              type="success"
              style="margin-left:6px"
            >
              {{ L('Global HTML', '全局页') }}: {{ globalCustomFileName }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="total_connections" :label="L('Conns', '累计连接')" width="85" />
        <el-table-column prop="total_events" :label="L('Events', '捕获事件')" width="85" />
        <el-table-column :label="L('Started At / Error', '启动时间 / 异常')" min-width="155" show-overflow-tooltip>
          <template #default="{ row }">
            <span v-if="row.last_error" style="color:#f87171">{{ row.last_error }}</span>
            <span v-else>{{ formatTime(row.started_at) }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="L('Remote Actions', '远程控制')" width="265" fixed="right">
          <template #default="{ row }">
            <el-button v-if="row.status !== 'Running'" link type="success" @click="doAction('start', row)">{{ L('Start', '启动') }}</el-button>
            <el-button v-else link type="warning" @click="doAction('stop', row)">{{ L('Stop', '停止') }}</el-button>
            <el-button link type="primary" @click="doAction('restart', row)">{{ L('Restart', '重启') }}</el-button>
            <el-button
              v-if="row.protocol === 'http' || row.protocol === 'https'"
              link
              type="success"
              @click="openWebPageDialog(row)"
            >
              {{ L('HTML Page', 'HTML页面') }}
            </el-button>
            <el-button link type="primary" @click="openEdit(row)">{{ L('Edit', '编辑') }}</el-button>
            <el-button link type="danger" @click="doDelete(row)">{{ L('Delete', '删除') }}</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <!-- Create / Edit Listener Dialog -->
    <el-dialog v-model="dialogVisible" :title="editingId ? L('Edit Probe Listener', '修改探针监听器') : L('Add Listener to Probe', '向探针下发新增监听器')" width="550px">
      <el-form :model="form" label-width="125px">
        <el-form-item :label="L('Target Probe', '目标探针')">
          <el-select v-model="form.probe_id" :disabled="!!editingId" style="width:100%" :placeholder="L('Select target probe', '选择目标探针节点')">
            <el-option v-for="p in probes" :key="p.probe_id" :label="`${p.probe_name} (${p.ip_address})`" :value="p.probe_id" />
          </el-select>
        </el-form-item>
        <el-form-item :label="L('Listener Name', '监听器名称')"><el-input v-model="form.name" :placeholder="L('e.g. Web Admin Portal Honeypot', '例如: 内网 Web 管理台诱捕节点')" /></el-form-item>
        <el-form-item :label="L('Bind IP', '绑定 IP')"><el-input v-model="form.bind_ip" placeholder="0.0.0.0" /></el-form-item>
        <el-form-item :label="L('Port', '监听端口')"><el-input-number v-model="form.port" :min="1" :max="65535" style="width:100%" /></el-form-item>
        <el-form-item :label="L('Protocol', '协议类型')">
          <el-select v-model="form.protocol" style="width:100%">
            <el-option v-for="p in ['ftp', 'ssh', 'http', 'https', 'smb', 'mssql', 'mysql', 'postgresql', 'oracle', 'rdp', 'redis', 'nacos']" :key="p" :label="p.toUpperCase()" :value="p" />
          </el-select>
        </el-form-item>
        <el-form-item :label="L('Service Name', '服务名称')"><el-input v-model="form.service_name" :placeholder="L('e.g. HTTP / HTTPS', '例如: HTTP / HTTPS')" /></el-form-item>
        <el-form-item :label="L('Custom Banner', '自定义 Banner')"><el-input v-model="form.banner" :placeholder="L('e.g. nginx/1.24.0', '协议握手返回标识 (如 nginx/1.24.0)')" /></el-form-item>
        <el-form-item :label="L('Policy JSON', '模拟策略 JSON')"><el-input v-model="form.simulation_policy" type="textarea" :rows="2" /></el-form-item>
        <el-form-item v-if="form.protocol === 'http' || form.protocol === 'https'" :label="L('Web Decoy', 'Web 诱捕页')">
          <div style="font-size:12px;color:#94a3b8;line-height:1.5">
            {{
              L(
                'Uses the global simulated Admin Login page by default. After saving, click "HTML Page" in the row to upload a dedicated single-page .html decoy for this port.',
                '默认自动使用全局仿真管理员登录页面；保存监听器后也可在列表点击「HTML页面」为该端口单独上传自定义 .html 页面。'
              )
            }}
          </div>
        </el-form-item>
        <el-form-item :label="L('Enabled', '启用状态')"><el-switch v-model="form.enabled" /></el-form-item>
        <el-form-item :label="L('Auto Start', '随探针自启')"><el-switch v-model="form.auto_start" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">{{ L('Cancel', '取消') }}</el-button>
        <el-button type="primary" :loading="saving" @click="saveListener">{{ L('Save & Sync to Probe', '保存并同步探针') }}</el-button>
      </template>
    </el-dialog>

    <!-- HTTP / HTTPS Single-Page HTML Upload & Sandboxed Preview Dialog -->
    <el-dialog
      v-model="webDialogVisible"
      :title="webTargetTitle"
      width="820px"
      destroy-on-close
    >
      <div v-loading="webLoading">
        <el-alert
          type="info"
          :closable="false"
          show-icon
          style="margin-bottom:14px"
        >
          <template #title>
            <span>
              {{
                L(
                  `Probe Security Isolation: Single HTML file capped at ${maxHtmlSizeKB} KB (inline styles/icons recommended). Served 100% from memory with zero filesystem path mapping (immune to directory traversal & SSTI), capturing login usernames while redacting passwords.`,
                  `探针端安全隔离机制：单个 HTML 页面上限 ${maxHtmlSizeKB} KB（建议将样式与小图标内联在单文件内）。探针采用纯内存零磁盘路径映射响应请求（免疫目录穿越与模板注入），自动捕获表单登录账号并对提交密码强制脱敏。`
                )
              }}
            </span>
          </template>
        </el-alert>

        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-bottom:14px;padding:10px 14px;background:rgba(15,23,42,0.55);border:1px solid #1e293b;border-radius:8px">
          <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
            <span style="color:#94a3b8;font-size:13px">{{ L('Active Page:', '当前生效页面：') }}</span>
            <el-tag v-if="webPageState.is_default" type="info" size="small">
              {{
                webScope === 'global'
                  ? L('Built-in Simulated Admin Login Page', '内置默认仿真管理员登录页')
                  : L('Inheriting Global / Built-in Page', '未单独定制 (跟随全局/默认登录页)')
              }}
            </el-tag>
            <el-tag v-else type="success" size="small">
              {{ L('Custom HTML:', '自定义页面：') }} {{ webPageState.file_name }}
            </el-tag>
            <span class="soc-mono" style="font-size:12px;color:#64748b">
              {{ (webPageState.size_bytes / 1024).toFixed(1) }} KB · SHA256: {{ webPageState.content_sha256 || '-' }}
            </span>
          </div>

          <div style="display:flex;gap:8px;align-items:center">
            <input
              ref="htmlFileInput"
              type="file"
              accept=".html,.htm,text/html"
              style="display:none"
              @change="onHtmlFilePicked"
            />
            <el-button size="small" type="primary" @click="triggerFilePick">
              {{ L('Upload Local .html File', '选择本地 .html 文件上传') }}
            </el-button>
            <el-button size="small" @click="showSourceEditor = !showSourceEditor">
              {{ showSourceEditor ? L('Hide HTML Source', '隐藏 HTML 源码') : L('View / Edit Source', '查看/微调源码') }}
            </el-button>
          </div>
        </div>

        <div v-if="pendingFile" style="margin-bottom:12px;font-size:12px;color:#38bdf8">
          {{ L('Staged file:', '已载入待保存文件：') }} <b>{{ pendingFile.name }}</b> ({{ (pendingFile.size / 1024).toFixed(1) }} KB) —
          {{ L('Verify preview below and click "Save & Sync to Probes".', '确认下方预览无误后请点击右下角「保存并同步探针」生效。') }}
        </div>

        <div v-if="showSourceEditor" style="margin-bottom:14px">
          <div style="display:flex;justify-content:space-between;margin-bottom:6px;font-size:12px;color:#94a3b8">
            <span>{{ L('File Name:', '文件名：') }} <el-input v-model="webPageState.file_name" size="small" style="width:240px;display:inline-block" /></span>
            <span>{{ L('Size:', '当前字节数：') }} {{ htmlByteLength }} / {{ maxHtmlSizeKB * 1024 }} Bytes</span>
          </div>
          <el-input
            v-model="webPageState.html_content"
            type="textarea"
            :rows="8"
            placeholder="<!DOCTYPE html><html>..."
            style="font-family:Consolas,monospace;font-size:12px"
            @input="onManualSourceEdit"
          />
        </div>

        <div style="margin-bottom:6px;display:flex;justify-content:space-between;align-items:center;font-size:12px;color:#94a3b8">
          <span>{{ L('Sandboxed Preview (strict sandbox="" disables script execution & external requests to prevent XSS)', '静态沙箱安全预览（开启严格 sandbox="" 隔离，禁用脚本执行与外联请求，防止预览触发 XSS）') }}</span>
          <span>HTTP 200 · text/html; charset=utf-8</span>
        </div>
        <div style="border:1px solid #334155;border-radius:8px;overflow:hidden;background:#0f172a;height:380px">
          <iframe
            sandbox=""
            referrerpolicy="no-referrer"
            :srcdoc="webPageState.html_content"
            style="width:100%;height:100%;border:none;background:#ffffff"
            title="Honeypot HTML Safe Preview"
          />
        </div>
      </div>

      <template #footer>
        <div style="display:flex;justify-content:space-between;width:100%">
          <div>
            <el-button
              v-if="!webPageState.is_default"
              type="danger"
              plain
              :loading="webSaving"
              @click="resetWebPage"
            >
              {{ webScope === 'global' ? L('Reset to Built-in Admin Login Page', '恢复内置默认管理员登录页') : L('Clear Port Override (Use Global)', '清除独立页面 (恢复跟随全局)') }}
            </el-button>
          </div>
          <div style="display:flex;gap:8px">
            <el-button @click="webDialogVisible = false">{{ L('Close', '关闭') }}</el-button>
            <el-button type="primary" :loading="webSaving" @click="saveWebPage">
              {{ L('Save & Sync to Probes', '保存并同步探针') }}
            </el-button>
          </div>
        </div>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api, notifyError } from '../api/client'
import { L } from '../i18n'
import { formatTime } from '../utils/format'

const route = useRoute()
const loading = ref(false)
const saving = ref(false)
const probes = ref<any[]>([])
const probeFilter = ref((route.query.probe_id as string) || '')
const list = ref<any[]>([])
const dialogVisible = ref(false)
const editingId = ref<number | null>(null)
const globalCustomFileName = ref('')

const form = reactive({
  probe_id: '',
  probe_name: '',
  name: '',
  bind_ip: '0.0.0.0',
  port: 18080,
  protocol: 'http',
  service_name: 'HTTP',
  banner: 'nginx/1.24.0',
  simulation_policy: '{}',
  enabled: true,
  auto_start: true
})

const webDialogVisible = ref(false)
const webLoading = ref(false)
const webSaving = ref(false)
const webScope = ref('global')
const webTargetRow = ref<any>(null)
const maxHtmlSizeKB = ref(512)
const showSourceEditor = ref(false)
const htmlFileInput = ref<HTMLInputElement | null>(null)
const pendingFile = ref<File | null>(null)

const webPageState = reactive({
  file_name: 'default-admin-login.html',
  html_content: '',
  content_sha256: '',
  size_bytes: 0,
  is_default: true
})

const webTargetTitle = computed(() => {
  if (webTargetRow.value) {
    const r = webTargetRow.value
    return L(
      `Port-Specific HTML Decoy — [${r.probe_name || r.probe_id}] ${String(r.protocol).toUpperCase()} :${r.port}`,
      `端口独立 HTML 诱捕页配置 — [${r.probe_name || r.probe_id}] ${String(r.protocol).toUpperCase()} :${r.port}`
    )
  }
  return L('Global Default HTTP / HTTPS Decoy Page (Single HTML)', 'HTTP / HTTPS 全局默认诱捕页面配置 (单页 HTML)')
})

const htmlByteLength = computed(() => new TextEncoder().encode(webPageState.html_content || '').length)

function statusTag(st: string) {
  if (st === 'Running') return 'success'
  if (st === 'Stopped') return 'info'
  if (st === 'Port Conflict' || st === 'Permission Denied') return 'warning'
  return 'danger'
}

async function loadList() {
  loading.value = true
  try {
    const [pRes, lRes, wpRes] = await Promise.all([
      api.listProbes(),
      api.listListeners(probeFilter.value),
      api.getWebHoneypotPage('global').catch(() => null)
    ])
    probes.value = pRes.items || []
    list.value = lRes || []
    if (wpRes?.page && !wpRes.page.is_default) {
      globalCustomFileName.value = wpRes.page.file_name || ''
    } else {
      globalCustomFileName.value = ''
    }
  } catch (e) {
    notifyError(e, L('Failed to load listeners', '加载监听器列表失败'))
  } finally {
    loading.value = false
  }
}

async function openWebPageDialog(row?: any) {
  pendingFile.value = null
  showSourceEditor.value = false
  if (row && row.probe_id && row.port) {
    webTargetRow.value = row
    webScope.value = `listener:${row.probe_id}:${row.port}`
  } else {
    webTargetRow.value = null
    webScope.value = 'global'
  }
  webDialogVisible.value = true
  webLoading.value = true
  try {
    const res = await api.getWebHoneypotPage(webScope.value)
    maxHtmlSizeKB.value = res.max_size_kb || 512
    const p = res.page || {}
    Object.assign(webPageState, {
      file_name: p.file_name || 'custom-login.html',
      html_content: p.html_content || '',
      content_sha256: p.content_sha256 || '',
      size_bytes: p.size_bytes || 0,
      is_default: !!p.is_default
    })
  } catch (e) {
    notifyError(e, L('Failed to load Web decoy page', '加载 Web 诱捕页面失败'))
  } finally {
    webLoading.value = false
  }
}

function triggerFilePick() {
  if (htmlFileInput.value) {
    htmlFileInput.value.value = ''
    htmlFileInput.value.click()
  }
}

async function onHtmlFilePicked(ev: Event) {
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  if (file.size > maxHtmlSizeKB.value * 1024) {
    ElMessage.error(
      L(
        `Single HTML file must not exceed ${maxHtmlSizeKB.value} KB (selected ${(file.size / 1024).toFixed(1)} KB)`,
        `单个 HTML 文件不能超过 ${maxHtmlSizeKB.value} KB（当前 ${(file.size / 1024).toFixed(1)} KB）`
      )
    )
    return
  }
  try {
    const text = await file.text()
    pendingFile.value = file
    webPageState.file_name = file.name
    webPageState.html_content = text
    webPageState.size_bytes = file.size
  } catch (e) {
    notifyError(e, L('Failed to read HTML file', '读取本地 HTML 文件失败'))
  }
}

function onManualSourceEdit() {
  pendingFile.value = null
  webPageState.size_bytes = htmlByteLength.value
  if (webPageState.file_name === 'default-admin-login.html') {
    webPageState.file_name = 'custom-login.html'
  }
}

async function saveWebPage() {
  if (!webPageState.html_content.trim()) {
    ElMessage.warning(L('HTML content must not be empty', 'HTML 页面内容不能为空'))
    return
  }
  if (htmlByteLength.value > maxHtmlSizeKB.value * 1024) {
    ElMessage.error(L(`HTML exceeds max size of ${maxHtmlSizeKB.value} KB`, `HTML 内容超过最大限制 ${maxHtmlSizeKB.value} KB`))
    return
  }
  webSaving.value = true
  try {
    let saved: any
    if (pendingFile.value) {
      saved = await api.uploadWebHoneypotFile(pendingFile.value, webScope.value)
    } else {
      saved = await api.saveWebHoneypotHTML({
        scope: webScope.value,
        file_name: webPageState.file_name || 'custom-login.html',
        html_content: webPageState.html_content
      })
    }
    pendingFile.value = null
    Object.assign(webPageState, {
      file_name: saved.file_name,
      html_content: saved.html_content || webPageState.html_content,
      content_sha256: saved.content_sha256,
      size_bytes: saved.size_bytes,
      is_default: false
    })
    ElMessage.success(
      L(
        'HTML decoy saved! Probes will verify and hot-reload it on the next heartbeat.',
        'HTML 诱捕页面已保存，探针将在下一次心跳（数秒内）自动校验并热更新生效'
      )
    )
    await loadList()
  } catch (e) {
    notifyError(e, L('Failed to save HTML decoy page', '保存 HTML 诱捕页面失败'))
  } finally {
    webSaving.value = false
  }
}

async function resetWebPage() {
  try {
    await ElMessageBox.confirm(
      webScope.value === 'global'
        ? L(
            'Revert to the built-in simulated Admin Login page across all HTTP/HTTPS probes without custom port overrides?',
            '确认恢复为系统内置的默认仿真管理员登录页面吗？所有未单独定制页面的 HTTP/HTTPS 探针将自动同步恢复。'
          )
        : L(
            'Clear this port override and inherit the global decoy page?',
            '确认清除该端口的独立 HTML 页面并恢复跟随全局页面吗？'
          ),
      L('Confirm Reset', '确认恢复默认'),
      { type: 'warning' }
    )
    webSaving.value = true
    const res = await api.resetWebHoneypotPage(webScope.value)
    pendingFile.value = null
    const p = res?.page || {}
    Object.assign(webPageState, {
      file_name: p.file_name || 'default-admin-login.html',
      html_content: p.html_content || '',
      content_sha256: p.content_sha256 || '',
      size_bytes: p.size_bytes || 0,
      is_default: true
    })
    ElMessage.success(L('Reverted to default page! Syncing to probes...', '已恢复默认页面，探针将在数秒内自动同步'))
    await loadList()
  } catch (e) {
    if (e !== 'cancel') notifyError(e, L('Failed to reset page', '恢复默认页面失败'))
  } finally {
    webSaving.value = false
  }
}

function openCreate() {
  editingId.value = null
  const defaultProbe = probeFilter.value || (probes.value[0]?.probe_id ?? '')
  Object.assign(form, {
    probe_id: defaultProbe,
    probe_name: probes.value.find((p) => p.probe_id === defaultProbe)?.probe_name || '',
    name: '', bind_ip: '0.0.0.0', port: 18080, protocol: 'http',
    service_name: 'HTTP-Custom', banner: 'nginx/1.24.0', simulation_policy: '{}', enabled: true, auto_start: true
  })
  dialogVisible.value = true
}

function openEdit(row: any) {
  editingId.value = row.id
  Object.assign(form, {
    probe_id: row.probe_id, probe_name: row.probe_name,
    name: row.name, bind_ip: row.bind_ip, port: row.port, protocol: row.protocol,
    service_name: row.service_name, banner: row.banner, simulation_policy: row.simulation_policy || '{}',
    enabled: row.enabled, auto_start: row.auto_start
  })
  dialogVisible.value = true
}

async function saveListener() {
  const targetProbe = probes.value.find((p) => p.probe_id === form.probe_id)
  if (targetProbe) form.probe_name = targetProbe.probe_name
  saving.value = true
  try {
    if (editingId.value) {
      await api.updateListener(editingId.value, { ...form })
      ElMessage.success(L('Listener updated and queued for probe sync', '已保存并将配置指令下发至探针'))
    } else {
      await api.createListener({ ...form })
      ElMessage.success(L('Listener created and queued for probe sync', '已创建并将监听器下发至探针'))
    }
    dialogVisible.value = false
    await loadList()
  } catch (e) {
    notifyError(e, L('Failed to save listener', '保存监听器失败'))
  } finally {
    saving.value = false
  }
}

async function doAction(act: 'start' | 'stop' | 'restart', row: any) {
  try {
    if (act === 'start') await api.startListener(row.id)
    else if (act === 'stop') await api.stopListener(row.id)
    else await api.restartListener(row.id)
    ElMessage.success(L('Command queued; probe will execute on next heartbeat', '远程指令已加入心跳队列，探针将在数秒内执行'))
  } catch (e) {
    notifyError(e, L('Command failed', '指令下发失败'))
  } finally {
    await loadList()
  }
}

async function doDelete(row: any) {
  try {
    await ElMessageBox.confirm(
      L(`Delete listener [${row.name} (${row.port})] on probe [${row.probe_name}]?`, `确认删除探针 [${row.probe_name}] 上的监听器 [${row.name} (${row.port})] 吗？`),
      L('Confirm Deletion', '确认删除'),
      { type: 'warning' }
    )
    await api.deleteListener(row.id)
    ElMessage.success(L('Delete command queued', '删除指令已下发'))
    await loadList()
  } catch (e) {
    if (e !== 'cancel') notifyError(e, L('Delete failed', '删除失败'))
  }
}

onMounted(loadList)
</script>
