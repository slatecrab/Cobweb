<template>
  <div>
    <div class="soc-page-header">
      <h2 class="soc-page-title">行为检测规则与可信扫描白名单</h2>
      <div style="display:flex;gap:8px">
        <el-button v-if="activeTab === 'rules'" size="small" type="primary" @click="openCreateRule">+ 新增自定义检测规则</el-button>
        <el-button v-else size="small" type="success" @click="openCreateWL">+ 添加可信白名单 IP / 网段</el-button>
        <el-button size="small" @click="reloadCurrent">刷新数据</el-button>
      </div>
    </div>

    <el-tabs v-model="activeTab" class="soc-card">
      <el-tab-pane label="行为检测与关联规则" name="rules">
        <el-table :data="rules" size="small" v-loading="loadingRules">
          <el-table-column prop="name" label="规则名称" min-width="165" />
          <el-table-column prop="rule_type" label="规则类型" width="155" />
          <el-table-column label="时间窗口 / 阈值" width="140">
            <template #default="{ row }">{{ row.window_seconds }}s / ≥{{ row.threshold }}</template>
          </el-table-column>
          <el-table-column label="事件等级" width="95">
            <template #default="{ row }">
              <el-tag size="small" :type="levelTagType(row.event_level)">{{ row.event_level }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="risk_score" label="风险分值" width="90" />
          <el-table-column prop="cooldown_seconds" label="冷却(s)" width="85" />
          <el-table-column label="告警 / 聚合" width="110">
            <template #default="{ row }">
              {{ row.generate_alert ? '告警' : '仅记录' }} / {{ row.aggregate_enabled ? '聚合' : '独立' }}
            </template>
          </el-table-column>
          <el-table-column prop="description" label="规则描述" min-width="210" show-overflow-tooltip />
          <el-table-column label="启用" width="80">
            <template #default="{ row }">
              <el-switch v-model="row.enabled" @change="toggleEnableRule(row)" />
            </template>
          </el-table-column>
          <el-table-column label="操作" width="120" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" @click="openEditRule(row)">编辑</el-button>
              <el-button v-if="!row.is_builtin" link type="danger" @click="removeRule(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane :label="`内网可信 IP / 运维漏扫白名单 (${whitelist.length})`" name="whitelist">
        <div style="font-size:12px;color:#94a3b8;margin-bottom:12px">
          用于过滤可信安全扫描器（如 Nessus / 绿盟）、NAS / 路由器存活监控（Zabbix / Prometheus）或自用设备。新增或修改后将通过 50006 加密心跳自动实时下发至所有在线探针。
        </div>
        <el-table :data="whitelist" size="small" v-loading="loadingWL" empty-text="暂未配置白名单条目，点击右上角添加内网漏扫或监控 IP">
          <el-table-column prop="ip_or_cidr" label="可信 IP / CIDR 网段" width="210">
            <template #default="{ row }">
              <span class="soc-mono" style="color:#38bdf8;font-weight:600">{{ row.ip_or_cidr }}</span>
            </template>
          </el-table-column>
          <el-table-column prop="name" label="资产备注名称" min-width="200" />
          <el-table-column label="命中处置策略" width="260">
            <template #default="{ row }">
              <el-tag v-if="row.mode === 'ignore'" size="small" type="info" effect="dark">完全忽略 (不记日志、不告警)</el-tag>
              <el-tag v-else size="small" type="success" effect="plain">仅记 INFO 日志 (不加风险分、不发告警)</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="更新时间" width="165">
            <template #default="{ row }">{{ formatTime(row.updated_at) }}</template>
          </el-table-column>
          <el-table-column label="启用" width="85">
            <template #default="{ row }">
              <el-switch v-model="row.enabled" @change="toggleEnableWL(row)" />
            </template>
          </el-table-column>
          <el-table-column label="操作" width="120" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" @click="openEditWL(row)">编辑</el-button>
              <el-button link type="danger" @click="removeWL(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>

    <!-- 检测规则弹窗 -->
    <el-dialog v-model="ruleDialogVisible" :title="editingRuleId ? '编辑检测规则' : '新建自定义检测规则'" width="580px">
      <el-form :model="ruleForm" label-width="115px">
        <el-form-item label="规则名称"><el-input v-model="ruleForm.name" /></el-form-item>
        <el-form-item label="规则描述"><el-input v-model="ruleForm.description" /></el-form-item>
        <el-form-item label="时间窗口(秒)"><el-input-number v-model="ruleForm.window_seconds" :min="5" :max="86400" /></el-form-item>
        <el-form-item label="触发阈值"><el-input-number v-model="ruleForm.threshold" :min="1" :max="10000" /></el-form-item>
        <el-form-item label="事件等级">
          <el-select v-model="ruleForm.event_level">
            <el-option v-for="lv in ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']" :key="lv" :label="lv" :value="lv" />
          </el-select>
        </el-form-item>
        <el-form-item label="风险增加分值"><el-input-number v-model="ruleForm.risk_score" :min="0" :max="100" /></el-form-item>
        <el-form-item label="告警冷却(秒)"><el-input-number v-model="ruleForm.cooldown_seconds" :min="0" :max="86400" /></el-form-item>
        <el-form-item v-if="ruleForm.rule_type === 'custom'" label="自定义匹配条件">
          <el-input
            v-model="ruleForm.conditionText"
            type="textarea"
            :rows="3"
            placeholder='{"uri_contains":"/actuator","user_agent_contains":"nuclei","keyword":"jndi"}'
          />
        </el-form-item>
        <el-form-item label="生成安全告警"><el-switch v-model="ruleForm.generate_alert" /></el-form-item>
        <el-form-item label="开启事件聚合"><el-switch v-model="ruleForm.aggregate_enabled" /></el-form-item>
        <el-form-item label="启用该规则"><el-switch v-model="ruleForm.enabled" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="ruleDialogVisible = false">取消</el-button>
        <el-button type="primary" @click="saveRule">保存规则</el-button>
      </template>
    </el-dialog>

    <!-- 可信白名单弹窗 -->
    <el-dialog v-model="wlDialogVisible" :title="editingWLId ? '编辑可信白名单' : '添加可信白名单 IP / CIDR'" width="520px">
      <el-form :model="wlForm" label-width="115px">
        <el-form-item label="IP 或 CIDR 网段">
          <el-input v-model="wlForm.ip_or_cidr" placeholder="例如: 10.10.20.5 或 192.168.100.0/24" />
        </el-form-item>
        <el-form-item label="资产备注名称">
          <el-input v-model="wlForm.name" placeholder="例如: 安全部绿盟漏扫器 / Zabbix 存活监控" />
        </el-form-item>
        <el-form-item label="命中处置策略">
          <el-radio-group v-model="wlForm.mode">
            <el-radio value="log_only">仅记 INFO 日志 (不计风险分、不触发告警推送)</el-radio>
            <el-radio value="ignore" style="margin-top:6px">完全忽略 (直接丢弃，不写数据库、不告警)</el-radio>
          </el-radio-group>
        </el-form-item>
        <el-form-item label="立即启用">
          <el-switch v-model="wlForm.enabled" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="wlDialogVisible = false">取消</el-button>
        <el-button type="success" @click="saveWL">保存并下发探针</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api, notifyError } from '../api/client'
import { formatTime, levelTagType } from '../utils/format'

const activeTab = ref('rules')
const loadingRules = ref(false)
const loadingWL = ref(false)
const rules = ref<any[]>([])
const whitelist = ref<any[]>([])

const ruleDialogVisible = ref(false)
const editingRuleId = ref<number | null>(null)
const ruleForm = reactive({
  name: '',
  description: '',
  rule_type: 'custom',
  window_seconds: 60,
  threshold: 1,
  event_level: 'HIGH',
  risk_score: 15,
  cooldown_seconds: 180,
  generate_alert: true,
  aggregate_enabled: true,
  enabled: true,
  conditionText: '{"keyword":"nmap"}'
})

const wlDialogVisible = ref(false)
const editingWLId = ref<number | null>(null)
const wlForm = reactive({
  ip_or_cidr: '',
  name: '',
  mode: 'log_only',
  enabled: true
})

async function loadRules() {
  loadingRules.value = true
  try {
    rules.value = await api.listRules()
  } catch (e) {
    notifyError(e, '加载检测规则失败')
  } finally {
    loadingRules.value = false
  }
}

async function loadWhitelist() {
  loadingWL.value = true
  try {
    whitelist.value = (await api.listWhitelist()) || []
  } catch (e) {
    notifyError(e, '加载白名单失败')
  } finally {
    loadingWL.value = false
  }
}

function reloadCurrent() {
  loadRules()
  loadWhitelist()
}

function openCreateRule() {
  editingRuleId.value = null
  Object.assign(ruleForm, {
    name: '', description: '', rule_type: 'custom', window_seconds: 60, threshold: 1,
    event_level: 'HIGH', risk_score: 15, cooldown_seconds: 180,
    generate_alert: true, aggregate_enabled: true, enabled: true, conditionText: '{"uri_contains":"/admin"}'
  })
  ruleDialogVisible.value = true
}

function openEditRule(row: any) {
  editingRuleId.value = row.id
  Object.assign(ruleForm, {
    name: row.name, description: row.description, rule_type: row.rule_type,
    window_seconds: row.window_seconds, threshold: row.threshold, event_level: row.event_level,
    risk_score: row.risk_score, cooldown_seconds: row.cooldown_seconds,
    generate_alert: row.generate_alert, aggregate_enabled: row.aggregate_enabled,
    enabled: row.enabled, conditionText: JSON.stringify(row.condition || {})
  })
  ruleDialogVisible.value = true
}

async function saveRule() {
  let cond = {}
  try {
    cond = JSON.parse(ruleForm.conditionText || '{}')
  } catch {
    ElMessage.error('自定义匹配条件必须是合法 JSON')
    return
  }
  const payload = { ...ruleForm, condition: cond }
  try {
    if (editingRuleId.value) {
      await api.updateRule(editingRuleId.value, payload)
      ElMessage.success('规则已更新')
    } else {
      await api.createRule(payload)
      ElMessage.success('自定义规则已创建')
    }
    ruleDialogVisible.value = false
    await loadRules()
  } catch (e) {
    notifyError(e, '保存规则失败')
  }
}

async function toggleEnableRule(row: any) {
  try {
    await api.updateRule(row.id, row)
    ElMessage.success('规则状态已更新')
  } catch (e) {
    row.enabled = !row.enabled
    notifyError(e, '更新规则失败')
  }
}

async function removeRule(row: any) {
  try {
    await ElMessageBox.confirm(`确认删除自定义规则 [${row.name}] 吗？`, '删除确认', { type: 'warning' })
    await api.deleteRule(row.id)
    ElMessage.success('规则已删除')
    await loadRules()
  } catch (e) {
    if (e !== 'cancel') notifyError(e, '删除规则失败')
  }
}

function openCreateWL() {
  editingWLId.value = null
  Object.assign(wlForm, { ip_or_cidr: '', name: '', mode: 'log_only', enabled: true })
  wlDialogVisible.value = true
}

function openEditWL(row: any) {
  editingWLId.value = row.id
  Object.assign(wlForm, {
    ip_or_cidr: row.ip_or_cidr,
    name: row.name,
    mode: row.mode || 'log_only',
    enabled: row.enabled
  })
  wlDialogVisible.value = true
}

async function saveWL() {
  if (!wlForm.ip_or_cidr.trim()) {
    ElMessage.warning('请输入合法的 IP 地址或 CIDR 网段')
    return
  }
  try {
    if (editingWLId.value) {
      await api.updateWhitelist(editingWLId.value, { ...wlForm })
      ElMessage.success('白名单已更新，将在下次心跳同步至所有探针')
    } else {
      await api.createWhitelist({ ...wlForm })
      ElMessage.success('白名单已添加，将在下次心跳同步至所有探针')
    }
    wlDialogVisible.value = false
    await loadWhitelist()
  } catch (e) {
    notifyError(e, '保存白名单失败')
  }
}

async function toggleEnableWL(row: any) {
  try {
    await api.updateWhitelist(row.id, row)
    ElMessage.success('白名单状态已更新')
  } catch (e) {
    row.enabled = !row.enabled
    notifyError(e, '更新白名单失败')
  }
}

async function removeWL(row: any) {
  try {
    await ElMessageBox.confirm(`确认移除白名单 [${row.ip_or_cidr} - ${row.name}] 吗？`, '移除确认', { type: 'warning' })
    await api.deleteWhitelist(row.id)
    ElMessage.success('白名单条目已移除')
    await loadWhitelist()
  } catch (e) {
    if (e !== 'cancel') notifyError(e, '移除白名单失败')
  }
}

onMounted(() => {
  loadRules()
  loadWhitelist()
})
</script>
