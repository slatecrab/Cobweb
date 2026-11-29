<template>
  <div v-loading="loading">
    <div class="soc-page-header">
      <div>
        <h2 class="soc-page-title">{{ L('Distributed Honeypot Probes', '分布式蜜罐探针视图看板') }}</h2>
        <div style="font-size:12px;color:#94a3b8;margin-top:4px">
          {{ L('Probe Hub listening on', '服务端通过') }}
          <span class="soc-mono" style="color:#22c55e">
            {{ hubTLS ? L('TLS + SHA-256 Pinning', 'TLS 加密 + 指纹防劫持') : 'TCP' }} {{ hubBind }}:{{ hubPort }}
          </span>
          {{ L('for heartbeats, rule/HTML sync, and telemetry ingestion (offline probes trigger automatic alerts).', '接收各内网探针心跳、白名单/诱捕页下发及日志汇总（探针失联超时将自动触发告警推送）') }}
        </div>
      </div>

      <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
        <el-input v-model="keyword" :placeholder="L('Search name / IP / zone', '搜索探针名称 / IP / 防区')" clearable size="small" style="width:205px" />
        <el-radio-group v-model="viewMode" size="small">
          <el-radio-button value="cards">{{ L('Cards', '卡片看板') }}</el-radio-button>
          <el-radio-button value="table">{{ L('Table', '表格列表') }}</el-radio-button>
        </el-radio-group>
        <el-button size="small" type="success" @click="openDeployWizard">{{ L('+ Package & Download Probe', '+ 生成并下载探针') }}</el-button>
        <el-button size="small" type="primary" plain @click="loadProbes">{{ L('Refresh', '刷新看板') }}</el-button>
      </div>
    </div>

    <div class="soc-stat-grid">
      <div class="soc-stat-item">
        <span class="soc-stat-label">{{ L('Online / Registered Probes', '在线探针 / 已注册总数') }}</span>
        <span class="soc-stat-value" style="color:#22c55e">{{ stats.online }} <small style="font-size:14px;color:#94a3b8">/ {{ stats.total }}</small></span>
      </div>
      <div class="soc-stat-item">
        <span class="soc-stat-label">{{ L('Offline Probes', '离线探针数') }}</span>
        <span class="soc-stat-value" :style="{ color: stats.offline > 0 ? '#ef4444' : '#94a3b8' }">{{ stats.offline }}</span>
      </div>
      <div class="soc-stat-item">
        <span class="soc-stat-label">{{ L('Active Honeypot Listeners', '全网运行诱捕端口数') }}</span>
        <span class="soc-stat-value" style="color:#38bdf8">{{ stats.runningListeners }}</span>
      </div>
      <div class="soc-stat-item">
        <span class="soc-stat-label">{{ L('Probe Hub Port', '心跳接收监听端口') }}</span>
        <span class="soc-stat-value soc-mono" style="color:#a78bfa">{{ hubPort }}</span>
      </div>
    </div>

    <el-row :gutter="14" style="margin-bottom:16px">
      <el-col :xs="24" :lg="14">
        <div class="soc-card">
          <h4 style="margin:0 0 10px">{{ L('Events & Alerts by Probe', '各探针捕获事件与告警量对比') }}</h4>
          <div ref="compareChartEl" style="width:100%;height:220px" />
        </div>
      </el-col>
      <el-col :xs="24" :lg="10">
        <div class="soc-card">
          <h4 style="margin:0 0 10px">{{ L('Local SQLite Size & Memory Usage by Probe', '各探针本地数据库体积与内存负载') }}</h4>
          <div ref="resChartEl" style="width:100%;height:220px" />
        </div>
      </el-col>
    </el-row>

    <div v-if="!loading && filteredProbes.length === 0" class="soc-card" style="text-align:center;padding:36px">
      <el-empty :description="L('No probes connected yet. Click below to generate a pre-configured probe package.', '暂未检测到接入的探针节点，点击下方按钮一键定制配置并下载探针即可上线')">
        <el-button type="success" @click="openDeployWizard">
          {{ L('Generate & Download Probe (Linux / Win10 / Win11 / Win2012~2025)', '立即配置并下载探针 (支持 Linux / Win10 / Win11 / Win2012~2025)') }}
        </el-button>
      </el-empty>
    </div>

    <div v-else-if="viewMode === 'cards'" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(350px,1fr));gap:14px">
      <div v-for="p in filteredProbes" :key="p.probe_id" class="soc-card" style="display:flex;flex-direction:column;gap:10px">
        <div style="display:flex;justify-content:space-between;align-items:flex-start">
          <div>
            <div style="font-size:16px;font-weight:700;color:#f8fafc">{{ p.probe_name }}</div>
            <div class="soc-mono" style="font-size:12px;color:#94a3b8;margin-top:2px">
              ID: {{ p.probe_id }} | IP: {{ p.ip_address }} ({{ p.os }}/{{ p.arch }})
            </div>
          </div>
          <div style="display:flex;gap:6px;align-items:center">
            <el-tag v-if="p.region" size="small" type="info">{{ p.region }}</el-tag>
            <el-tag size="small" :type="p.status === 'online' ? 'success' : 'danger'" effect="dark">
              {{ p.status === 'online' ? L('Online', '在线') : L('Offline', '离线') }}
            </el-tag>
          </div>
        </div>

        <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:8px;background:#0d1424;padding:10px;border-radius:8px">
          <div>
            <div style="font-size:11px;color:#94a3b8">{{ L('Listeners', '运行监听器') }}</div>
            <div style="font-size:16px;font-weight:700;color:#38bdf8">{{ p.running_listeners }} / {{ p.total_listeners }}</div>
          </div>
          <div>
            <div style="font-size:11px;color:#94a3b8">{{ L('Synced Events (Local)', '汇聚事件 (本地)') }}</div>
            <div style="font-size:16px;font-weight:700">{{ p.server_events }} <small style="color:#64748b">({{ p.local_events }})</small></div>
          </div>
          <div>
            <div style="font-size:11px;color:#94a3b8">{{ L('Synced Alerts (Local)', '汇聚告警 (本地)') }}</div>
            <div style="font-size:16px;font-weight:700;color:#f59e0b">{{ p.server_alerts }} <small style="color:#64748b">({{ p.local_alerts }})</small></div>
          </div>
        </div>

        <div style="font-size:12px;color:#94a3b8;display:flex;justify-content:space-between">
          <span>{{ L('Mem', '内存') }}: {{ Number(p.memory_alloc_mb || 0).toFixed(1) }} MB | {{ L('DB', '本地库') }}: {{ formatBytes(p.db_size_bytes) }}</span>
          <span>{{ L('HB', '心跳') }}: {{ formatTime(p.last_heartbeat_at) }}</span>
        </div>

        <div style="display:flex;justify-content:space-between;border-top:1px solid #1e2d4a;padding-top:10px">
          <div style="display:flex;gap:6px">
            <el-button size="small" type="primary" plain @click="openDetail(p.probe_id)">{{ L('Details & Ports', '探针看板与端口') }}</el-button>
            <el-button size="small" @click="router.push({ path: '/events', query: { probe_id: p.probe_id } })">{{ L('Events', '日志') }}</el-button>
            <el-button size="small" type="warning" plain @click="router.push({ path: '/alerts', query: { probe_id: p.probe_id } })">{{ L('Alerts', '告警') }}</el-button>
          </div>
          <div style="display:flex;gap:4px">
            <el-button size="small" link type="primary" @click="openEdit(p)">{{ L('Edit', '备注') }}</el-button>
            <el-button size="small" link type="danger" @click="removeProbe(p)">{{ L('Remove', '移除') }}</el-button>
          </div>
        </div>
      </div>
    </div>

    <div v-else class="soc-card">
      <el-table :data="filteredProbes" size="small">
        <el-table-column prop="probe_name" :label="L('Probe Name', '探针名称')" min-width="160" />
        <el-table-column prop="probe_id" label="Probe ID" width="135" />
        <el-table-column prop="ip_address" :label="L('Node IP', '节点 IP')" width="130" />
        <el-table-column :label="L('Platform', '系统平台')" width="115">
          <template #default="{ row }">{{ row.os }}/{{ row.arch }}</template>
        </el-table-column>
        <el-table-column prop="region" :label="L('Zone', '所属防区')" width="115" />
        <el-table-column :label="L('Status', '状态')" width="85">
          <template #default="{ row }">
            <el-tag size="small" :type="row.status === 'online' ? 'success' : 'danger'">
              {{ row.status === 'online' ? L('Online', '在线') : L('Offline', '离线') }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="L('Listeners', '运行监听')" width="95">
          <template #default="{ row }">{{ row.running_listeners }} / {{ row.total_listeners }}</template>
        </el-table-column>
        <el-table-column prop="server_events" :label="L('Events', '汇聚事件')" width="90" />
        <el-table-column prop="server_alerts" :label="L('Alerts', '汇聚告警')" width="90" />
        <el-table-column :label="L('Last Heartbeat', '最后心跳')" width="158">
          <template #default="{ row }">{{ formatTime(row.last_heartbeat_at) }}</template>
        </el-table-column>
        <el-table-column :label="L('Actions', '操作')" width="215" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" @click="openDetail(row.probe_id)">{{ L('Detail', '详情') }}</el-button>
            <el-button link type="primary" @click="router.push({ path: '/events', query: { probe_id: row.probe_id } })">{{ L('Events', '日志') }}</el-button>
            <el-button link type="warning" @click="router.push({ path: '/alerts', query: { probe_id: row.probe_id } })">{{ L('Alerts', '告警') }}</el-button>
            <el-button link type="danger" @click="removeProbe(row)">{{ L('Remove', '移除') }}</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <!-- Deploy Probe Wizard -->
    <el-dialog v-model="deployVisible" :title="L('Configure & Download Honeypot Probe (Linux / Win10 / Win11 / Win2012~2025)', '一键配置并下载蜜罐探针 (支持 Linux / Win10 / Win11 / Win2012~2025)')" width="850px" destroy-on-close>
      <el-tabs v-model="deployTab">
        <el-tab-pane :label="L('Option 1: One-Click Bundle (Config + Token + Service Scripts)', '方式一：一键打包下载 (内置配置 + 独立凭证 + 服务脚本)')" name="bundle">
          <el-form :model="pkgForm" label-width="150px" size="small">
            <el-form-item :label="L('Target OS / Arch', '目标操作系统架构')">
              <el-select v-model="pkgForm.target" style="width:100%">
                <el-option
                  v-for="b in deployOpts.binaries"
                  :key="b.target"
                  :label="`${b.label} ${b.available ? `[${L('Ready', '就绪')} · ${formatBytes(b.size_bytes)}]` : `[${L('Binary Missing', '未找到预编译文件')}]`}`"
                  :value="b.target"
                  :disabled="!b.available"
                />
              </el-select>
            </el-form-item>
            <el-row :gutter="12">
              <el-col :span="12">
                <el-form-item :label="L('Server Hub Addr', '回连 Server 地址')">
                  <el-input v-model="pkgForm.server_addr" :placeholder="L('e.g. 192.168.1.10:50006', '例如 192.168.1.10:50006')" />
                </el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item :label="L('Bind IP', '探针监听绑定 IP')">
                  <el-input v-model="pkgForm.bind_ip" :placeholder="L('Default 0.0.0.0', '默认 0.0.0.0')" />
                </el-form-item>
              </el-col>
            </el-row>
            <el-row :gutter="12">
              <el-col :span="12">
                <el-form-item :label="L('Probe Name', '探针显示名称')">
                  <el-input v-model="pkgForm.probe_name" :placeholder="L('Optional, defaults to hostname', '选填，留空则自动使用主机名')" />
                </el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item :label="L('Network Zone', '所属防区标签')">
                  <el-input v-model="pkgForm.region" :placeholder="L('e.g. Office-VLAN10 / Homelab', '例如: 办公网 VLAN10 / 家庭内网')" />
                </el-form-item>
              </el-col>
            </el-row>

            <div style="display:flex;justify-content:space-between;align-items:center;margin:8px 0">
              <span style="font-weight:600;color:#e2e8f0">{{ L('Preset Honeypot Listeners (Customizable before download)', '预置蜜罐监听端口列表 (可在下载前直接增删修改)') }}</span>
              <el-button size="small" type="primary" plain @click="addPresetPort">{{ L('+ Add Port', '+ 添加端口') }}</el-button>
            </div>
            <el-table :data="pkgForm.listeners" size="small" max-height="230" border>
              <el-table-column :label="L('Enable', '启用')" width="70">
                <template #default="{ row }"><el-switch v-model="row.enabled" size="small" /></template>
              </el-table-column>
              <el-table-column :label="L('Port', '监听端口')" width="125">
                <template #default="{ row }"><el-input-number v-model="row.port" :min="1" :max="65535" size="small" controls-position="right" style="width:100px" /></template>
              </el-table-column>
              <el-table-column :label="L('Protocol', '协议类型')" width="125">
                <template #default="{ row }">
                  <el-select v-model="row.protocol" size="small">
                    <el-option v-for="pr in ['ftp','ssh','http','https','smb','mssql','mysql','postgresql','oracle','rdp','redis','nacos']" :key="pr" :label="pr.toUpperCase()" :value="pr" />
                  </el-select>
                </template>
              </el-table-column>
              <el-table-column :label="L('Service', '服务名称')" width="130">
                <template #default="{ row }"><el-input v-model="row.service_name" size="small" /></template>
              </el-table-column>
              <el-table-column :label="L('Banner', '返回 Banner')">
                <template #default="{ row }"><el-input v-model="row.banner" size="small" /></template>
              </el-table-column>
              <el-table-column :label="L('Del', '移除')" width="65">
                <template #default="{ $index }">
                  <el-button link type="danger" size="small" @click="pkgForm.listeners.splice($index, 1)">{{ L('Del', '删除') }}</el-button>
                </template>
              </el-table-column>
            </el-table>

            <div style="margin-top:14px;display:flex;justify-content:space-between;align-items:center;gap:10px">
              <span style="font-size:12px;color:#94a3b8">
                {{
                  L(
                    'Automatically issues a dedicated probe token & embeds Server TLS SHA-256 fingerprint into probe.yaml to prevent MITM.',
                    '每次点击下载会自动签发独立探针密钥及服务端 TLS 证书指纹写入 probe.yaml，防中间人劫持，开箱即跑。'
                  )
                }}
              </span>
              <el-button type="success" :loading="downloadingPkg" @click="downloadBundle">
                {{ L('Build & Download Package', '生成并下载探针压缩包') }} ({{ pkgForm.target.startsWith('windows') ? '.zip' : '.tar.gz' }})
              </el-button>
            </div>
          </el-form>
        </el-tab-pane>

        <el-tab-pane :label="L('Option 2: Standalone Binary + CLI Launch', '方式二：单文件下载 + 命令行传参启动')" name="cli">
          <div style="margin-bottom:12px;display:flex;gap:10px;flex-wrap:wrap">
            <el-button
              v-for="b in deployOpts.binaries"
              :key="b.target"
              size="small"
              type="primary"
              plain
              :disabled="!b.available"
              @click="downloadRawBinary(b.target)"
            >
              {{ L('Binary', '下载单文件') }}: {{ b.file_name }}
            </el-button>
            <el-button size="small" type="success" @click="generateCLIToken">
              {{ L('Issue Dedicated Token & Generate CLI Commands', '签发新独立 Token 并生成启动命令') }}
            </el-button>
          </div>

          <div v-if="cliGeneratedToken" class="soc-card" style="margin-bottom:12px;background:#0a101f">
            <div style="font-size:12px;color:#22c55e;margin-bottom:6px">
              {{ L('Dedicated Token (shown once, SHA-256 hashed on server):', '已签发专属 Token（仅展示一次，已安全哈希存入服务端）：') }}
              <strong class="soc-mono">{{ cliGeneratedToken }}</strong>
            </div>
            <div style="font-size:12px;color:#cbd5e1;margin:8px 0 4px">
              <strong>{{ L('Windows (Win10 / Win11 / Server 2012~2025) CLI:', 'Windows (Win10 / Win11 / Windows Server 2012~2025) 命令行启动：') }}</strong>
              <el-button link type="primary" size="small" @click="copyText(winCliCmd, 'Windows CLI')">{{ L('Copy', '复制命令') }}</el-button>
            </div>
            <div class="json-viewer">{{ winCliCmd }}</div>

            <div style="font-size:12px;color:#cbd5e1;margin:10px 0 4px">
              <strong>{{ L('Linux CLI (auto-detaches to background after printing startup logs):', 'Linux 命令行落盘凭证并自动转后台启动（避免 ps aux 暴露 Token）：') }}</strong>
              <el-button link type="primary" size="small" @click="copyText(linuxCliCmd, 'Linux CLI')">{{ L('Copy', '复制命令') }}</el-button>
            </div>
            <div class="json-viewer">{{ linuxCliCmd }}</div>
          </div>
        </el-tab-pane>

        <el-tab-pane :label="`${L('Issued Probe Tokens', '已签发探针凭证管理')} (${(deployOpts.tokens || []).length})`" name="tokens">
          <el-table :data="deployOpts.tokens || []" size="small" max-height="320" :empty-text="L('No dedicated probe tokens issued yet', '尚未签发独立探针凭证')">
            <el-table-column prop="name" :label="L('Token Label', '凭证标识')" min-width="150" />
            <el-table-column prop="os_arch" :label="L('Platform', '目标平台')" width="125" />
            <el-table-column prop="region" :label="L('Zone', '防区')" width="120" />
            <el-table-column prop="token_prefix" :label="L('Token Prefix', 'Token 掩码')" width="140" />
            <el-table-column prop="used_count" :label="L('Heartbeats', '心跳验证次数')" width="110" />
            <el-table-column :label="L('Last Used', '最近使用')" width="155">
              <template #default="{ row }">{{ formatTime(row.last_used_at) }}</template>
            </el-table-column>
            <el-table-column :label="L('Action', '操作')" width="85">
              <template #default="{ row }">
                <el-button link type="danger" @click="revokeToken(row.id)">{{ L('Revoke', '吊销') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-tab-pane>
      </el-tabs>
    </el-dialog>

    <!-- Probe Detail Drawer -->
    <el-drawer v-model="drawerVisible" :title="L('Probe Runtime Detail & Remote Listener Control', '探针节点运行详情与远程监听控制')" size="740px" destroy-on-close>
      <div v-loading="detailLoading">
        <template v-if="detail && detail.probe">
          <el-descriptions :column="2" border size="small" style="margin-bottom:14px">
            <el-descriptions-item :label="L('Probe Name', '探针名称')">{{ detail.probe.probe_name }}</el-descriptions-item>
            <el-descriptions-item label="Probe ID"><span class="soc-mono">{{ detail.probe.probe_id }}</span></el-descriptions-item>
            <el-descriptions-item :label="L('IP / Hostname', '节点 IP / 主机')">{{ detail.probe.ip_address }} ({{ detail.probe.hostname }})</el-descriptions-item>
            <el-descriptions-item :label="L('OS / Arch', '系统架构')">{{ detail.probe.os }} / {{ detail.probe.arch }} (v{{ detail.probe.version }})</el-descriptions-item>
            <el-descriptions-item :label="L('Local / Server Events', '本地事件 / 中心事件')">{{ detail.probe.local_events }} / {{ detail.probe.server_events }}</el-descriptions-item>
            <el-descriptions-item :label="L('Local / Server Alerts', '本地告警 / 中心告警')">{{ detail.probe.local_alerts }} / {{ detail.probe.server_alerts }}</el-descriptions-item>
          </el-descriptions>

          <h4 style="margin:10px 0 8px">{{ L('24-Hour Event & Alert Trend', '该探针近 24 小时事件与告警趋势') }}</h4>
          <div ref="detailTrendEl" style="width:100%;height:200px;margin-bottom:14px" />

          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
            <h4 style="margin:0">{{ L('Mounted Honeypot Listeners', '该探针挂载的蜜罐监听器') }} ({{ (detail.listeners || []).length }})</h4>
            <el-button size="small" type="primary" plain @click="router.push({ path: '/listeners', query: { probe_id: detail.probe.probe_id } })">
              {{ L('Manage Listeners', '前往监听器管理') }}
            </el-button>
          </div>
          <el-table :data="detail.listeners || []" size="small" max-height="290">
            <el-table-column prop="port" :label="L('Port', '端口')" width="75" />
            <el-table-column prop="service_name" :label="L('Service', '服务')" width="110" />
            <el-table-column :label="L('Status', '状态')" width="135">
              <template #default="{ row }">
                <el-tag size="small" :type="row.status === 'Running' ? 'success' : row.status === 'Stopped' ? 'info' : 'warning'">
                  {{ row.status }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="total_events" :label="L('Events', '捕获事件')" width="90" />
            <el-table-column :label="L('Last Error', '异常说明')" show-overflow-tooltip>
              <template #default="{ row }"><span style="color:#f87171">{{ row.last_error || '-' }}</span></template>
            </el-table-column>
            <el-table-column :label="L('Remote Control', '远程指令')" width="145">
              <template #default="{ row }">
                <el-button v-if="row.status !== 'Running'" link type="success" @click="remoteAct('start', row.id)">{{ L('Start', '启动') }}</el-button>
                <el-button v-else link type="warning" @click="remoteAct('stop', row.id)">{{ L('Stop', '停止') }}</el-button>
                <el-button link type="primary" @click="remoteAct('restart', row.id)">{{ L('Restart', '重启') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </template>
      </div>
    </el-drawer>

    <el-dialog v-model="editVisible" :title="L('Edit Probe Name & Zone', '修改探针名称与防区标识')" width="420px">
      <el-form :model="editForm" label-width="95px">
        <el-form-item :label="L('Probe Name', '探针名称')"><el-input v-model="editForm.probe_name" /></el-form-item>
        <el-form-item :label="L('Zone', '所属防区')"><el-input v-model="editForm.region" :placeholder="L('e.g. VLAN10 / Homelab', '例如: 办公网 VLAN10 / 家庭内网')" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="editVisible = false">{{ L('Cancel', '取消') }}</el-button>
        <el-button type="primary" @click="saveEdit">{{ L('Save', '保存') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import * as echarts from 'echarts'
import { api, notifyError } from '../api/client'
import { isZh, L, locale } from '../i18n'
import { copyText, formatBytes, formatTime } from '../utils/format'

const router = useRouter()
const loading = ref(false)
const probes = ref<any[]>([])
const keyword = ref('')
const viewMode = ref<'cards' | 'table'>('cards')
const hubPort = ref(50006)
const hubBind = ref('0.0.0.0')
const hubTLS = ref(true)
const stats = reactive({ total: 0, online: 0, offline: 0, runningListeners: 0 })

const deployVisible = ref(false)
const deployTab = ref('bundle')
const downloadingPkg = ref(false)
const deployOpts = reactive<any>({
  suggested_server_addr: '127.0.0.1:50006',
  probe_hub_tls: true,
  tls_fingerprint: '',
  binaries: [],
  default_listeners: [],
  tokens: []
})
const pkgForm = reactive({
  target: 'windows-amd64',
  server_addr: '127.0.0.1:50006',
  probe_name: '',
  region: isZh.value ? '默认防区' : 'Default-LAN',
  bind_ip: '0.0.0.0',
  listeners: [] as any[]
})
const cliGeneratedToken = ref('')

const winCliCmd = computed(() => {
  const nameArg = pkgForm.probe_name ? ` -name "${pkgForm.probe_name}"` : ''
  const pinArg = deployOpts.probe_hub_tls && deployOpts.tls_fingerprint ? ` -tls-pin "${deployOpts.tls_fingerprint}"` : ''
  const comment = L(
    '# Optional: install as auto-start Windows Service (run as Administrator): .\\nettrap-probe.exe -config .\\probe.yaml -install-service',
    '# 如需注册为开机自启 Windows 服务(管理员运行): .\\nettrap-probe.exe -config .\\probe.yaml -install-service'
  )
  return `.\\nettrap-probe.exe -server ${pkgForm.server_addr} -token ${cliGeneratedToken.value}${pinArg}${nameArg} -region "${pkgForm.region}" -save-config\r\n${comment}`
})

const linuxCliCmd = computed(() => {
  const nameArg = pkgForm.probe_name ? ` -name "${pkgForm.probe_name}"` : ''
  const pinArg = deployOpts.probe_hub_tls && deployOpts.tls_fingerprint ? ` -tls-pin "${deployOpts.tls_fingerprint}"` : ''
  const c1 = L(
    '# Auto-detaches to background after printing startup logs! Stop: ./nettrap-probe-linux-amd64 stop | Status: ./nettrap-probe-linux-amd64 status',
    '# 已自动转入后台运行(断开SSH不掉线)！停止命令: ./nettrap-probe-linux-amd64 stop | 状态: ./nettrap-probe-linux-amd64 status'
  )
  const c2 = L(
    '# Optional: install systemd service for reboot persistence: sudo ./nettrap-probe-linux-amd64 -config ./probe.yaml -install-service',
    '# 如需机器重启自启，可执行: sudo ./nettrap-probe-linux-amd64 -config ./probe.yaml -install-service'
  )
  return `chmod +x ./nettrap-probe-linux-amd64\nCOBWEB_PROBE_TOKEN="${cliGeneratedToken.value}" ./nettrap-probe-linux-amd64 -server ${pkgForm.server_addr}${pinArg}${nameArg} -region "${pkgForm.region}" -save-config\n${c1}\n${c2}`
})

const drawerVisible = ref(false)
const detailLoading = ref(false)
const detail = ref<any>(null)
const editVisible = ref(false)
const editForm = reactive({ probe_id: '', probe_name: '', region: '' })

const compareChartEl = ref<HTMLElement | null>(null)
const resChartEl = ref<HTMLElement | null>(null)
const detailTrendEl = ref<HTMLElement | null>(null)
let compareChart: echarts.ECharts | null = null
let resChart: echarts.ECharts | null = null
let detailChart: echarts.ECharts | null = null
let refreshTimer: number | null = null

watch(locale, () => renderCharts())

const filteredProbes = computed(() => {
  const kw = keyword.value.trim().toLowerCase()
  if (!kw) return probes.value
  return probes.value.filter(
    (p) =>
      String(p.probe_name).toLowerCase().includes(kw) ||
      String(p.probe_id).toLowerCase().includes(kw) ||
      String(p.ip_address).toLowerCase().includes(kw) ||
      String(p.region || '').toLowerCase().includes(kw)
  )
})

async function openDeployWizard() {
  deployVisible.value = true
  cliGeneratedToken.value = ''
  try {
    const res = await api.getProbeDeployOptions()
    Object.assign(deployOpts, res)
    pkgForm.server_addr = res.suggested_server_addr || '127.0.0.1:50006'
    pkgForm.listeners = (res.default_listeners || []).map((x: any) => ({ ...x }))
    const firstAvail = (res.binaries || []).find((b: any) => b.available)
    if (firstAvail) pkgForm.target = firstAvail.target
  } catch (e) {
    notifyError(e, L('Failed to load probe package options', '读取探针打包配置失败'))
  }
}

function addPresetPort() {
  pkgForm.listeners.push({
    name: L('Custom Honeypot', '自定义诱捕服务'),
    bind_ip: pkgForm.bind_ip || '0.0.0.0',
    port: 18080,
    protocol: 'http',
    service_name: 'HTTP-18080',
    banner: 'nginx/1.24.0',
    enabled: true
  })
}

async function downloadBundle() {
  downloadingPkg.value = true
  try {
    const resp = await api.downloadProbePackage({
      target: pkgForm.target,
      server_addr: pkgForm.server_addr,
      probe_name: pkgForm.probe_name,
      region: pkgForm.region,
      bind_ip: pkgForm.bind_ip,
      listeners: pkgForm.listeners
    })
    const ext = pkgForm.target.startsWith('windows-') ? 'zip' : 'tar.gz'
    const blob = new Blob([resp.data])
    const link = document.createElement('a')
    link.href = URL.createObjectURL(blob)
    link.download = `nettrap-probe-${pkgForm.target}.${ext}`
    link.click()
    URL.revokeObjectURL(link.href)
    ElMessage.success(L('Probe package generated and downloading!', '探针压缩包生成并开始下载，解压后即可运行！'))
    const res = await api.getProbeDeployOptions()
    deployOpts.tokens = res.tokens || []
  } catch (e) {
    notifyError(e, L('Failed to build probe package', '生成探针安装包失败'))
  } finally {
    downloadingPkg.value = false
  }
}

function downloadRawBinary(target: string) {
  window.open(`/api/probes/binary/${encodeURIComponent(target)}`, '_blank')
}

async function generateCLIToken() {
  try {
    const res = await api.issueProbeToken({
      name: pkgForm.probe_name || `CLI-${pkgForm.target}`,
      region: pkgForm.region,
      os_arch: pkgForm.target
    })
    cliGeneratedToken.value = res.token
    const opt = await api.getProbeDeployOptions()
    deployOpts.tokens = opt.tokens || []
    ElMessage.success(L('Dedicated token generated', '专属 Token 已生成'))
  } catch (e) {
    notifyError(e, L('Failed to issue token', '生成凭证失败'))
  }
}

async function revokeToken(id: number) {
  try {
    await ElMessageBox.confirm(
      L('Probes using this token will no longer be able to authenticate on port 50006. Revoke now?', '吊销后使用该凭证的探针将无法再通过 50006 端口认证，确认吊销？'),
      L('Confirm Revocation', '确认吊销'),
      { type: 'warning' }
    )
    await api.revokeProbeToken(id)
    const opt = await api.getProbeDeployOptions()
    deployOpts.tokens = opt.tokens || []
    ElMessage.success(L('Token revoked', '凭证已吊销'))
  } catch (e) {
    if (e !== 'cancel') notifyError(e, L('Revoke failed', '吊销失败'))
  }
}

async function loadProbes() {
  loading.value = true
  try {
    const res = await api.listProbes()
    probes.value = res.items || []
    stats.total = res.total_probes || 0
    stats.online = res.online_probes || 0
    stats.offline = res.offline_probes || 0
    stats.runningListeners = res.total_running_listeners || 0
    hubPort.value = res.probe_hub_port || 50006
    hubBind.value = res.probe_hub_bind || '0.0.0.0'
    hubTLS.value = res.probe_hub_tls !== false
    await nextTick()
    renderCharts()
  } catch (e) {
    notifyError(e, L('Failed to load probes', '加载探针列表失败'))
  } finally {
    loading.value = false
  }
}

function renderCharts() {
  if (compareChartEl.value) {
    if (!compareChart) compareChart = echarts.init(compareChartEl.value)
    const evLbl = L('Synced Events', '汇聚事件数')
    const alLbl = L('Synced Alerts', '汇聚告警数')
    compareChart.setOption({
      tooltip: { trigger: 'axis' },
      legend: { data: [evLbl, alLbl], textStyle: { color: '#cbd5e1' } },
      grid: { left: 48, right: 18, top: 30, bottom: 28 },
      xAxis: { type: 'category', data: probes.value.map((p) => p.probe_name), axisLabel: { color: '#94a3b8' } },
      yAxis: { type: 'value', axisLabel: { color: '#94a3b8' }, splitLine: { lineStyle: { color: '#1e293b' } } },
      series: [
        { name: evLbl, type: 'bar', data: probes.value.map((p) => p.server_events), itemStyle: { color: '#38bdf8' } },
        { name: alLbl, type: 'bar', data: probes.value.map((p) => p.server_alerts), itemStyle: { color: '#ef4444' } }
      ]
    })
  }
  if (resChartEl.value) {
    if (!resChart) resChart = echarts.init(resChartEl.value)
    const memLbl = L('Memory (MB)', '内存占用(MB)')
    const dbLbl = L('Local DB (MB)', '本地DB(MB)')
    resChart.setOption({
      tooltip: { trigger: 'axis' },
      legend: { data: [memLbl, dbLbl], textStyle: { color: '#cbd5e1' } },
      grid: { left: 48, right: 18, top: 30, bottom: 28 },
      xAxis: { type: 'category', data: probes.value.map((p) => p.probe_name), axisLabel: { color: '#94a3b8' } },
      yAxis: { type: 'value', axisLabel: { color: '#94a3b8' }, splitLine: { lineStyle: { color: '#1e293b' } } },
      series: [
        { name: memLbl, type: 'bar', data: probes.value.map((p) => Number(p.memory_alloc_mb || 0).toFixed(2)), itemStyle: { color: '#8b5cf6' } },
        { name: dbLbl, type: 'bar', data: probes.value.map((p) => ((p.db_size_bytes || 0) / (1024 * 1024)).toFixed(2)), itemStyle: { color: '#10b981' } }
      ]
    })
  }
}

async function openDetail(probeID: string) {
  drawerVisible.value = true
  detailLoading.value = true
  try {
    detail.value = await api.getProbeDetail(probeID)
    await nextTick()
    if (detailTrendEl.value) {
      detailChart = echarts.init(detailTrendEl.value)
      const tr = detail.value.trends || []
      detailChart.setOption({
        tooltip: { trigger: 'axis' },
        grid: { left: 42, right: 16, top: 18, bottom: 26 },
        xAxis: { type: 'category', data: tr.map((x: any) => x.time), axisLabel: { color: '#94a3b8' } },
        yAxis: { type: 'value', axisLabel: { color: '#94a3b8' }, splitLine: { lineStyle: { color: '#1e293b' } } },
        series: [
          { name: L('Events', '事件'), type: 'line', smooth: true, data: tr.map((x: any) => x.events), itemStyle: { color: '#38bdf8' } },
          { name: L('Alerts', '告警'), type: 'line', smooth: true, data: tr.map((x: any) => x.alerts), itemStyle: { color: '#ef4444' } }
        ]
      })
    }
  } catch (e) {
    notifyError(e, L('Failed to load probe details', '加载探针详情失败'))
  } finally {
    detailLoading.value = false
  }
}

async function remoteAct(act: 'start' | 'stop' | 'restart', listenerId: number) {
  try {
    if (act === 'start') await api.startListener(listenerId)
    else if (act === 'stop') await api.stopListener(listenerId)
    else await api.restartListener(listenerId)
    ElMessage.success(L('Remote command queued for next heartbeat', '远程控制指令已下发至队列，将在探针下次心跳时立即执行'))
  } catch (e) {
    notifyError(e, L('Command failed', '下发指令失败'))
  }
}

function openEdit(p: any) {
  editForm.probe_id = p.probe_id
  editForm.probe_name = p.probe_name
  editForm.region = p.region || ''
  editVisible.value = true
}

async function saveEdit() {
  try {
    await api.updateProbe(editForm.probe_id, { probe_name: editForm.probe_name, region: editForm.region })
    ElMessage.success(L('Probe metadata updated', '探针备注信息已更新'))
    editVisible.value = false
    await loadProbes()
  } catch (e) {
    notifyError(e, L('Save failed', '保存失败'))
  }
}

async function removeProbe(p: any) {
  try {
    await ElMessageBox.confirm(
      L(`Remove probe [${p.probe_name}] from registry? (Historical events and alerts are preserved)`, `确认从中心移除探针节点 [${p.probe_name}] 吗？(历史事件与告警仍会保留)`),
      L('Confirm Removal', '确认移除'),
      { type: 'warning' }
    )
    await api.deleteProbe(p.probe_id)
    ElMessage.success(L('Probe removed', '探针记录已移除'))
    await loadProbes()
  } catch (e) {
    if (e !== 'cancel') notifyError(e, L('Removal failed', '移除失败'))
  }
}

onMounted(() => {
  loadProbes()
  refreshTimer = window.setInterval(loadProbes, 10000)
})
onBeforeUnmount(() => {
  if (refreshTimer !== null) clearInterval(refreshTimer)
  if (compareChart) compareChart.dispose()
  if (resChart) resChart.dispose()
  if (detailChart) detailChart.dispose()
})
</script>
