<template>
  <div style="min-height:100vh;display:flex;align-items:center;justify-content:center;background:radial-gradient(circle at top,#162544,#090e1a 70%)">
    <div class="soc-card" style="width:440px;padding:30px">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;margin-bottom:6px">
        <h2 style="margin:0;color:#f8fafc">{{ L('Cobweb Initial Administrator Setup', 'Cobweb 蛛网首次启动管理员初始化') }}</h2>
        <el-button size="small" plain @click="toggleLocale">
          {{ isZh ? 'EN' : '中文' }}
        </el-button>
      </div>
      <p style="margin:0 0 22px;color:#94a3b8;font-size:13px;line-height:1.5">
        {{
          L(
            'Fixed default passwords are disabled for security. Create your administrator account (minimum 8 characters with both letters and numbers).',
            '系统禁止固定默认口令。请创建唯一管理员账号（密码至少 8 位且同时包含字母与数字）。'
          )
        }}
      </p>
      <el-form :model="form" label-position="top" @submit.prevent="onSubmit">
        <el-form-item :label="L('Administrator Username', '管理员用户名')">
          <el-input v-model="form.username" :placeholder="L('e.g. secadmin', '例如: secadmin')" autocomplete="username" />
        </el-form-item>
        <el-form-item :label="L('Strong Password', '设置高强度密码')">
          <el-input v-model="form.password" type="password" show-password :placeholder="L('At least 8 chars, letters & numbers', '至少 8 位，含字母与数字')" />
        </el-form-item>
        <el-form-item :label="L('Confirm Password', '确认密码')">
          <el-input v-model="form.confirm" type="password" show-password :placeholder="L('Re-enter administrator password', '再次输入管理员密码')" />
        </el-form-item>
        <el-button type="primary" :loading="submitting" style="width:100%;margin-top:8px" native-type="submit">
          {{ L('Complete Setup & Go to Sign In', '完成初始化并进入登录') }}
        </el-button>
      </el-form>
    </div>
  </div>
</template>

<script setup lang="ts">
import { reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { api, notifyError } from '../api/client'
import { isZh, L, toggleLocale } from '../i18n'
import { useAuthStore } from '../stores/auth'

const router = useRouter()
const auth = useAuthStore()
const submitting = ref(false)
const form = reactive({ username: 'admin', password: '', confirm: '' })

async function onSubmit() {
  if (!form.username || !form.password) {
    ElMessage.warning(L('Please complete username and password', '请填写完整的用户名和密码'))
    return
  }
  if (form.password !== form.confirm) {
    ElMessage.warning(L('Passwords do not match', '两次输入的密码不一致'))
    return
  }
  submitting.value = true
  try {
    await api.setupAdmin({ username: form.username, password: form.password })
    auth.initialized = true
    ElMessage.success(L('Administrator initialized! Please sign in.', '管理员初始化成功，请登录'))
    router.replace('/login')
  } catch (e) {
    notifyError(e, L('Initialization failed', '初始化失败'))
  } finally {
    submitting.value = false
  }
}
</script>
