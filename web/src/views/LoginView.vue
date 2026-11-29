<template>
  <div style="min-height:100vh;display:flex;align-items:center;justify-content:center;background:radial-gradient(circle at top,#162544,#090e1a 70%)">
    <div class="soc-card" style="width:400px;padding:30px">
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:18px">
        <div style="display:flex;align-items:center;gap:10px">
          <div style="width:36px;height:36px;border-radius:8px;background:linear-gradient(135deg,#0ea5e9,#2563eb);display:flex;align-items:center;justify-content:center;font-weight:800;color:#fff">
            CW
          </div>
          <div>
            <h2 style="margin:0;font-size:19px;color:#f8fafc">{{ L('Cobweb', 'Cobweb 蛛网') }}</h2>
          </div>
        </div>
        <el-button size="small" plain @click="toggleLocale">
          {{ isZh ? 'EN' : '中文' }}
        </el-button>
      </div>

      <el-form :model="form" label-position="top" @submit.prevent="onLogin">
        <el-form-item :label="L('Administrator Username', '管理员账号')">
          <el-input v-model="form.username" :placeholder="L('Enter administrator username', '输入管理员用户名')" autocomplete="username" />
        </el-form-item>
        <el-form-item :label="L('Password', '登录密码')">
          <el-input v-model="form.password" type="password" show-password :placeholder="L('Enter password', '输入密码')" autocomplete="current-password" />
        </el-form-item>
        <el-button type="primary" :loading="loading" style="width:100%;margin-top:8px" native-type="submit">
          {{ L('Sign In Securely', '安全登录') }}
        </el-button>
      </el-form>
    </div>
  </div>
</template>

<script setup lang="ts">
import { reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { notifyError } from '../api/client'
import { isZh, L, toggleLocale } from '../i18n'
import { useAuthStore } from '../stores/auth'

const router = useRouter()
const auth = useAuthStore()
const loading = ref(false)
const form = reactive({ username: '', password: '' })

async function onLogin() {
  if (!form.username || !form.password) {
    ElMessage.warning(L('Please enter both username and password', '请输入账号和密码'))
    return
  }
  loading.value = true
  try {
    await auth.login(form.username, form.password)
    ElMessage.success(L('Signed in successfully', '登录成功'))
    router.replace('/dashboard')
  } catch (e) {
    notifyError(e, L('Sign-in failed', '登录失败'))
  } finally {
    loading.value = false
  }
}
</script>
