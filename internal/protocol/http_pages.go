package protocol

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const (
	// MaxCustomHTMLBytes caps uploaded single-page HTML decoys at 512 KB so probes remain OOM-immune under high concurrency.
	MaxCustomHTMLBytes = 512 * 1024
	// MaxHTTPHeaderBytes caps incoming HTTP request line + headers on honeypot ports to block Giant-Header / Slowloris memory abuse.
	MaxHTTPHeaderBytes = 16 * 1024
	// MaxHTTPHeaderCount caps header lines per HTTP request.
	MaxHTTPHeaderCount = 64
)

// DefaultAdminLoginHTML is the built-in single-file simulated Administrator Login Portal served by HTTP/HTTPS probes out of the box.
// Language behavior: Defaults to English ("System Management Console"), and automatically adapts to Chinese in the browser
// when navigator.language starts with "zh" (falls back to English when browser language is absent or non-Chinese).
const DefaultAdminLoginHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>System Management Console - Sign In</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;display:flex;align-items:center;justify-content:center;background:linear-gradient(135deg,#0f172a 0%,#1e293b 55%,#0f2942 100%);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;color:#1e293b;padding:20px}
.login-shell{width:100%;max-width:400px;background:#ffffff;border-radius:12px;box-shadow:0 20px 50px rgba(0,0,0,.38);overflow:hidden;border:1px solid rgba(255,255,255,.12)}
.login-head{background:#1e3a5f;color:#f8fafc;padding:26px 28px 22px;border-bottom:3px solid #2563eb}
.brand-row{display:flex;align-items:center;gap:10px;margin-bottom:6px}
.brand-icon{width:32px;height:32px;border-radius:7px;background:rgba(59,130,246,.25);border:1px solid rgba(147,197,253,.4);display:flex;align-items:center;justify-content:center}
.brand-icon svg{width:18px;height:18px;fill:#93c5fd}
.login-head h1{font-size:18px;font-weight:600;letter-spacing:.3px}
.login-head p{font-size:12px;color:#cbd5e1}
.login-body{padding:26px 28px 24px}
.alert-err{display:none;background:#fef2f2;border:1px solid #fecaca;color:#b91c1c;font-size:13px;padding:9px 12px;border-radius:6px;margin-bottom:16px;line-height:1.45}
.alert-err.show{display:block}
.field{margin-bottom:16px}
.field label{display:block;font-size:13px;font-weight:500;color:#334155;margin-bottom:6px}
.field input[type="text"],.field input[type="password"]{width:100%;height:40px;padding:0 12px;border:1px solid #cbd5e1;border-radius:6px;font-size:14px;color:#0f172a;background:#f8fafc;transition:border-color .15s,background .15s}
.field input:focus{outline:none;border-color:#2563eb;background:#fff;box-shadow:0 0 0 3px rgba(37,99,235,.12)}
.meta-row{display:flex;align-items:center;justify-content:space-between;font-size:12px;color:#64748b;margin-bottom:18px}
.meta-row label{display:flex;align-items:center;gap:6px;cursor:pointer;user-select:none}
.btn-submit{width:100%;height:41px;border:none;border-radius:6px;background:#2563eb;color:#fff;font-size:14px;font-weight:600;letter-spacing:.6px;cursor:pointer;transition:background .15s}
.btn-submit:hover{background:#1d4ed8}
.btn-submit:disabled{background:#93c5fd;cursor:wait}
.login-foot{padding:13px 28px;background:#f8fafc;border-top:1px solid #e2e8f0;display:flex;justify-content:space-between;font-size:11px;color:#94a3b8}
</style>
</head>
<body>
<div class="login-shell">
  <div class="login-head">
    <div class="brand-row">
      <div class="brand-icon"><svg viewBox="0 0 24 24"><path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3zm0 10.99h6c-.53 4.12-3.28 7.79-6 8.94V13H6V6.3l6-2.25v8.94z"/></svg></div>
      <h1 id="tTitle">System Management Console</h1>
    </div>
    <p id="tSub">Unified Management Gateway · Sign in with administrator credentials</p>
  </div>
  <form id="loginForm" class="login-body" method="post" action="/login" autocomplete="on">
    <div id="errBox" class="alert-err">Invalid username or password. Please try again. (AUTH-401)</div>
    <div class="field">
      <label id="tUserLbl" for="username">Administrator Username</label>
      <input id="username" name="username" type="text" placeholder="Enter username (e.g. admin)" required maxlength="64" autocomplete="username">
    </div>
    <div class="field">
      <label id="tPassLbl" for="password">Password</label>
      <input id="password" name="password" type="password" placeholder="Enter password" required maxlength="72" autocomplete="current-password">
    </div>
    <div class="meta-row">
      <label><input type="checkbox" name="remember" value="1"> <span id="tRem">Keep me signed in</span></label>
      <span id="tSec">TLS Secured</span>
    </div>
    <button id="submitBtn" class="btn-submit" type="submit">Sign In</button>
  </form>
  <div class="login-foot">
    <span>Management Portal v3.4.2</span>
    <span>Authorized Access Only</span>
  </div>
</div>
<script>
(function(){
  var lang=((navigator.languages&&navigator.languages[0])||navigator.language||'en').toLowerCase();
  var zh=lang.indexOf('zh')===0;
  var txt=zh?{
    doc:'系统管理控制台 - 登录',title:'系统管理控制台',sub:'Unified Management Gateway · 请使用管理员凭据登录',
    uLbl:'管理员账号',uPh:'请输入管理员账号 (如 admin)',pLbl:'登录密码',pPh:'请输入登录密码',
    rem:'保持会话状态',sec:'安全加密连接',btn:'登 录',wait:'正在验证凭据...',
    err:'账号或密码错误，请核对后重新输入 (AUTH-401)'
  }:{
    doc:'System Management Console - Sign In',title:'System Management Console',sub:'Unified Management Gateway · Sign in with administrator credentials',
    uLbl:'Administrator Username',uPh:'Enter username (e.g. admin)',pLbl:'Password',pPh:'Enter password',
    rem:'Keep me signed in',sec:'TLS Secured',btn:'Sign In',wait:'Authenticating...',
    err:'Invalid username or password. Please try again. (AUTH-401)'
  };
  if(zh){
    document.documentElement.lang='zh-CN';document.title=txt.doc;
    document.getElementById('tTitle').textContent=txt.title;
    document.getElementById('tSub').textContent=txt.sub;
    document.getElementById('tUserLbl').textContent=txt.uLbl;
    document.getElementById('username').placeholder=txt.uPh;
    document.getElementById('tPassLbl').textContent=txt.pLbl;
    document.getElementById('password').placeholder=txt.pPh;
    document.getElementById('tRem').textContent=txt.rem;
    document.getElementById('tSec').textContent=txt.sec;
    document.getElementById('submitBtn').textContent=txt.btn;
    document.getElementById('errBox').textContent=txt.err;
  }
  var f=document.getElementById('loginForm'),b=document.getElementById('submitBtn'),e=document.getElementById('errBox');
  if(location.search.indexOf('err=')!==-1){e.className='alert-err show';}
  if(!f||!window.fetch)return;
  f.addEventListener('submit',function(ev){
    ev.preventDefault();
    e.className='alert-err';
    b.disabled=true;b.textContent=txt.wait;
    var body=new URLSearchParams(new FormData(f)).toString();
    fetch(f.getAttribute('action')||'/login',{
      method:'POST',
      headers:{'Content-Type':'application/x-www-form-urlencoded','Accept':'application/json'},
      body:body
    }).then(function(r){return r.json().catch(function(){return {};});}).then(function(d){
      setTimeout(function(){
        b.disabled=false;b.textContent=txt.btn;
        e.textContent=(d&&d.message)?d.message:txt.err;
        e.className='alert-err show';
        var p=document.getElementById('password');if(p)p.value='';
      },260);
    }).catch(function(){
      b.disabled=false;b.textContent=txt.btn;
      e.className='alert-err show';
    });
  });
})();
</script>
</body>
</html>`

var (
	defaultAdminLoginBytes = []byte(DefaultAdminLoginHTML)
	defaultAdminLoginErr   = []byte(strings.Replace(DefaultAdminLoginHTML, `id="errBox" class="alert-err"`, `id="errBox" class="alert-err show"`, 1))
)

func DefaultAdminLoginBytes() []byte {
	return defaultAdminLoginBytes
}

func DefaultAdminLoginErrorBytes() []byte {
	return defaultAdminLoginErr
}

// SanitizeHTMLFileName strips path components and dangerous characters from uploaded filenames.
func SanitizeHTMLFileName(name string) string {
	base := filepath.Base(strings.TrimSpace(strings.ReplaceAll(name, "\\", "/")))
	var sb strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '-' || r == '_' || r >= 0x4e00 && r <= 0x9fa5 {
			sb.WriteRune(r)
		}
	}
	cleaned := strings.Trim(sb.String(), ". ")
	if cleaned == "" {
		return "custom-login.html"
	}
	lower := strings.ToLower(cleaned)
	if !strings.HasSuffix(lower, ".html") && !strings.HasSuffix(lower, ".htm") {
		cleaned += ".html"
	}
	if len(cleaned) > 80 {
		cleaned = cleaned[len(cleaned)-80:]
	}
	return cleaned
}

// ValidateCustomHTML enforces strict single-HTML safety checks on both Server upload and Probe ingestion:
// - Size strictly bounded to <= 512 KB (anti-OOM on probes)
// - Valid UTF-8 text with zero NUL bytes and zero binary executable magic headers
// - Must contain recognizable HTML document/body/form tags
func ValidateCustomHTML(raw string) (string, error) {
	// Strip UTF-8 BOM if present
	cleaned := strings.TrimPrefix(raw, "\xef\xbb\xbf")
	trimmed := strings.TrimSpace(cleaned)
	if trimmed == "" {
		return "", errors.New("HTML 页面内容不能为空")
	}
	if len(cleaned) > MaxCustomHTMLBytes {
		return "", fmt.Errorf("单个 HTML 页面大小不能超过 %d KB (当前 %.1f KB)，请内联精简图片或脚本", MaxCustomHTMLBytes/1024, float64(len(cleaned))/1024.0)
	}
	if strings.IndexByte(cleaned, 0) >= 0 {
		return "", errors.New("检测到非法二进制空字节 (NUL)，仅允许上传纯文本 HTML 文件")
	}
	if !utf8.ValidString(cleaned) {
		return "", errors.New("HTML 文件必须为合法的 UTF-8 编码文本")
	}
	bPrefix := []byte(trimmed)
	if bytes.HasPrefix(bPrefix, []byte("MZ")) ||
		bytes.HasPrefix(bPrefix, []byte("\x7fELF")) ||
		bytes.HasPrefix(bPrefix, []byte("PK\x03\x04")) ||
		bytes.HasPrefix(bPrefix, []byte("%PDF-")) {
		return "", errors.New("禁止上传可执行程序、压缩包或非 HTML 二进制文件")
	}

	lower := strings.ToLower(trimmed)
	hasHTMLTag := strings.Contains(lower, "<!doctype html") ||
		strings.Contains(lower, "<html") ||
		strings.Contains(lower, "<head") ||
		strings.Contains(lower, "<body") ||
		strings.Contains(lower, "<form") ||
		strings.Contains(lower, "<div")
	if !hasHTMLTag {
		return "", errors.New("未检测到有效的 HTML 标签结构 (如 <html> / <body> / <form>)，请确认上传的是标准单页 HTML 文件")
	}
	return cleaned, nil
}
