#!/usr/bin/env bash
set -euo pipefail

ROLE="${1:-all}"
PURGE=0
for arg in "$@"; do
  if [[ "${arg}" == "--purge" ]]; then
    PURGE=1
  fi
done
if [[ "${ROLE}" == "--purge" ]]; then
  ROLE="all"
fi

if [[ "${ROLE}" != "server" && "${ROLE}" != "probe" && "${ROLE}" != "all" ]]; then
  echo "用法: sudo bash scripts/uninstall.sh [server|probe|all] [--purge]" >&2
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] 请使用 root 或 sudo 权限执行卸载脚本" >&2
  exit 1
fi

remove_unit() {
  local svc="$1"
  if systemctl list-unit-files | grep -q "^${svc}.service"; then
    systemctl stop "${svc}.service" 2>/dev/null || true
    systemctl disable "${svc}.service" 2>/dev/null || true
  fi
  rm -f "/etc/systemd/system/${svc}.service" "/usr/local/bin/${svc}"
}

echo "[1/3] 停止并移除 systemd 服务与二进制文件..."
if [[ "${ROLE}" == "server" || "${ROLE}" == "all" ]]; then
  remove_unit "nettrap-server"
  rm -rf /usr/local/share/nettrap/probes
fi
if [[ "${ROLE}" == "probe" || "${ROLE}" == "all" ]]; then
  remove_unit "nettrap-probe"
fi
systemctl daemon-reload

echo "[2/3] 处理配置与本地持久化数据..."
if [[ "${PURGE}" -eq 1 ]]; then
  [[ "${ROLE}" == "server" || "${ROLE}" == "all" ]] && rm -rf /var/lib/nettrap /etc/nettrap/server.yaml
  [[ "${ROLE}" == "probe" || "${ROLE}" == "all" ]] && rm -rf /var/lib/nettrap-probe /etc/nettrap/probe.yaml
  if [[ "${ROLE}" == "all" ]]; then
    rm -rf /etc/nettrap /var/log/nettrap
    id -u nettrap >/dev/null 2>&1 && userdel nettrap 2>/dev/null || true
  fi
  echo "[OK] Cobweb 蛛网 (${ROLE}) 已彻底卸载并清理全部数据库与配置文件 (--purge)。"
else
  echo "[OK] Cobweb 蛛网 (${ROLE}) 服务已停止并卸载（配置 /etc/nettrap 与数据库 /var/lib/nettrap* 已安全保留；如需彻底清除请加 --purge）。"
fi
