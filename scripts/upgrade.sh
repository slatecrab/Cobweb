#!/usr/bin/env bash
set -euo pipefail

ROLE="${1:-server}"
if [[ "${ROLE}" != "server" && "${ROLE}" != "probe" ]]; then
  echo "用法: sudo bash scripts/upgrade.sh [server|probe]" >&2
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] 请使用 root 或 sudo 权限执行升级脚本" >&2
  exit 1
fi

ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64|amd64) SUFFIX="linux-amd64" ;;
  aarch64|arm64) SUFFIX="linux-arm64" ;;
  *) echo "[ERROR] 不支持的 CPU 架构: ${ARCH}" >&2; exit 1 ;;
esac

TS="$(date +%Y%m%d-%H%M%S)"
CONF_DIR="/etc/nettrap"

if [[ "${ROLE}" == "server" ]]; then
  SVC_NAME="nettrap-server"
  BIN_TARGET="/usr/local/bin/nettrap-server"
  DATA_DIR="/var/lib/nettrap"
  DB_NAME="server.db"
  CONF_FILE="${CONF_DIR}/server.yaml"
  BIN_SRC="./bin/nettrap-server-${SUFFIX}"
  [[ -f "./nettrap-server" ]] && BIN_SRC="./nettrap-server"
else
  SVC_NAME="nettrap-probe"
  BIN_TARGET="/usr/local/bin/nettrap-probe"
  DATA_DIR="/var/lib/nettrap-probe"
  DB_NAME="probe.db"
  CONF_FILE="${CONF_DIR}/probe.yaml"
  BIN_SRC="./bin/nettrap-probe-${SUFFIX}"
  [[ -f "./nettrap-probe" ]] && BIN_SRC="./nettrap-probe"
fi

if [[ ! -f "${BIN_SRC}" ]]; then
  echo "[ERROR] 未找到新版本二进制文件: ${BIN_SRC}" >&2
  exit 1
fi

echo "[1/4] 停止运行中的 ${SVC_NAME} 服务..."
systemctl stop "${SVC_NAME}.service" 2>/dev/null || true

echo "[2/4] 备份 SQLite 数据库与配置文件..."
mkdir -p "${DATA_DIR}/backups"
if [[ -f "${DATA_DIR}/${DB_NAME}" ]]; then
  cp -a "${DATA_DIR}/${DB_NAME}" "${DATA_DIR}/backups/pre-upgrade-${TS}.db"
  chown nettrap:nettrap "${DATA_DIR}/backups/pre-upgrade-${TS}.db" 2>/dev/null || true
  chmod 0600 "${DATA_DIR}/backups/pre-upgrade-${TS}.db"
  echo "  -> 数据库已备份至 ${DATA_DIR}/backups/pre-upgrade-${TS}.db"
fi
if [[ -f "${CONF_FILE}" ]]; then
  cp -a "${CONF_FILE}" "${CONF_FILE}.bak-${TS}"
fi

echo "[3/4] 替换二进制文件与探针分发包..."
install -m 0755 "${BIN_SRC}" "${BIN_TARGET}"
if [[ "${ROLE}" == "server" ]]; then
  install -d -m 0755 /usr/local/share/nettrap/probes
  for PBIN in ./bin/nettrap-probe-*; do
    [[ -f "${PBIN}" ]] && install -m 0755 "${PBIN}" /usr/local/share/nettrap/probes/
  done
  [[ -f "./deploy/systemd/nettrap-server.service" ]] && install -m 0644 "./deploy/systemd/nettrap-server.service" "/etc/systemd/system/nettrap-server.service"
else
  command -v setcap >/dev/null 2>&1 && setcap 'cap_net_bind_service=+ep' "${BIN_TARGET}" || true
  [[ -f "./deploy/systemd/nettrap-probe.service" ]] && install -m 0644 "./deploy/systemd/nettrap-probe.service" "/etc/systemd/system/nettrap-probe.service"
fi
systemctl daemon-reload

echo "[4/4] 启动服务并校验健康状态..."
systemctl start "${SVC_NAME}.service"
sleep 1
if systemctl is-active --quiet "${SVC_NAME}.service"; then
  echo "[OK] Cobweb 蛛网 (${SVC_NAME}) 平滑升级成功！当前版本: $(${BIN_TARGET} -version)"
else
  echo "[ERROR] 服务启动失败，请执行 journalctl -u ${SVC_NAME} -n 50 排查" >&2
  exit 1
fi
