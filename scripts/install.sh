#!/usr/bin/env bash
set -euo pipefail

ROLE="${1:-server}"
if [[ "${ROLE}" != "server" && "${ROLE}" != "probe" ]]; then
  echo "用法: sudo bash scripts/install.sh [server|probe]" >&2
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] 请使用 root 或 sudo 权限执行安装脚本" >&2
  exit 1
fi

ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64|amd64) SUFFIX="linux-amd64" ;;
  aarch64|arm64) SUFFIX="linux-arm64" ;;
  *) echo "[ERROR] 不支持的 CPU 架构: ${ARCH}" >&2; exit 1 ;;
esac

if ! getent group nettrap >/dev/null 2>&1; then
  groupadd --system nettrap
fi
if ! id -u nettrap >/dev/null 2>&1; then
  useradd --system --gid nettrap --home-dir /var/lib/nettrap --no-create-home --shell /usr/sbin/nologin nettrap
fi

install -d -m 0750 -o root -g nettrap /etc/nettrap
install -d -m 0750 -o nettrap -g nettrap /var/log/nettrap

if [[ "${ROLE}" == "server" ]]; then
  BIN_SRC="./bin/nettrap-server-${SUFFIX}"
  [[ -f "./nettrap-server" ]] && BIN_SRC="./nettrap-server"
  install -d -m 0700 -o nettrap -g nettrap /var/lib/nettrap /var/lib/nettrap/backups
  install -d -m 0755 /usr/local/share/nettrap/probes
  install -m 0755 "${BIN_SRC}" /usr/local/bin/nettrap-server
  for PBIN in ./bin/nettrap-probe-*; do
    [[ -f "${PBIN}" ]] && install -m 0755 "${PBIN}" /usr/local/share/nettrap/probes/
  done
  [[ ! -f /etc/nettrap/server.yaml ]] && install -m 0640 -o root -g nettrap ./configs/server.yaml /etc/nettrap/server.yaml
  install -m 0644 ./deploy/systemd/nettrap-server.service /etc/systemd/system/nettrap-server.service
  systemctl daemon-reload
  systemctl enable --now nettrap-server.service
  echo "[OK] NetTrap Server 安装并启动完成 (Web: 127.0.0.1:8090, 探针心跳中心: 0.0.0.0:50006)"
else
  BIN_SRC="./bin/nettrap-probe-${SUFFIX}"
  [[ -f "./nettrap-probe" ]] && BIN_SRC="./nettrap-probe"
  install -d -m 0700 -o nettrap -g nettrap /var/lib/nettrap-probe /var/lib/nettrap-probe/backups /var/lib/nettrap-probe/certs
  install -m 0755 "${BIN_SRC}" /usr/local/bin/nettrap-probe
  command -v setcap >/dev/null 2>&1 && setcap 'cap_net_bind_service=+ep' /usr/local/bin/nettrap-probe || true
  [[ ! -f /etc/nettrap/probe.yaml ]] && install -m 0640 -o root -g nettrap ./configs/probe.yaml /etc/nettrap/probe.yaml
  install -m 0644 ./deploy/systemd/nettrap-probe.service /etc/systemd/system/nettrap-probe.service
  systemctl daemon-reload
  systemctl enable --now nettrap-probe.service
  echo "[OK] NetTrap Probe 探针安装并启动完成 (请确认 /etc/nettrap/probe.yaml 中 server_addr 指向 Server:50006)"
fi
