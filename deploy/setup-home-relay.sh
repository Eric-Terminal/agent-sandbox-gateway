#!/usr/bin/env bash
# 通用 SSH 反向代理隧道中继节点配置脚本
# 功能：
#   1. 生成专用无口令 ed25519 隧道密钥（避免复用管理员主私钥）
#   2. 输出需添加到远端沙箱宿主机 authorized_keys 的受限公钥授权行
#   3. 安装并配置 systemd 守护服务 sandbox-ssh-tunnel.service，断线自动重连保活

set -euo pipefail

RELAY_REMOTE_HOST="${RELAY_REMOTE_HOST:-}"
RELAY_REMOTE_USER="${RELAY_REMOTE_USER:-root}"
RELAY_REMOTE_SSH_PORT="${RELAY_REMOTE_SSH_PORT:-22}"
LOCAL_PROXY_HOST="${LOCAL_PROXY_HOST:-127.0.0.1}"
LOCAL_PROXY_PORT="${LOCAL_PROXY_PORT:-7895}"
REMOTE_TUNNEL_PORT="${REMOTE_TUNNEL_PORT:-17890}"
KEY_PATH="${KEY_PATH:-/root/.ssh/id_ed25519_sandbox_tunnel}"
SERVICE_NAME="${SERVICE_NAME:-sandbox-ssh-tunnel}"
START_NOW="${START_NOW:-false}"

usage() {
    cat <<'EOF'
用法: setup-home-relay.sh --remote-host <HOST> [选项]

必填参数（或设置同名环境变量）:
  --remote-host HOST          远端沙箱宿主机地址或域名（环境变量: RELAY_REMOTE_HOST）

可选参数:
  --remote-user USER          远端 SSH 用户名（默认: root，环境变量: RELAY_REMOTE_USER）
  --remote-ssh-port PORT      远端 SSH 端口（默认: 22，环境变量: RELAY_REMOTE_SSH_PORT）
  --local-proxy-host HOST     本机代理监听地址（默认: 127.0.0.1，环境变量: LOCAL_PROXY_HOST）
  --local-proxy-port PORT     本机代理监听端口（默认: 7895，环境变量: LOCAL_PROXY_PORT）
  --remote-tunnel-port PORT   映射到远端宿主机回环端口（默认: 17890，环境变量: REMOTE_TUNNEL_PORT）
  --key-path PATH             专用 ed25519 密钥路径（默认: /root/.ssh/id_ed25519_sandbox_tunnel）
  --start                     写入 systemd 服务后立即启动（确保公钥已添加到远端宿主机）
  -h, --help                  显示此帮助信息
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --remote-host) RELAY_REMOTE_HOST="$2"; shift 2 ;;
        --remote-user) RELAY_REMOTE_USER="$2"; shift 2 ;;
        --remote-ssh-port) RELAY_REMOTE_SSH_PORT="$2"; shift 2 ;;
        --local-proxy-host) LOCAL_PROXY_HOST="$2"; shift 2 ;;
        --local-proxy-port) LOCAL_PROXY_PORT="$2"; shift 2 ;;
        --remote-tunnel-port) REMOTE_TUNNEL_PORT="$2"; shift 2 ;;
        --key-path) KEY_PATH="$2"; shift 2 ;;
        --start) START_NOW="true"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "错误: 未知参数 $1" >&2; usage; exit 1 ;;
    esac
done

if [[ "$(id -u)" -ne 0 ]]; then
    echo "错误: 请使用 root 权限运行本脚本" >&2
    exit 1
fi

if [[ -z "${RELAY_REMOTE_HOST}" ]]; then
    echo "错误: 必须通过 --remote-host 或环境变量 RELAY_REMOTE_HOST 指定远端沙箱宿主机地址" >&2
    usage
    exit 1
fi

log() {
    printf '[setup-relay] %s\n' "$*"
}

generate_tunnel_key() {
    mkdir -p "$(dirname "${KEY_PATH}")"
    chmod 0700 "$(dirname "${KEY_PATH}")"

    if [[ -f "${KEY_PATH}" ]]; then
        log "检测到专用隧道密钥已存在: ${KEY_PATH}"
    else
        log "生成专用 ed25519 转发密钥: ${KEY_PATH}"
        ssh-keygen -t ed25519 -N "" -C "agent-sandbox-ssh-tunnel" -f "${KEY_PATH}"
        chmod 0600 "${KEY_PATH}"
    fi
}

install_systemd_service() {
    local unit_path="/etc/systemd/system/${SERVICE_NAME}.service"
    log "写入 systemd 服务文件: ${unit_path}"

    cat >"${unit_path}" <<EOF
[Unit]
Description=Agent Sandbox Gateway SSH 反向代理隧道保活服务
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/ssh -N -T \\
    -i ${KEY_PATH} \\
    -p ${RELAY_REMOTE_SSH_PORT} \\
    -o BatchMode=yes \\
    -o ExitOnForwardFailure=yes \\
    -o ServerAliveInterval=20 \\
    -o ServerAliveCountMax=3 \\
    -o StrictHostKeyChecking=accept-new \\
    -R 127.0.0.1:${REMOTE_TUNNEL_PORT}:${LOCAL_PROXY_HOST}:${LOCAL_PROXY_PORT} \\
    ${RELAY_REMOTE_USER}@${RELAY_REMOTE_HOST}
Restart=always
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF

    chmod 0644 "${unit_path}"
    systemctl daemon-reload
    systemctl enable "${SERVICE_NAME}.service"
}

main() {
    generate_tunnel_key
    install_systemd_service

    local pubkey
    pubkey="$(cat "${KEY_PATH}.pub")"

    echo
    echo "========================================================================"
    echo "请将以下受限公钥行添加到远端宿主机 (${RELAY_REMOTE_HOST}) 的 authorized_keys："
    echo
    echo "restrict,port-forwarding,permitlisten=\"127.0.0.1:${REMOTE_TUNNEL_PORT}\",command=\"/bin/false\" ${pubkey}"
    echo
    echo "也可直接传递给宿主机初始化脚本："
    echo "  ./setup-cloud-host.sh --tunnel-port ${REMOTE_TUNNEL_PORT} --tunnel-pubkey '${pubkey}'"
    echo "========================================================================"
    echo

    if [[ "${START_NOW}" == "true" || "${START_NOW}" == "1" ]]; then
        log "启动 ${SERVICE_NAME}.service ..."
        systemctl restart "${SERVICE_NAME}.service"
        systemctl status --no-pager "${SERVICE_NAME}.service" || true
    else
        log "服务已注册并设为开机自启；在远端添加上述公钥后，请执行: systemctl start ${SERVICE_NAME}.service"
    fi
}

main "$@"
