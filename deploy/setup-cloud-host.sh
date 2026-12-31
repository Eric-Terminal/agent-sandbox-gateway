#!/usr/bin/env bash
# 通用 Linux (Debian/Ubuntu) 沙箱宿主机幂等初始化脚本
# 功能：
#   1. 安装 Docker CE 与 gVisor (runsc) 并注册至 /etc/docker/daemon.json（默认启用 systrap 平台，无需 KVM）
#   2. 构建通用沙箱基础镜像（支持 USE_CN_MIRROR=true 开启国内源加速）
#   3. 幂等创建禁止外网直连且关闭容器互通（--internal, enable_icc=false）的隔离网桥
#   4. 可选加固 sshd（仅在确认 authorized_keys 非空后关闭密码登录）
#   5. 可选向 authorized_keys 追加受限 SSH 反向隧道公钥（仅允许转发指定本机回环端口）

set -euo pipefail

# 可通过环境变量或命令行参数覆盖的配置项
SANDBOX_NETWORK_NAME="${SANDBOX_NETWORK_NAME:-sandbox_net}"
SANDBOX_BRIDGE_IFACE="${SANDBOX_BRIDGE_IFACE:-br_asg_sbx}"
SANDBOX_NETWORK_SUBNET="${SANDBOX_NETWORK_SUBNET:-172.28.0.0/16}"
SANDBOX_NETWORK_GATEWAY="${SANDBOX_NETWORK_GATEWAY:-172.28.0.1}"
SANDBOX_PROXY_PORT="${SANDBOX_PROXY_PORT:-3128}"
SANDBOX_IMAGE="${SANDBOX_IMAGE:-agent-sandbox-base:latest}"
SANDBOX_DOCKERFILE="${SANDBOX_DOCKERFILE:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/sandbox.Dockerfile}"
GVISOR_PLATFORM="${GVISOR_PLATFORM:-systrap}"
USE_CN_MIRROR="${USE_CN_MIRROR:-false}"
DOCKER_REGISTRY_MIRRORS="${DOCKER_REGISTRY_MIRRORS:-}"
HARDEN_SSHD="${HARDEN_SSHD:-false}"
TUNNEL_LISTEN_PORT="${TUNNEL_LISTEN_PORT:-17890}"
TUNNEL_PUBKEY="${TUNNEL_PUBKEY:-}"
BOOTSTRAP_PROXY="${BOOTSTRAP_PROXY:-}"
SSH_AUTHORIZED_KEYS="${SSH_AUTHORIZED_KEYS:-/root/.ssh/authorized_keys}"

usage() {
    cat <<'EOF'
用法: setup-cloud-host.sh [选项]

可选参数（也可通过同名环境变量传入）:
  --network-name NAME        隔离网桥名称（默认: sandbox_net）
  --network-subnet CIDR      隔离网桥子网（默认: 172.28.0.0/16）
  --network-gateway IP       隔离网桥网关（默认: 172.28.0.1）
  --image NAME:TAG           沙箱镜像名称（默认: agent-sandbox-base:latest）
  --use-cn-mirror            构建镜像与配置 Docker 时启用国内镜像加速
  --registry-mirrors CSV     逗号分隔的 Docker Hub 镜像加速地址列表
  --harden-sshd              在确认 authorized_keys 非空后关闭 SSH 密码登录
  --tunnel-port PORT         SSH 反向隧道允许监听的本机回环端口（默认: 17890）
  --tunnel-pubkey KEY        受限反向隧道客户端的 SSH 公钥内容（自动附加 restrict 限制）
  --bootstrap-proxy URL      仅在下载 gVisor 与初次拉取基础镜像期间临时使用的 HTTP 代理（完成后自动清除）
  -h, --help                 显示此帮助信息
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --network-name) SANDBOX_NETWORK_NAME="$2"; shift 2 ;;
        --network-subnet) SANDBOX_NETWORK_SUBNET="$2"; shift 2 ;;
        --network-gateway) SANDBOX_NETWORK_GATEWAY="$2"; shift 2 ;;
        --image) SANDBOX_IMAGE="$2"; shift 2 ;;
        --use-cn-mirror) USE_CN_MIRROR="true"; shift ;;
        --registry-mirrors) DOCKER_REGISTRY_MIRRORS="$2"; shift 2 ;;
        --harden-sshd) HARDEN_SSHD="true"; shift ;;
        --tunnel-port) TUNNEL_LISTEN_PORT="$2"; shift 2 ;;
        --tunnel-pubkey) TUNNEL_PUBKEY="$2"; shift 2 ;;
        --bootstrap-proxy) BOOTSTRAP_PROXY="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "错误: 未知参数 $1" >&2; usage; exit 1 ;;
    esac
done

if [[ "$(id -u)" -ne 0 ]]; then
    echo "错误: 请使用 root 权限运行本脚本" >&2
    exit 1
fi

if [[ ! -f /etc/os-release ]]; then
    echo "错误: 无法识别当前 Linux 发行版" >&2
    exit 1
fi
# shellcheck disable=SC1091
source /etc/os-release
OS_ID="${ID:-debian}"
OS_CODENAME="${VERSION_CODENAME:-}"
ARCH="$(dpkg --print-architecture)"

log() {
    printf '[setup-host] %s\n' "$*"
}

install_base_deps() {
    log "安装基础系统工具与文件系统依赖..."
    apt-get update -y
    apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        e2fsprogs \
        gnupg \
        jq \
        lsb-release \
        zstd
}

install_docker() {
    if command -v docker >/dev/null 2>&1; then
        log "检测到 Docker 已安装: $(docker --version)"
        return
    fi

    log "安装 Docker CE（发行版: ${OS_ID} ${OS_CODENAME}, 架构: ${ARCH}）..."
    install -m 0755 -d /etc/apt/keyrings
    local docker_base="https://download.docker.com/linux/${OS_ID}"
    if [[ "${USE_CN_MIRROR}" == "true" || "${USE_CN_MIRROR}" == "1" ]]; then
        docker_base="https://mirrors.tuna.tsinghua.edu.cn/docker-ce/linux/${OS_ID}"
    fi

    curl -fsSL "${docker_base}/gpg" | gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg
    chmod a+r /etc/apt/keyrings/docker.gpg

    cat >/etc/apt/sources.list.d/docker.list <<EOF
deb [arch=${ARCH} signed-by=/etc/apt/keyrings/docker.gpg] ${docker_base} ${OS_CODENAME} stable
EOF

    apt-get update -y
    apt-get install -y --no-install-recommends docker-ce docker-ce-cli containerd.io
    systemctl enable --now docker
}

install_gvisor() {
    if command -v runsc >/dev/null 2>&1; then
        log "检测到 gVisor (runsc) 已安装: $(runsc --version | head -n 1)"
        return
    fi

    log "安装官方 gVisor (runsc)..."
    local uname_arch
    uname_arch="$(uname -m)"
    local gvisor_url="https://storage.googleapis.com/gvisor/releases/release/latest/${uname_arch}"
    local tmp_dir
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "${tmp_dir}"' RETURN

    local curl_proxy_args=()
    if [[ -n "${BOOTSTRAP_PROXY}" ]]; then
        curl_proxy_args=(-x "${BOOTSTRAP_PROXY}")
    fi

    curl -fsSL "${curl_proxy_args[@]}" "${gvisor_url}/runsc" -o "${tmp_dir}/runsc"
    curl -fsSL "${curl_proxy_args[@]}" "${gvisor_url}/runsc.sha512" -o "${tmp_dir}/runsc.sha512"
    curl -fsSL "${curl_proxy_args[@]}" "${gvisor_url}/containerd-shim-runsc-v1" -o "${tmp_dir}/containerd-shim-runsc-v1"
    curl -fsSL "${curl_proxy_args[@]}" "${gvisor_url}/containerd-shim-runsc-v1.sha512" -o "${tmp_dir}/containerd-shim-runsc-v1.sha512"

    (
        cd "${tmp_dir}"
        sha512sum -c runsc.sha512 -c containerd-shim-runsc-v1.sha512
    )
    install -m 0755 "${tmp_dir}/runsc" /usr/local/bin/runsc
    install -m 0755 "${tmp_dir}/containerd-shim-runsc-v1" /usr/local/bin/containerd-shim-runsc-v1
}

configure_docker_daemon() {
    log "配置 /etc/docker/daemon.json（注册 runsc --platform=${GVISOR_PLATFORM}）..."
    mkdir -p /etc/docker
    local daemon_json="/etc/docker/daemon.json"
    if [[ ! -s "${daemon_json}" ]]; then
        echo '{}' >"${daemon_json}"
    fi

    local mirrors_json='[]'
    if [[ -n "${DOCKER_REGISTRY_MIRRORS}" ]]; then
        mirrors_json="$(printf '%s' "${DOCKER_REGISTRY_MIRRORS}" | jq -Rc 'split(",") | map(gsub("^\\s+|\\s+$"; "")) | map(select(length > 0))')"
    fi

    local tmp_json
    tmp_json="$(mktemp)"
    jq \
        --arg platform "${GVISOR_PLATFORM}" \
        --argjson mirrors "${mirrors_json}" \
        '
        .["exec-opts"] = (.["exec-opts"] // ["native.cgroupdriver=systemd"]) |
        .runtimes = (.runtimes // {}) |
        .runtimes.runsc = {
            "path": "/usr/local/bin/runsc",
            "runtimeArgs": ["--platform=" + $platform]
        } |
        (if ($mirrors | length) > 0 then .["registry-mirrors"] = $mirrors else . end)
        ' "${daemon_json}" >"${tmp_json}"

    mv "${tmp_json}" "${daemon_json}"
    chmod 0644 "${daemon_json}"
    systemctl restart docker
}

build_sandbox_image() {
    if [[ ! -f "${SANDBOX_DOCKERFILE}" ]]; then
        log "警告: 未找到 ${SANDBOX_DOCKERFILE}，跳过沙箱镜像构建"
        return
    fi

    local mirror_arg="0"
    if [[ "${USE_CN_MIRROR}" == "true" || "${USE_CN_MIRROR}" == "1" ]]; then
        mirror_arg="1"
    fi

    log "构建沙箱基础镜像 ${SANDBOX_IMAGE}（USE_CN_MIRROR=${mirror_arg}）..."
    local dropin_dir="/etc/systemd/system/docker.service.d"
    local dropin_file="${dropin_dir}/99-asg-bootstrap-proxy.conf"
    if [[ -n "${BOOTSTRAP_PROXY}" ]]; then
        mkdir -p "${dropin_dir}"
        cat >"${dropin_file}" <<EOF
[Service]
Environment="HTTP_PROXY=${BOOTSTRAP_PROXY}"
Environment="HTTPS_PROXY=${BOOTSTRAP_PROXY}"
Environment="NO_PROXY=localhost,127.0.0.1,tsinghua.edu.cn,huaweicloud.com,aliyun.com,aliyuncs.com,npmmirror.com"
EOF
        systemctl daemon-reload
        systemctl restart docker
    fi

    docker build \
        --build-arg "USE_CN_MIRROR=${mirror_arg}" \
        -f "${SANDBOX_DOCKERFILE}" \
        -t "${SANDBOX_IMAGE}" \
        "$(dirname "${SANDBOX_DOCKERFILE}")"

    if [[ -f "${dropin_file}" ]]; then
        rm -f "${dropin_file}"
        systemctl daemon-reload
        systemctl restart docker
    fi
}

ensure_isolated_network() {
    if docker network inspect "${SANDBOX_NETWORK_NAME}" >/dev/null 2>&1; then
        log "隔离网桥 ${SANDBOX_NETWORK_NAME} 已存在，跳过创建"
        return
    fi

    log "创建隔离网桥 ${SANDBOX_NETWORK_NAME} (iface=${SANDBOX_BRIDGE_IFACE}, ${SANDBOX_NETWORK_SUBNET}, gateway=${SANDBOX_NETWORK_GATEWAY}, --internal, enable_icc=false)..."
    docker network create \
        --driver bridge \
        --internal \
        --subnet "${SANDBOX_NETWORK_SUBNET}" \
        --gateway "${SANDBOX_NETWORK_GATEWAY}" \
        -o com.docker.network.bridge.enable_icc=false \
        -o "com.docker.network.bridge.name=${SANDBOX_BRIDGE_IFACE}" \
        "${SANDBOX_NETWORK_NAME}"
}

configure_host_input_firewall() {
    log "配置宿主机 INPUT 防火墙（沙箱网桥 ${SANDBOX_BRIDGE_IFACE} 仅允许访问 ${SANDBOX_NETWORK_GATEWAY}:${SANDBOX_PROXY_PORT} 七层代理，封锁宿主机其余所有端口）..."
    apt-get install -y --no-install-recommends iptables >/dev/null 2>&1 || true

    local fw_script="/usr/local/sbin/asg-sandbox-firewall.sh"
    cat >"${fw_script}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
IFACE="${SANDBOX_BRIDGE_IFACE}"
GW="${SANDBOX_NETWORK_GATEWAY}"
PORT="${SANDBOX_PROXY_PORT}"

if command -v iptables >/dev/null 2>&1; then
    iptables -N ASG_SANDBOX_IN 2>/dev/null || iptables -F ASG_SANDBOX_IN
    iptables -A ASG_SANDBOX_IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A ASG_SANDBOX_IN -p tcp -d "\${GW}" --dport "\${PORT}" -j ACCEPT
    iptables -A ASG_SANDBOX_IN -j DROP
    iptables -C INPUT -i "\${IFACE}" -j ASG_SANDBOX_IN 2>/dev/null || iptables -I INPUT 1 -i "\${IFACE}" -j ASG_SANDBOX_IN
fi

if command -v ip6tables >/dev/null 2>&1; then
    ip6tables -C INPUT -i "\${IFACE}" -j DROP 2>/dev/null || ip6tables -I INPUT 1 -i "\${IFACE}" -j DROP
fi
EOF
    chmod 0755 "${fw_script}"
    "${fw_script}"

    cat >/etc/systemd/system/asg-sandbox-firewall.service <<EOF
[Unit]
Description=Agent Sandbox Gateway Host INPUT Firewall Lock
After=network.target docker.service
Requires=docker.service

[Service]
Type=oneshot
ExecStart=${fw_script}
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable asg-sandbox-firewall.service
}

install_tunnel_pubkey() {
    if [[ -z "${TUNNEL_PUBKEY}" ]]; then
        return
    fi

    log "追加受限 SSH 反向隧道公钥至 ${SSH_AUTHORIZED_KEYS}（仅允许监听 127.0.0.1:${TUNNEL_LISTEN_PORT}）..."
    mkdir -p "$(dirname "${SSH_AUTHORIZED_KEYS}")"
    chmod 0700 "$(dirname "${SSH_AUTHORIZED_KEYS}")"
    touch "${SSH_AUTHORIZED_KEYS}"
    chmod 0600 "${SSH_AUTHORIZED_KEYS}"

    local key_body
    key_body="$(printf '%s' "${TUNNEL_PUBKEY}" | awk '{print $1 " " $2}')"
    if grep -Fq "${key_body}" "${SSH_AUTHORIZED_KEYS}"; then
        log "该隧道公钥已存在于 ${SSH_AUTHORIZED_KEYS}，跳过重复追加"
        return
    fi

    local entry="restrict,port-forwarding,permitlisten=\"127.0.0.1:${TUNNEL_LISTEN_PORT}\",command=\"/bin/false\" ${TUNNEL_PUBKEY}"
    printf '%s\n' "${entry}" >>"${SSH_AUTHORIZED_KEYS}"
}

harden_sshd() {
    if [[ "${HARDEN_SSHD}" != "true" && "${HARDEN_SSHD}" != "1" ]]; then
        return
    fi

    # 强制先确认 authorized_keys 非空，防止关闭密码登录后导致管理员锁死
    if [[ ! -s "${SSH_AUTHORIZED_KEYS}" ]] || ! grep -Eq '^(restrict,|ssh-|ecdsa-)' "${SSH_AUTHORIZED_KEYS}"; then
        echo "错误: ${SSH_AUTHORIZED_KEYS} 为空或不含有效公钥，已拒绝关闭 SSH 密码登录以防锁死" >&2
        exit 1
    fi

    log "加固 sshd 配置：关闭密码登录并确保公钥登录开启..."
    mkdir -p /etc/ssh/sshd_config.d
    cat >/etc/ssh/sshd_config.d/99-agent-sandbox-hardening.conf <<'EOF'
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
EOF

    sshd -t
    systemctl reload ssh 2>/dev/null || systemctl reload sshd
}

main() {
    install_base_deps
    install_docker
    install_gvisor
    configure_docker_daemon
    build_sandbox_image
    ensure_isolated_network
    configure_host_input_firewall
    install_tunnel_pubkey
    harden_sshd
    log "沙箱宿主机初始化完成。"
}

main "$@"
