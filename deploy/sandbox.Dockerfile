# syntax=docker/dockerfile:1
# 通用代码执行沙箱基础镜像（Debian 13 / trixie-slim）
# 默认使用官方软件源，适合全球开箱构建；
# 如需在国内网络环境加速构建，可通过 --build-arg USE_CN_MIRROR=1 或自定义镜像源参数覆盖。

FROM debian:trixie-slim

ARG USE_CN_MIRROR=0
ARG APT_MIRROR=mirrors.tuna.tsinghua.edu.cn
ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
ARG NPM_REGISTRY=https://registry.npmmirror.com

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# 按需切换 APT 镜像源（支持 Debian 13 DEB822 与传统 sources.list 格式）
RUN set -eux; \
    if [ "${USE_CN_MIRROR}" = "1" ] || [ "${USE_CN_MIRROR}" = "true" ]; then \
        if [ -f /etc/apt/sources.list.d/debian.sources ]; then \
            sed -i "s|deb.debian.org|${APT_MIRROR}|g; s|security.debian.org|${APT_MIRROR}|g" /etc/apt/sources.list.d/debian.sources; \
        elif [ -f /etc/apt/sources.list ]; then \
            sed -i "s|deb.debian.org|${APT_MIRROR}|g; s|security.debian.org|${APT_MIRROR}|g" /etc/apt/sources.list; \
        fi; \
    fi; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        bash \
        build-essential \
        ca-certificates \
        curl \
        git \
        jq \
        nodejs \
        npm \
        python3 \
        python3-pip \
        python3-venv \
        ripgrep; \
    rm -rf /var/lib/apt/lists/*

# 按需预置 pip 与 npm 镜像配置（全局生效，适配只读根文件系统容器）
RUN set -eux; \
    if [ "${USE_CN_MIRROR}" = "1" ] || [ "${USE_CN_MIRROR}" = "true" ]; then \
        mkdir -p /etc/pip; \
        printf "[global]\nindex-url = %s\n" "${PIP_INDEX_URL}" > /etc/pip.conf; \
        npm config --global set registry "${NPM_REGISTRY}"; \
    fi

# 创建固定 UID/GID 1000 的非特权沙箱用户，与宿主机工作区属主对齐
RUN set -eux; \
    if ! getent group 1000 >/dev/null 2>&1; then \
        groupadd --gid 1000 sandbox; \
    fi; \
    if ! getent passwd 1000 >/dev/null 2>&1; then \
        useradd --uid 1000 --gid 1000 --home-dir /workspace --shell /bin/bash --no-create-home sandbox; \
    fi; \
    mkdir -p /workspace; \
    chown -R 1000:1000 /workspace

WORKDIR /workspace
USER 1000:1000

CMD ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"]
