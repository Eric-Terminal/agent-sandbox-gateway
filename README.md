# Agent Sandbox Gateway

一个纯 Go 静态编译、零外部重型依赖的自托管多租户 AI Agent 云端沙箱网关。

将任意兼容 OpenAI 或 Anthropic 协议的模型服务（OpenAI、Anthropic Claude、xAI、DeepSeek、OpenRouter 或自建渠道）透明升级为**自带受控 Linux 代码执行沙箱**的 Agent 接口：任何标准客户端（Cherry Studio、Claude Code、NextChat、ETOS LLM Studio、OpenAI / Anthropic SDK 等）无需安装本地插件，只需填入本网关分配的 `Base URL` 与 `ek_` 密钥，即可在多轮对话中无缝获得持久化的 `gVisor` 安全沙箱环境。

---

## 架构概览

```text
[通用聊天客户端 / Claude Code / OpenAI & Anthropic SDK]
   │  POST /v1/chat/completions · POST /v1/responses · POST /v1/messages (Bearer / x-api-key ek_xxx)
   ▼
┌─────────────────────────── Agent Sandbox Gateway (单一静态二进制) ───────────────────────────┐
│                                                                                              │
│  1. 控制面与嵌入式控制台 (/)                                                                 │
│     • 首次空库引导创建管理员 + 邀请激活码核销注册（防公网恶意刷号）+ 单用户并发沙箱配额控制 │
│     • 原生支持 WebAuthn Passkey 免密/双因素登录、RFC 6238 TOTP 动态口令与一次性应急恢复码    │
│     • BYOK 私有渠道 + 管理员公共共享渠道：支持每把 ek_ Key 每日 Token / 调用次数熔断保护     │
│     • 管理员全局监控与沙箱管控面板：宿主机内存/磁盘/隧道探针、全站沙箱强停清理与脱敏出站动态 │
│                                                                                              │
│  2. 多协议 Harness 与无状态轨迹水合引擎 (/v1/*, /artifacts/*, /preview/*)                    │
│     • OpenAI (/v1/chat/completions, /v1/responses) 与 Anthropic (/v1/messages) 双向协议网桥  │
│     • 内置 7 项工具 (bash / python常驻内核 / apply_patch / read / write / export / 定时自调度)│
│     • 沙箱产物双通道：HMAC 短效下载 (/artifacts/*) + CSP Origin:null 隔离在线预览 (/preview/*)│
│     • 双向文件通道：/v1/files、/v1/containers 及聊天消息内嵌文件附件自动落盘至 /workspace    │
│     • 异步长任务会话 (/v1/agents/sessions) 与定时自启动任务 (/v1/agents/automations & Cron)  │
│     • 定时任务主动消息推送：支持 Bark、Telegram Bot、飞书、企微、Discord 与签名 Webhook      │
│     • 前缀锚点哈希 + 轨迹水合展开：无状态客户端次轮仅回传纯文本时自动找回沙箱并还原工具链    │
│                                                                                              │
│  3. 沙箱运行时引擎 (Docker Engine Socket + gVisor runsc)                                     │
│     • 无需宿主机开启嵌套虚拟化 (/dev/kvm)，基于 gVisor systrap 用户态内核强隔离系统调用      │
│     • 只读根文件系统 + 独立 ext4 稀疏 Loop 镜像挂载 /workspace（硬控磁盘配额防写爆宿主机）   │
│     • 四级冷却与容量淘汰：Hot → Frozen → Stopped → Archived → 超期销毁 & 单用户存量 LRU 淘汰 │
│                                                                                              │
│  4. 安全出站守卫与七层过滤网关 (SafeRouter + EgressProxy)                                    │
│     • Docker --internal + enable_icc=false 纯内网隔离网桥（切断三/四层外网直连与容器互扫）   │
│     • 沙箱出站强制经七层代理：锁死 80/443 端口、源 IP 级令牌桶限流与带宽限速                 │
│     • net.Dialer.Control 内核连接前微秒级 IP 校验，拦截私网/CGNAT/变形 IP 与 DNS 重绑定      │
│     • 可选双通道智能分流：指定域名后缀直连，其余流量经上游 HTTP/SOCKS5 代理（如 SSH 隧道）   │
└──────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 核心特性

- **零客户端改造的多轮记忆与沙箱持久化**：传统 `/v1/chat/completions` 客户端无法处理服务端内置 `tool_calls`。网关在服务端闭环执行沙箱调用，对每轮对话骨架生成 `SHA-256` 前缀锚点哈希；后续轮次自动匹配锚点以复用同一沙箱容器，并在转发给上游模型前原地水合展开历史工具调用链（对超过 2 轮以前的大体积工具输出自动头尾折叠以节省 Token）。同时原生支持 `/v1/responses` (`previous_response_id`)。
- **纵深安全边界**：
  - **计算隔离**：默认使用 `gVisor (runsc)` 运行时、`CapDrop: ALL`、`no-new-privileges`、只读根文件系统、`pids-limit` 防 Fork 炸弹、禁用额外 Swap。
  - **存储防炸盘**：Linux root 环境下自动创建固定配额（默认 2GB）的 `ext4` 稀疏镜像文件并通过 `loop` 挂载至 `/workspace`；所有宿主侧文件读取、补丁与导出均通过逐级 `Lstat` + `EvalSymlinks` 阻断路径穿越与软链接逃逸。
  - **网络防滥用与防 SSRF**：物理切断容器 L3/L4 直连（阻断 ICMP、UDP 洪泛、Raw Socket 端口扫描与非标端口连接）；无论是用户自定义的上游模型 `Base URL` 还是沙箱内部出站请求，均经过 IANA 保留段 / CGNAT (`100.64.0.0/10`) / Fake-IP (`198.18.0.0/15`) / 自定义 `extra_blocked_cidrs` 及 302 重定向二次校验。
- **单二进制开箱即用 & 双存储后端可选**：默认内置纯 Go `modernc.org/sqlite`（WAL 模式零外部依赖开箱即用），同时支持通过配置一键切换至外部 **MySQL 8.0+ / MariaDB**（纯 Go 驱动，`CGO_ENABLED=0` 静态编译后单个可执行文件即包含双数据库后端、网关、七层出站代理与完整的前端管理面板）。

---

## 快速开始

### 1. 编译

需要 Go 1.24 或更高版本：

```bash
# 编译当前平台二进制 (输出至 bin/agent-sandbox-gateway)
make build

# 交叉编译 Linux x86_64 纯静态单二进制
make build-linux

# 运行全量单元测试与竞态检测
make test
```

### 2. 初始化 Linux 沙箱宿主机（Debian / Ubuntu）

仓库 `deploy/setup-cloud-host.sh` 提供了完全参数化的幂等初始化脚本，可自动安装 Docker CE、`gVisor (runsc --platform=systrap)`、构建 `agent-sandbox-base:latest` 沙箱基础镜像并创建 `--internal` 隔离网桥：

```bash
# 国际网络环境
sudo ./deploy/setup-cloud-host.sh

# 国内云主机环境（启用软件源加速构建）
sudo ./deploy/setup-cloud-host.sh --use-cn-mirror
```

### 3. 配置与启动

复制 `config.example.json` 为 `config.json` 并按需修改（若不提供配置文件，程序亦可使用安全默认值直接启动，并在 `data/master.key` 自动生成 256-bit 主密钥）：

```bash
cp config.example.json config.json
./bin/agent-sandbox-gateway -config config.json
```

关键配置项（均支持环境变量覆盖）：

| 配置路径 | 环境变量 | 说明 |
| :--- | :--- | :--- |
| `listen_addr` | `ASG_LISTEN_ADDR` | 控制台与 OpenAI 兼容 API 监听地址（默认 `127.0.0.1:8090`，建议配合反向代理或 Cloudflare Tunnel 暴露 HTTPS） |
| `public_base_url` | `ASG_PUBLIC_BASE_URL` | 外部访问根地址（留空时自动依据 `X-Forwarded-Proto` 与 `Host` 动态推导） |
| `data_dir` | `ASG_DATA_DIR` | SQLite 数据库与沙箱工作区镜像存放目录（默认 `./data`） |
| `database.driver` | `ASG_DB_DRIVER` | 数据库引擎：默认 `sqlite`（内置开箱即用），可选设为 `mysql` |
| `database.dsn` | `ASG_DB_DSN` | 当 `driver=mysql` 时必填，如 `user:pass@tcp(127.0.0.1:3306)/asg?charset=utf8mb4` |
| `admin_username` | `ASG_ADMIN_USERNAME` | 指定管理员用户名（留空时系统**首个注册账号**自动成为已激活管理员） |
| `network.tunnel_proxy_url` | `ASG_TUNNEL_PROXY_URL` | 可选上游代理地址（支持 `http://`、`https://`、`socks5://`、`socks5h://`）；留空时全部走防重绑定安全直连 |
| `network.egress_listen_addr` | `ASG_EGRESS_LISTEN_ADDR` | 面向沙箱隔离网桥的七层出站代理监听地址（默认 `172.28.0.1:3128`） |
| `network.extra_blocked_cidrs` | `ASG_EXTRA_BLOCKED_CIDRS` | 逗号分隔的自定义额外封禁网段（在标准私网/保留段基础上追加黑洞拦截） |
| `sandbox.runtime` | `ASG_SANDBOX_RUNTIME` | OCI 容器运行时（默认 `runsc`，本地开发调试可设为 `runc`） |

---

## 可选：无代理二进制的 SSH 反向隧道分流部署

当沙箱宿主机位于受限网络环境（不便直接在云主机上安装跨境代理客户端，但无法直连海外模型 API 或 GitHub）时，可利用另一台具备出站代理能力的跳板节点通过标准 SSH 反向端口转发提供上游通道：

1. **在跳板节点隔离代理出口**（若跳板机运行 `mihomo`，可参考 `deploy/mihomo-sandbox-patch.yaml` 新增仅监听 `127.0.0.1:7895` 的独立 `listener` 并通过 `proxy:` 硬绑专用策略组，使其跳过全局规则表，与日常自用出口及跳板机局域网彻底隔离）。
2. **在跳板节点生成受限隧道密钥并注册保活服务**：
   ```bash
   sudo ./deploy/setup-home-relay.sh \
     --remote-host <宿主机公网IP或域名> \
     --local-proxy-port 7895 \
     --remote-tunnel-port 17890
   ```
3. **在沙箱宿主机写入仅允许端口转发的受限公钥**（禁止获取宿主机 Shell）：
   ```bash
   sudo ./deploy/setup-cloud-host.sh \
     --tunnel-port 17890 \
     --tunnel-pubkey '<上一步输出的公钥内容>'
   ```
4. 在跳板节点启动隧道 `sudo systemctl start sandbox-ssh-tunnel`，并在宿主机 `config.json` 中设置 `"tunnel_proxy_url": "http://127.0.0.1:17890"`。此后命中 `direct_domains` 的镜像源与国内接口走宿主机直连，其余海外请求经 `127.0.0.1:17890` 隧道转发。

---

## 使用流程

1. 首次启动后打开浏览器访问控制台，页面将自动进入**「初始化管理员账号」**引导，创建首个管理员账号（无需激活码，创建完成后无码注册入口自动关闭）。
2. 管理员在**「用户与激活码」**标签页点击「生成激活码」（可配置单次或限次使用、有效期以及预设并发沙箱配额），将激活码或一键复制的带码注册链接（`?invite=ASG-...`）发送给朋友。
3. 朋友填入激活码完成注册后账号立即激活，在**「API 转发与 Key」**标签页填入自己原本在用的上游模型 `Base URL`（如 `https://api.openai.com/v1`）与原 `API Key`，随后生成绑定该渠道的中转 `API Key`（`ek_...`）。
4. 在任意 OpenAI 兼容客户端中填写控制台展示的网关 `Base URL`（`https://<你的网关域名>/v1`）与 `ek_...` 密钥即可开始对话。
   - 如需单次临时覆盖上游密钥，亦可在客户端填入复合格式 `ek_xxx:sk-临时上游Key`。

---

## 沙箱环境变量注入（Web 面板 + 请求参数双入口）

网关支持为用户沙箱动态注入业务环境变量（例如 `GITHUB_TOKEN`、`TAVILY_API_KEY`、数据库连接串等），并内置严格的安全边界：
- **系统保留变量保护**：禁止覆盖 `HTTP_PROXY`、`HTTPS_PROXY`、`NO_PROXY`、`PATH`、`HOME`、`LD_*`、`BASH_ENV` 等网络代理与动态链接器保护变量。
- **动态进程级注入**：通过 Docker `Exec` 在每次命令执行时按需注入进程环境，长驻复用的沙箱容器无需重启即可立即感知更新，且不污染容器静态 `inspect` 元数据。
- **对模型零明文暴露**：网关仅在注入的系统提示中告知模型**可用变量名称列表**（如 `GITHUB_TOKEN`），绝不将变量明文值拼入发往上游模型的 Prompt 中。

### 1. Web 控制台持久化预设
登录控制台后进入 **「我的沙箱」** 标签页，在 **「沙箱环境变量」** 卡片中添加键值对（经 `AES-256-GCM` 加密落盘，前端仅展示脱敏掩码）。

### 2. API 请求参数或请求头动态注入（优先级高于控制台预设）

- **方式 A：请求 JSON 顶层 `sandbox_env` 字段**（兼容 `/v1/chat/completions` 与 `/v1/responses`，转发上游前自动剥离不会触发上游参数校验报错）：
  ```json
  {
    "model": "gpt-5",
    "messages": [{"role": "user", "content": "用环境里的令牌拉取私有仓库列表"}],
    "sandbox_env": {
      "GITHUB_TOKEN": "ghp_example_token",
      "TARGET_ENV": "staging"
    }
  }
  ```
- **方式 B：兼容 OpenAI Agents / Responses 风格的 `environment` 字段**：
  ```json
  {
    "model": "gpt-5",
    "input": "运行部署检查脚本",
    "environment": {
      "variables": {
        "TARGET_ENV": "production"
      }
    }
  }
  ```
- **方式 C：HTTP 自定义请求头 `X-Sandbox-Env`**（适合在 Cherry Studio、NextChat 等仅支持配置自定义请求头的 GUI 客户端中使用，支持直接传 JSON 或 Base64 编码 JSON）：
  ```http
  X-Sandbox-Env: {"GITHUB_TOKEN":"ghp_example_token"}
  ```

---

## 内置沙箱工具清单

| 工具名称 | 功能说明 |
| :--- | :--- |
| `sandbox_bash` | 在持久化 `/workspace` 目录执行 Shell 命令，带超时强杀与超 32KB 头尾保留截断保护 |
| `sandbox_python` | 在常驻有状态 Python 3 REPL 守护内核中运行代码，跨步与跨轮保留内存变量/DataFrame，自动捕获生成图表并签发下载链接 |
| `sandbox_apply_patch` | 应用结构化代码补丁（同时支持 V4A `*** Begin Patch` 语法与标准 Unified Diff），原子两阶段写入 |
| `sandbox_read_file` | 按行号范围分页读取 `/workspace` 内文件并附带行号 |
| `sandbox_write_file` | 在 `/workspace` 内创建或覆盖写入文本文件（自动创建父目录） |
| `sandbox_export_file` | 为沙箱内生成的图片、报表或构建产物签发短效 HMAC-SHA256 签名下载链接 (`/artifacts/...`) |
| `sandbox_automation` | 允许 AI 在对话中根据用户自然语言指令自动创建、查看、暂停、恢复或删除周期 Cron / 单次预约任务 |

---

## 进阶 OpenAI Agents / Containers / Files 接口支持

- **文件投喂与工作区管理**：
  - 兼容 `POST/GET/DELETE /v1/files` 与 `/v1/containers`、`/v1/containers/{id}/files`；
  - 普通聊天客户端在 `/v1/chat/completions` 或 `/v1/responses` 消息中直接附带 `file` / `input_file` 数据块（或传 `file_ids`）时，网关自动将附件写入对应会话沙箱的 `/workspace/uploads/` 并向模型注入文件路径说明；
  - Web 控制台「我的沙箱」内置可视化文件管理器，支持浏览器直传、浏览、下载与删除工作区文件。
- **Agent 预设角色与 `SKILL.md` 技能包**：
  - 支持通过控制台「Agent 与技能」页或 `/v1/agents`、`/v1/skills` 接口管理预设角色与 Markdown 技能规范；
  - 启用的技能包自动写入沙箱 `/workspace/.agents/skills/<name>/SKILL.md`，系统提示词仅注入紧凑目录索引供模型按需读取；
  - 生成中转 `ek_` Key 时可直接绑定默认 Agent，同时 `GET /v1/models` 会自动列出用户的 `agt_...` 角色供任意聊天客户端下拉选用。
- **后台异步会话与断线续传 (`/v1/agents/sessions` & `background: true`)**：
  - 支持 `POST /v1/responses` 传 `"background": true` 后台运行并通过 `GET /v1/responses/{id}` 轮询或 `POST /v1/responses/{id}/cancel` 取消；
  - 支持 `POST /v1/agents/sessions` 创建持久化会话，通过 `POST /v1/agents/sessions/{id}/events` 发送 `input`（脱离客户端连接后台独立运行）、`steering`（运行中途插话纠偏）或 `cancel`（紧急中断），并通过 `GET /v1/agents/sessions/{id}/events?after_seq=N&stream=true`（或 `Last-Event-ID`）实现断网零丢失 SSE 续传。
- **定时与预约自启动任务 (`/v1/agents/automations` + 对话内自调度 + 主动推送)**：
  - 支持标准 5 段 Cron + 时区周期触发（`periodic`，内置 5 分钟最短间隔与防重叠保护）以及未来指定时间单次触发（`one_time`）；
  - 目标支持每次拉起新会话（`new_session`）或跨次续接同一持久化会话与沙箱工作区（`existing_session`），可通过 Web 控制台「定时任务」页手动管理/立即运行/查看历史输出摘要，也可直接在聊天客户端里用自然语言让 AI 调用 `sandbox_automation` 自动编排（内置无人值守防递归分裂保护）；
  - 支持配置加密保存的 **Bark (iOS)、Telegram Bot、飞书、企业微信、Discord 及 HMAC-SHA256 签名 Webhook** 主动推送渠道，在定时任务完成或报错时将 AI 结果摘要实时推送到手机或群聊。
- **沙箱网页/图表/报告安全在线预览 (`/preview/*`)**：
  - 对沙箱生成的交互式 HTML（如 Plotly / ECharts 看板）、SVG、图片与 Markdown 报告签发短效预览链接；HTML/SVG 通过**不带 `allow-same-origin` 的 `Content-Security-Policy: sandbox allow-scripts ...`** 强制运行在浏览器 `Origin: null` 不透明唯一源中，既完整保留图表脚本交互，又从物理上隔离网关域名 Cookie 与控制面接口。
- **原生 Anthropic `/v1/messages` 协议与双向协议网桥**：
  - 客户端可直接通过 Anthropic 原生 `POST /v1/messages`（`x-api-key: ek_...`）接入（兼容 Claude Code、Anthropic SDK 等），完整享受多轮轨迹水合与 7 大内置沙箱工具；同时上游渠道亦支持配置为 `openai` 或 `anthropic` 原生接口，实现任意客户端与任意上游的双向互通。
- **Token 用量账本、单 Key 每日熔断与管理员公共共享渠道**：
  - 自动计量每把 `ek_` Key 与后台任务的当日及累计 Prompt / Completion Token 消耗，支持为单把 Key 设定每日最大 Token 或请求次数上限（超额自动 `429` 熔断防余额烧穿）；管理员还可将指定上游渠道设为全站共享并配置单成员每日免费额度。
- **管理员总览与隐私安全监控面板**：
  - 管理员专属「总览与监控」面板提供宿主机内存/负载、数据盘余量、全站沙箱实际物理占盘、SSH/上游代理隧道连通延迟、全站沙箱强制停机与清理，以及脱敏后的七层代理出站域名访问/拦截动态（仅记录目标主机与端口，不读取成员对话内容或沙箱文件）。

- **多因素账号安全（Passkey & TOTP 2FA）**：
  - 支持标准 W3C WebAuthn Passkey（Touch ID / Face ID / Windows Hello / YubiKey）：既可在登录页一键免密生物识别登录（强制 `UV` 核验），也可作为密码登录后的第二因素；
  - 支持离线生成矢量二维码绑定 RFC 6238 TOTP 动态口令（种子经 `AES-256-GCM` 加密落盘，内置 30 秒时间步原子防重放与连续 5 次试错票据锁定），开启 2FA 自动签发 8 组一次性应急恢复码，并支持管理员协助丢失设备的成员重置 2FA。

---

## 开源协议

本项目基于 [GNU General Public License v3.0 (GPL-3.0)](LICENSE) 开源。
