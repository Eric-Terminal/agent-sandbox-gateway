(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const AUTO_REFRESH_MS = 10000;
  const SANDBOX_STATE_MAP = {
    hot: { label: "运行中", cls: "badge-success" },
    frozen: { label: "休眠中", cls: "badge-info" },
    stopped: { label: "已停机", cls: "badge-neutral" },
    archived: { label: "已压缩归档", cls: "badge-neutral" },
  };

  const PROTOCOL_LABEL_MAP = {
    chat_completions: "/v1/chat/completions",
    responses: "/v1/responses",
    agent_sessions: "/v1/agents/sessions",
    agents_sessions: "/v1/agents/sessions",
    sessions: "/v1/agents/sessions",
  };

  const EGRESS_REASON_MAP = {
    tls_connect_established: "TLS 握手通过",
    http_forwarded: "HTTP 请求放行",
    http_request_forwarded: "HTTP 请求放行",
    allowed: "规则放行",
    port_not_allowed: "非 80/443 端口拦截",
    non_tls_payload_on_443: "443 非 TLS 流量拦截",
    rate_limited: "触发速率限制",
    private_ip_blocked: "内网或保留地址拦截",
    private_target_blocked: "内网或保留地址拦截",
    ssrf_blocked: "内网或保留地址拦截",
    host_not_allowed: "目标主机不在允许范围",
    domain_blocked: "目标域名已拦截",
    invalid_host: "非法目标主机",
    method_not_allowed: "不支持的代理方法",
    upstream_dial_failed: "上游连接失败",
    tunnel_dial_failed: "代理隧道连接失败",
  };

  let overviewData = null;
  let allSandboxes = [];
  let activeFeed = "egress";
  let refreshTimer = null;
  let loading = false;
  let pendingRefresh = false;

  function core() {
    return window.ASGConsole;
  }

  function isPanelVisible() {
    const panel = $("panel-overview");
    return Boolean(panel && !panel.classList.contains("hidden"));
  }

  function formatTokens(n) {
    if (window.ASGConsole?.formatTokens) return window.ASGConsole.formatTokens(n);
    const val = Math.max(0, Math.floor(Number(n || 0)));
    return Number.isFinite(val) ? val.toLocaleString("en-US") : "0";
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (!Number.isFinite(n) || n <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let val = n;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx += 1;
    }
    const digits = idx === 0 ? 0 : (idx >= 3 ? 2 : 1);
    return `${val.toFixed(digits)} ${units[idx]}`;
  }

  function formatDurationMs(ms) {
    const n = Number(ms || 0);
    if (!Number.isFinite(n) || n < 0) return "-";
    if (n < 1000) return `${Math.round(n)} ms`;
    if (n < 60000) return `${(n / 1000).toFixed(2)} s`;
    const mins = Math.floor(n / 60000);
    const secs = ((n % 60000) / 1000).toFixed(1);
    return `${mins}m ${secs}s`;
  }

  function formatUptime(seconds) {
    const s = Math.max(0, Math.floor(Number(seconds || 0)));
    if (s >= 86400) return `${Math.floor(s / 86400)} 天 ${Math.floor((s % 86400) / 3600)} 小时`;
    if (s >= 3600) return `${Math.floor(s / 3600)} 小时 ${Math.floor((s % 3600) / 60)} 分`;
    if (s >= 60) return `${Math.floor(s / 60)} 分 ${s % 60} 秒`;
    return `${s} 秒`;
  }

  function calcPercent(used, total) {
    const u = Number(used || 0);
    const t = Number(total || 0);
    if (t <= 0) return 0;
    return Math.min(100, Math.max(0, (u / t) * 100));
  }

  function barToneClass(pct) {
    if (pct >= 90) return "bar-danger";
    if (pct >= 75) return "bar-warning";
    return "";
  }

  function formatEgressReason(reason) {
    const raw = String(reason || "").trim();
    if (!raw) return { label: "-", raw: "" };
    return { label: EGRESS_REASON_MAP[raw] || raw, raw };
  }

  function formatCallStatus(status) {
    const s = String(status || "").toLowerCase();
    if (s === "ok" || s === "success") return { label: "成功", cls: "badge-success" };
    if (s === "canceled" || s === "cancelled") return { label: "已取消", cls: "badge-warning" };
    return { label: s ? `出错 (${s})` : "出错", cls: "badge-danger" };
  }

  function renderOverviewCards() {
    const c = core();
    const grid = $("overview-stats-grid");
    if (!grid || !c) return;
    if (!overviewData) {
      grid.innerHTML = `<div class="empty-state">正在加载全局监控数据...</div>`;
      return;
    }

    const host = overviewData.host || {};
    const users = overviewData.users || {};
    const sbx = overviewData.sandboxes || {};
    const services = overviewData.services || {};
    const tunnel = services.tunnel || {};
    const counters = overviewData.counters || {};

    const updatedEl = $("overview-updated-at");
    if (updatedEl) {
      updatedEl.textContent = overviewData.generated_at
        ? `· 更新于 ${c.formatDateTime(overviewData.generated_at)}`
        : "";
    }

    // 卡片 1：宿主机内存与负载（macOS 等无 mem_total_bytes 时优雅回退为网关进程内存）
    let memCardHTML = "";
    const hasHostMem = Number(host.mem_total_bytes || 0) > 0;
    const hasLoad = Number(host.load_avg_1 || 0) > 0 || Number(host.load_avg_5 || 0) > 0 || Number(host.load_avg_15 || 0) > 0;
    if (hasHostMem) {
      const memPct = calcPercent(host.mem_used_bytes, host.mem_total_bytes);
      const loadText = hasLoad
        ? `Load ${Number(host.load_avg_1 || 0).toFixed(2)} / ${Number(host.load_avg_5 || 0).toFixed(2)} / ${Number(host.load_avg_15 || 0).toFixed(2)}`
        : `运行时长 ${formatUptime(counters.uptime_seconds)}`;
      memCardHTML = `
        <div class="stat-card">
          <div class="stat-head">
            <span class="stat-label">宿主机内存与负载</span>
            <span class="badge badge-neutral mono">${memPct.toFixed(0)}%</span>
          </div>
          <div class="stat-value mono">可用 ${c.escapeHTML(formatBytes(host.mem_available_bytes))}</div>
          <div class="meter"><div class="meter-fill ${barToneClass(memPct)}" style="width:${memPct.toFixed(1)}%"></div></div>
          <div class="stat-sub mono">已用 ${c.escapeHTML(formatBytes(host.mem_used_bytes))} / ${c.escapeHTML(formatBytes(host.mem_total_bytes))}</div>
          <div class="stat-foot">
            <span>${Number(host.cpu_cores || 0)} 核 CPU · ${c.escapeHTML(loadText)}</span>
            <span>进程 ${c.escapeHTML(formatBytes(host.process_sys_bytes))} · ${Number(host.goroutines || 0)} 协程</span>
          </div>
        </div>`;
    } else {
      memCardHTML = `
        <div class="stat-card">
          <div class="stat-head">
            <span class="stat-label">网关进程内存</span>
            <span class="badge badge-neutral mono">${c.escapeHTML(`${host.os || "-"}/${host.arch || "-"}`)}</span>
          </div>
          <div class="stat-value mono">${c.escapeHTML(formatBytes(host.process_sys_bytes))}</div>
          <div class="stat-sub">堆分配 <span class="mono">${c.escapeHTML(formatBytes(host.process_alloc_bytes))}</span></div>
          <div class="stat-foot">
            <span>${Number(host.cpu_cores || 0)} 核 CPU · ${Number(host.goroutines || 0)} 协程</span>
            <span>已连续运行 ${c.escapeHTML(formatUptime(counters.uptime_seconds))}</span>
          </div>
        </div>`;
    }

    // 卡片 2：数据盘余量与沙箱占盘
    const hasDisk = Number(host.disk_total_bytes || 0) > 0;
    const diskPct = calcPercent(host.disk_used_bytes, host.disk_total_bytes);
    const diskCardHTML = `
      <div class="stat-card">
        <div class="stat-head">
          <span class="stat-label">数据盘余量与沙箱占盘</span>
          ${hasDisk ? `<span class="badge badge-neutral mono">${diskPct.toFixed(0)}%</span>` : ""}
        </div>
        <div class="stat-value mono">${hasDisk ? `可用 ${c.escapeHTML(formatBytes(host.disk_available_bytes))}` : "暂无数据"}</div>
        ${hasDisk ? `<div class="meter"><div class="meter-fill ${barToneClass(diskPct)}" style="width:${diskPct.toFixed(1)}%"></div></div>` : ""}
        <div class="stat-sub mono">${hasDisk ? `已用 ${c.escapeHTML(formatBytes(host.disk_used_bytes))} / ${c.escapeHTML(formatBytes(host.disk_total_bytes))}` : "未采集到宿主机磁盘容量"}</div>
        <div class="stat-foot">
          <span>全站沙箱实际占盘合计：<strong class="mono">${c.escapeHTML(formatBytes(sbx.total_disk_used_bytes))}</strong></span>
        </div>
      </div>`;

    // 卡片 3：代理隧道与安全出站
    let tunnelBadge = `<span class="badge badge-neutral"><span class="dot"></span>直连模式</span>`;
    let tunnelDetail = "未配置上游代理隧道，沙箱流量直接出站";
    if (tunnel.mode === "tunnel") {
      if (tunnel.reachable) {
        const ms = Number(tunnel.latency_ms ?? 0);
        tunnelBadge = `<span class="badge badge-success"><span class="dot"></span>SSH/上游隧道在线（${ms} ms）</span>`;
      } else {
        tunnelBadge = `<span class="badge badge-danger" title="${c.escapeHTML(tunnel.error || "连接不可达")}"><span class="dot"></span>隧道断开</span>`;
      }
      const errNote = !tunnel.reachable && tunnel.error ? ` · ${c.escapeHTML(tunnel.error)}` : "";
      tunnelDetail = `端点 <span class="mono">${c.escapeHTML(tunnel.endpoint || "-")}</span>${errNote}`;
    }
    const egressAddr = services.egress_listen_addr ? ` · ${c.escapeHTML(services.egress_listen_addr)}` : "";
    const dbDriver = (services.database_driver || "sqlite").toUpperCase();
    const tunnelCardHTML = `
      <div class="stat-card">
        <div class="stat-head">
          <span class="stat-label">代理隧道与安全出站</span>
          <span class="badge badge-neutral mono">${c.escapeHTML(dbDriver)}</span>
        </div>
        <div>${tunnelBadge}</div>
        <div class="stat-sub">${tunnelDetail}</div>
        <div class="stat-foot">
          <span>运行时 <span class="mono">${c.escapeHTML(services.runtime || "-")}</span>${egressAddr}</span>
          <span>出站累计：放行 <strong class="mono">${Number(counters.total_egress_allowed || 0)}</strong> / 拦截 <strong class="mono">${Number(counters.total_egress_blocked || 0)}</strong></span>
        </div>
      </div>`;

    // 卡片 4：用户与沙箱活跃统计
    const errPart = Number(counters.total_api_errors || 0) > 0
      ? ` · 出错 ${Number(counters.total_api_errors)}`
      : "";
    const disabledPart = Number(users.disabled || 0) > 0 ? `（禁用 ${Number(users.disabled)}）` : "";
    const todayTokens = formatTokens(overviewData.today_usage?.total_tokens);
    const todayReqs = Number(overviewData.today_usage?.request_count || 0);
    const activityCardHTML = `
      <div class="stat-card">
        <div class="stat-head">
          <span class="stat-label">用户与沙箱活跃统计</span>
          <span class="badge badge-info">用户 ${Number(users.active || 0)}/${Number(users.total || 0)}</span>
        </div>
        <div class="stat-value mono">${Number(counters.active_in_flight || 0)} 个请求进行中</div>
        <div class="stat-sub">今日全站 Token：<strong class="mono">${c.escapeHTML(todayTokens)}</strong>（${todayReqs} 次）· 累计 API ${Number(counters.total_api_calls || 0)} 次 · 工具 ${Number(counters.total_tool_steps || 0)} 步${c.escapeHTML(errPart)}</div>
        <div class="stat-foot">
          <div class="stat-pills">
            <span class="stat-pill">运行中 ${Number(sbx.hot || 0)}</span>
            <span class="stat-pill">休眠 ${Number(sbx.frozen || 0)}</span>
            <span class="stat-pill">停机 ${Number(sbx.stopped || 0)}</span>
            <span class="stat-pill">归档 ${Number(sbx.archived || 0)}</span>
          </div>
          <span>启用账号 ${Number(users.active || 0)} / 共 ${Number(users.total || 0)}${c.escapeHTML(disabledPart)}</span>
        </div>
      </div>`;

    grid.innerHTML = memCardHTML + diskCardHTML + tunnelCardHTML + activityCardHTML;
  }

  function renderAdminSandboxes() {
    const c = core();
    const container = $("overview-sandboxes-container");
    if (!container || !c) return;

    const stateFilter = ($("overview-sandbox-state")?.value || "").trim();
    const query = ($("overview-sandbox-search")?.value || "").trim().toLowerCase();

    const filtered = allSandboxes.filter((sb) => {
      if (stateFilter && sb.state !== stateFilter) return false;
      if (query) {
        const hay = `${sb.id || ""} ${sb.username || ""} #${sb.user_id || ""}`.toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });

    const totalBytes = allSandboxes.reduce((acc, s) => acc + Number(s.disk_used_bytes || 0), 0);
    const summaryEl = $("overview-sandboxes-summary");
    if (summaryEl) {
      summaryEl.textContent = allSandboxes.length > 0
        ? `全站共 ${allSandboxes.length} 个沙箱（当前显示 ${filtered.length} 个），实际占盘合计 ${formatBytes(totalBytes)}。`
        : "全站当前没有任何沙箱。";
    }

    if (filtered.length === 0) {
      const emptyMsg = allSandboxes.length === 0
        ? "暂无沙箱记录。"
        : "没有符合当前筛选条件的沙箱。";
      container.innerHTML = `<div class="empty-state">${c.escapeHTML(emptyMsg)}</div>`;
      return;
    }

    container.innerHTML = filtered.map((sb) => {
      const st = SANDBOX_STATE_MAP[sb.state] || { label: sb.state || "-", cls: "badge-neutral" };
      const ownerName = sb.username || `用户 #${sb.user_id}`;
      const quotaText = sb.disk_quota_mb ? `${sb.disk_quota_mb} MB` : "默认配额";
      const diskText = `${formatBytes(sb.disk_used_bytes)} / ${quotaText}`;
      const canStop = sb.state === "hot" || sb.state === "frozen";
      const stopBtn = canStop
        ? `<button type="button" class="btn btn-secondary btn-sm js-admin-sbx-stop" data-id="${c.escapeHTML(sb.id)}" data-user="${c.escapeHTML(ownerName)}">强制停机</button>`
        : "";
      return `
        <div class="row-item">
          <div class="row-main">
            <div class="row-title-line">
              <span class="row-title mono">${c.escapeHTML(sb.id)}</span>
              <span class="badge badge-accent">${c.escapeHTML(ownerName)}</span>
              <span class="badge ${st.cls}"><span class="dot"></span>${c.escapeHTML(st.label)}</span>
            </div>
            <div class="row-meta">
              <span>占盘 <strong class="mono">${c.escapeHTML(diskText)}</strong></span>
              <span title="${c.escapeHTML(c.formatDateTime(sb.last_active_at))}">最近活跃 ${c.escapeHTML(c.formatTime(sb.last_active_at))}</span>
              <span>创建于 ${c.escapeHTML(c.formatDateTime(sb.created_at))}</span>
            </div>
          </div>
          <div class="row-actions">
            ${stopBtn}
            <button type="button" class="btn btn-danger-outline btn-sm js-admin-sbx-delete" data-id="${c.escapeHTML(sb.id)}" data-user="${c.escapeHTML(ownerName)}">彻底清理</button>
          </div>
        </div>`;
    }).join("");

    container.querySelectorAll(".js-admin-sbx-stop").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.dataset.id;
        const owner = btn.dataset.user;
        c.openConfirm({
          title: "强制停机沙箱",
          desc: `确定强制停机用户 ${owner} 的沙箱 ${id}？容器进程会停止以释放内存，但对方工作区里的文件会保留。`,
          okText: "确认停机",
          onConfirm: async () => {
            await c.apiRequest("POST", `/api/admin/sandboxes/${encodeURIComponent(id)}/stop`, {});
            c.showToast(`已停机沙箱 ${id}`, "success");
            await refreshAll(true, true);
          },
        });
      });
    });

    container.querySelectorAll(".js-admin-sbx-delete").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.dataset.id;
        const owner = btn.dataset.user;
        c.openConfirm({
          title: "彻底清理沙箱",
          desc: `确定彻底删除用户 ${owner} 的沙箱 ${id}？容器与里面的工作区文件都会被永久清除，无法恢复。`,
          okText: "确认彻底清理",
          onConfirm: async () => {
            await c.apiRequest("DELETE", `/api/admin/sandboxes/${encodeURIComponent(id)}`);
            c.showToast(`已彻底清理沙箱 ${id}`, "success");
            await refreshAll(true, true);
          },
        });
      });
    });
  }

  function renderActivityFeed() {
    const c = core();
    const container = $("overview-activity-container");
    if (!container || !c) return;

    const isEgress = activeFeed === "egress";
    $("overview-feed-egress")?.classList.toggle("active", isEgress);
    $("overview-feed-egress")?.setAttribute("aria-selected", String(isEgress));
    $("overview-feed-calls")?.classList.toggle("active", !isEgress);
    $("overview-feed-calls")?.setAttribute("aria-selected", String(!isEgress));
    $("overview-blocked-filter-wrap")?.classList.toggle("hidden", !isEgress);

    if (!overviewData) {
      container.innerHTML = `<div class="empty-state">正在加载动态记录...</div>`;
      return;
    }

    if (isEgress) {
      const blockedOnly = Boolean($("overview-egress-blocked-only")?.checked);
      const rawList = overviewData.recent_egress || [];
      const list = blockedOnly ? rawList.filter((item) => item.decision !== "allowed") : rawList;
      if (list.length === 0) {
        container.innerHTML = `<div class="empty-state">${blockedOnly ? "最近记录中没有被拦截的出站请求。" : "暂无沙箱七层出站记录。"}</div>`;
        return;
      }
      container.innerHTML = list.map((item) => {
        const allowed = item.decision === "allowed";
        const badge = allowed
          ? `<span class="badge badge-success"><span class="dot"></span>放行</span>`
          : `<span class="badge badge-danger"><span class="dot"></span>已拦截</span>`;
        const reasonInfo = formatEgressReason(item.reason);
        const owner = item.username || (item.user_id ? `用户 #${item.user_id}` : "-");
        const target = `${item.method || ""} ${item.target_host || "-"}`.trim();
        const sbxPart = item.sandbox_id ? `<span class="mono">${c.escapeHTML(item.sandbox_id)}</span>` : "";
        return `
          <div class="row-item${allowed ? "" : " row-item-blocked"}">
            <div class="row-main">
              <div class="row-title-line">
                ${badge}
                <span class="code-chip">${c.escapeHTML(target)}</span>
                <span class="badge badge-accent">${c.escapeHTML(owner)}</span>
              </div>
              <div class="row-meta">
                <span title="${c.escapeHTML(c.formatDateTime(item.time))}">${c.escapeHTML(c.formatTime(item.time))}</span>
                <span title="${c.escapeHTML(reasonInfo.raw)}">说明：${c.escapeHTML(reasonInfo.label)}</span>
                ${sbxPart}
              </div>
            </div>
          </div>`;
      }).join("");
      return;
    }

    const calls = overviewData.recent_calls || [];
    if (calls.length === 0) {
      container.innerHTML = `<div class="empty-state">暂无最近的 API 与沙箱调用记录。</div>`;
      return;
    }
    container.innerHTML = calls.map((item) => {
      const st = formatCallStatus(item.status);
      const proto = PROTOCOL_LABEL_MAP[item.protocol] || item.protocol || "-";
      const owner = item.username || (item.user_id ? `用户 #${item.user_id}` : "-");
      const steps = Number(item.tool_steps || 0);
      const toolText = steps > 0
        ? `调用 ${steps} 步${item.last_tool ? ` · 最近 ${item.last_tool}` : ""}`
        : "纯对话";
      const sbxPart = item.sandbox_id ? `<span class="mono">${c.escapeHTML(item.sandbox_id)}</span>` : "";
      const streamTag = item.stream ? "流式" : "非流式";
      return `
        <div class="row-item">
          <div class="row-main">
            <div class="row-title-line">
              <span class="badge ${st.cls}"><span class="dot"></span>${c.escapeHTML(st.label)}</span>
              <span class="badge badge-accent">${c.escapeHTML(owner)}</span>
              <span class="badge badge-info mono">${c.escapeHTML(proto)}</span>
              <span class="code-chip">${c.escapeHTML(item.model || "-")}</span>
            </div>
            <div class="row-meta">
              <span title="${c.escapeHTML(c.formatDateTime(item.time))}">${c.escapeHTML(c.formatTime(item.time))}</span>
              <span>${c.escapeHTML(toolText)}</span>
              <span>${c.escapeHTML(streamTag)}</span>
              ${sbxPart}
              <span class="mono">耗时 ${c.escapeHTML(formatDurationMs(item.duration_ms))}</span>
            </div>
          </div>
        </div>`;
    }).join("");
  }

  async function refreshAll(silentError = false, force = false) {
    const c = core();
    if (!c) return;
    if (loading) {
      // 操作触发的强制刷新在当前请求完成后补刷一次，避免刚好撞上轮询而漏掉最新状态。
      if (force) pendingRefresh = true;
      return;
    }
    loading = true;
    pendingRefresh = false;
    const btn = $("btn-refresh-overview");
    if (btn) btn.disabled = true;
    try {
      const [ov, sbx] = await Promise.all([
        c.apiRequest("GET", "/api/admin/overview?limit=60"),
        c.apiRequest("GET", "/api/admin/sandboxes"),
      ]);
      overviewData = ov || null;
      allSandboxes = sbx?.sandboxes || [];
      renderOverviewCards();
      renderAdminSandboxes();
      renderActivityFeed();
    } catch (err) {
      if (!silentError) c.showToast(err.message, "error");
    } finally {
      loading = false;
      if (btn) btn.disabled = false;
      if (pendingRefresh && isPanelVisible()) {
        pendingRefresh = false;
        refreshAll(true, false);
      }
    }
  }

  function stopAutoRefresh() {
    if (refreshTimer !== null) {
      window.clearInterval(refreshTimer);
      refreshTimer = null;
    }
  }

  function syncAutoRefresh() {
    stopAutoRefresh();
    const enabled = Boolean($("overview-auto-refresh")?.checked);
    if (!enabled || !isPanelVisible()) return;
    refreshTimer = window.setInterval(() => {
      if (!isPanelVisible() || document.visibilityState === "hidden") return;
      refreshAll(true);
    }, AUTO_REFRESH_MS);
  }

  function loadPanel() {
    refreshAll(false);
    syncAutoRefresh();
  }

  function leavePanel() {
    stopAutoRefresh();
  }

  function resetPanel() {
    stopAutoRefresh();
    pendingRefresh = false;
    overviewData = null;
    allSandboxes = [];
    activeFeed = "egress";
    const ids = ["overview-stats-grid", "overview-sandboxes-container", "overview-activity-container"];
    ids.forEach((id) => { const el = $(id); if (el) el.innerHTML = ""; });
    const updated = $("overview-updated-at");
    if (updated) updated.textContent = "";
    const search = $("overview-sandbox-search");
    if (search) search.value = "";
    const stateSel = $("overview-sandbox-state");
    if (stateSel) stateSel.value = "";
    const blocked = $("overview-egress-blocked-only");
    if (blocked) blocked.checked = false;
    $("overview-feed-egress")?.classList.add("active");
    $("overview-feed-egress")?.setAttribute("aria-selected", "true");
    $("overview-feed-calls")?.classList.remove("active");
    $("overview-feed-calls")?.setAttribute("aria-selected", "false");
    $("overview-blocked-filter-wrap")?.classList.remove("hidden");
  }

  function bindOverviewEvents() {
    $("btn-refresh-overview")?.addEventListener("click", () => refreshAll(false, true));
    $("overview-auto-refresh")?.addEventListener("change", syncAutoRefresh);
    $("overview-sandbox-state")?.addEventListener("change", renderAdminSandboxes);
    $("overview-sandbox-search")?.addEventListener("input", renderAdminSandboxes);
    $("overview-egress-blocked-only")?.addEventListener("change", renderActivityFeed);
    $("overview-feed-egress")?.addEventListener("click", () => {
      activeFeed = "egress";
      renderActivityFeed();
    });
    $("overview-feed-calls")?.addEventListener("click", () => {
      activeFeed = "calls";
      renderActivityFeed();
    });
  }

  window.ASGOverviewPanel = {
    load: loadPanel,
    leave: leavePanel,
    reset: resetPanel,
  };

  bindOverviewEvents();
})();
