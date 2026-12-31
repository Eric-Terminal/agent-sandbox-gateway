(() => {
  "use strict";

  const state = {
    user: null,
    publicBaseURL: "",
    authMode: "login",
    activeTab: "channels",
    channels: [],
    keys: [],
    sandboxes: [],
    users: [],
    confirmCallback: null,
  };

  const $ = (id) => document.getElementById(id);

  // 统一封装控制面请求，自动附带防 CSRF 请求头并解析中文错误信息。
  async function apiRequest(method, path, body) {
    const headers = { Accept: "application/json" };
    if (method !== "GET" && method !== "HEAD") {
      headers["X-Requested-With"] = "XMLHttpRequest";
    }
    const opts = { method, headers, credentials: "same-origin" };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }

    const resp = await fetch(path, opts);
    let data = {};
    try { data = await resp.json(); } catch (_) {}
    if (!resp.ok) {
      const err = new Error(data.error || `请求失败 (${resp.status})`);
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  function escapeHTML(str) {
    return String(str ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function showToast(message, type = "info") {
    const el = document.createElement("div");
    el.className = `toast toast-${type}`;
    el.textContent = message;
    $("toast-root").appendChild(el);
    window.setTimeout(() => el.remove(), 3200);
  }

  async function copyText(text, successMsg) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        ta.remove();
      }
      showToast(successMsg || "已复制到剪贴板", "success");
    } catch (_) {
      showToast("复制失败，请手动选中复制", "error");
    }
  }

  // 解析对客户端展示的 OpenAI 兼容 Base URL（以 /v1 结尾）。
  function getOpenAIBaseURL() {
    let base = (state.publicBaseURL || "").trim().replace(/\/+$/, "");
    const origin = window.location.origin.replace(/\/+$/, "");
    const isLocalConfigured = /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(base);
    const isLocalBrowser = /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(origin);
    if (!base || (isLocalConfigured && !isLocalBrowser)) base = origin;
    return `${base}/v1`;
  }

  function formatTime(iso) {
    if (!iso) return "从未";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "-";
    const diffSec = Math.floor((Date.now() - d.getTime()) / 1000);
    if (diffSec < 60 && diffSec >= 0) return "刚刚";
    if (diffSec < 3600 && diffSec >= 0) return `${Math.floor(diffSec / 60)} 分钟前`;
    if (diffSec < 86400 && diffSec >= 0) return `${Math.floor(diffSec / 3600)} 小时前`;
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  // 主题初始化与切换：跟随系统偏好，支持手动覆盖并持久化到本地存储。
  function initTheme() {
    const saved = localStorage.getItem("asg_theme");
    const sysDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
    const initial = saved === "dark" || saved === "light" ? saved : (sysDark ? "dark" : "light");
    document.documentElement.setAttribute("data-theme", initial);
    updateThemeIcons();

    document.querySelectorAll(".js-theme-toggle").forEach((btn) => {
      btn.addEventListener("click", () => {
        const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", next);
        localStorage.setItem("asg_theme", next);
        updateThemeIcons();
      });
    });
  }

  function updateThemeIcons() {
    const dark = document.documentElement.getAttribute("data-theme") === "dark";
    document.querySelectorAll(".theme-icon").forEach((el) => { el.textContent = dark ? "☀" : "☾"; });
  }

  function showView(viewId) {
    ["view-loading", "view-auth", "view-pending", "view-app"].forEach((id) => {
      $(id).classList.toggle("hidden", id !== viewId);
    });
  }

  function switchAuthMode(mode) {
    state.authMode = mode;
    const isReg = mode === "register";
    $("auth-tab-login").classList.toggle("active", !isReg);
    $("auth-tab-login").setAttribute("aria-selected", String(!isReg));
    $("auth-tab-register").classList.toggle("active", isReg);
    $("auth-tab-register").setAttribute("aria-selected", String(isReg));
    $("auth-submit").textContent = isReg ? "注册并进入" : "登录";
    $("auth-password").setAttribute("autocomplete", isReg ? "new-password" : "current-password");
    $("auth-hint").classList.toggle("hidden", !isReg);
    hideError("auth-error");
  }

  function showError(id, msg) {
    const el = $(id);
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function hideError(id) {
    const el = $(id);
    el.textContent = "";
    el.classList.add("hidden");
  }

  function openModal(id) { $(id).classList.remove("hidden"); }
  function closeAllModals() {
    document.querySelectorAll(".modal-backdrop").forEach((m) => m.classList.add("hidden"));
    state.confirmCallback = null;
    const envVal = $("env-value");
    if (envVal && envVal.type !== "password") {
      envVal.type = "password";
      const toggle = $("btn-toggle-env-value");
      if (toggle) {
        toggle.textContent = "显示";
        toggle.setAttribute("aria-pressed", "false");
      }
    }
  }

  function openConfirm({ title, desc, okText, onConfirm }) {
    $("modal-confirm-title").textContent = title;
    $("modal-confirm-desc").textContent = desc;
    $("btn-confirm-ok").textContent = okText || "确认";
    state.confirmCallback = onConfirm;
    openModal("modal-confirm");
  }

  // 会话初始化
  async function bootstrap() {
    try {
      const data = await apiRequest("GET", "/api/auth/me");
      applySession(data.user, data.public_base_url);
    } catch (_) {
      state.user = null;
      showView("view-auth");
    }
  }

  function applySession(user, publicBaseURL) {
    state.user = user;
    state.publicBaseURL = publicBaseURL || "";
    if (!user) {
      showView("view-auth");
      return;
    }
    if (user.status === "pending") {
      $("pending-username").textContent = user.username;
      showView("view-pending");
      return;
    }

    $("topbar-username").textContent = user.username;
    $("topbar-quota").textContent = `并发配额 ${user.max_concurrent_sandboxes}`;
    $("endpoint-base-url").textContent = getOpenAIBaseURL();

    const isAdmin = user.role === "admin";
    $("nav-tab-admin").classList.toggle("hidden", !isAdmin);
    if (!isAdmin && state.activeTab === "admin") state.activeTab = "channels";

    showView("view-app");
    selectTab(state.activeTab);
    if (isAdmin) loadAdminUsers(true);
  }

  function selectTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tab);
    });
    ["channels", "sandboxes", "admin"].forEach((name) => {
      $(`panel-${name}`).classList.toggle("hidden", name !== tab);
    });

    if (tab === "channels") loadChannelsAndKeys();
    else if (tab === "sandboxes") {
      loadSandboxes();
      window.ASGEnvPanel?.load();
    }
    else if (tab === "admin") loadAdminUsers(false);
  }

  async function handleAuthSubmit(e) {
    e.preventDefault();
    hideError("auth-error");
    const username = $("auth-username").value.trim();
    const password = $("auth-password").value;
    if (!username || !password) {
      showError("auth-error", "请输入用户名和密码");
      return;
    }
    const btn = $("auth-submit");
    btn.disabled = true;
    try {
      const endpoint = state.authMode === "register" ? "/api/auth/register" : "/api/auth/login";
      const data = await apiRequest("POST", endpoint, { username, password });
      $("auth-password").value = "";
      applySession(data.user, data.public_base_url);
      if (state.authMode === "register") {
        showToast(data.user.status === "active" ? "账号已创建并自动激活" : "注册成功，等待管理员审批", "success");
      }
    } catch (err) {
      showError("auth-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function handleLogout() {
    try { await apiRequest("POST", "/api/auth/logout"); } catch (_) {}
    state.user = null;
    state.channels = [];
    state.keys = [];
    state.sandboxes = [];
    state.users = [];
    window.ASGEnvPanel?.reset();
    showView("view-auth");
    showToast("已退出登录");
  }

  // ===== 上游渠道与网关密钥 =====
  async function loadChannelsAndKeys() {
    try {
      const [chData, keyData] = await Promise.all([
        apiRequest("GET", "/api/channels"),
        apiRequest("GET", "/api/keys"),
      ]);
      state.channels = chData.channels || [];
      state.keys = keyData.keys || [];
      renderChannels();
      renderKeys();
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function renderChannels() {
    const container = $("channels-container");
    if (state.channels.length === 0) {
      container.innerHTML = `<div class="empty-state">尚未配置上游模型渠道。点击右上角「添加渠道」开始配置。</div>`;
      return;
    }
    container.innerHTML = state.channels.map((ch) => {
      const modelBadge = ch.default_model ? `<span class="badge badge-neutral mono">${escapeHTML(ch.default_model)}</span>` : "";
      return `
        <div class="row-item">
          <div class="row-main">
            <div class="row-title-line">
              <span class="row-title">${escapeHTML(ch.name)}</span>
              ${modelBadge}
            </div>
            <div class="row-meta">
              <span class="code-chip">${escapeHTML(ch.base_url)}</span>
              <span class="code-chip">${escapeHTML(ch.masked_api_key)}</span>
            </div>
          </div>
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-sm js-edit-channel" data-id="${ch.id}">编辑</button>
            <button type="button" class="btn btn-danger-outline btn-sm js-del-channel" data-id="${ch.id}">删除</button>
          </div>
        </div>`;
    }).join("");

    container.querySelectorAll(".js-edit-channel").forEach((btn) => {
      btn.addEventListener("click", () => {
        const ch = state.channels.find((c) => String(c.id) === btn.dataset.id);
        if (ch) openChannelModal(ch);
      });
    });
    container.querySelectorAll(".js-del-channel").forEach((btn) => {
      btn.addEventListener("click", () => {
        const ch = state.channels.find((c) => String(c.id) === btn.dataset.id);
        if (!ch) return;
        openConfirm({
          title: "删除上游渠道",
          desc: `确定删除渠道「${ch.name}」？删除后绑定该渠道的网关密钥将无法继续转发请求。`,
          okText: "确认删除",
          onConfirm: async () => {
            await apiRequest("DELETE", `/api/channels/${ch.id}`);
            showToast("渠道已删除", "success");
            await loadChannelsAndKeys();
          },
        });
      });
    });
  }

  function openChannelModal(channel) {
    hideError("channel-form-error");
    const isEdit = Boolean(channel);
    $("modal-channel-title").textContent = isEdit ? "编辑上游渠道" : "添加上游渠道";
    $("btn-save-channel").textContent = isEdit ? "保存修改" : "保存渠道";
    $("channel-id").value = isEdit ? String(channel.id) : "";
    $("channel-name").value = isEdit ? channel.name : "";
    $("channel-base-url").value = isEdit ? channel.base_url : "";
    $("channel-api-key").value = "";
    $("channel-api-key").required = !isEdit;
    $("channel-api-key").placeholder = isEdit ? "留空则保留原密钥不变" : "sk-...";
    $("channel-key-hint").classList.toggle("hidden", !isEdit);
    $("channel-default-model").value = isEdit ? channel.default_model || "" : "";
    openModal("modal-channel");
    $("channel-name").focus();
  }

  async function handleChannelSubmit(e) {
    e.preventDefault();
    hideError("channel-form-error");
    const id = $("channel-id").value.trim();
    const payload = {
      name: $("channel-name").value.trim(),
      base_url: $("channel-base-url").value.trim(),
      api_key: $("channel-api-key").value.trim(),
      default_model: $("channel-default-model").value.trim(),
    };
    const btn = $("btn-save-channel");
    btn.disabled = true;
    try {
      if (id) {
        await apiRequest("PUT", `/api/channels/${id}`, payload);
        showToast("上游渠道已更新", "success");
      } else {
        await apiRequest("POST", "/api/channels", payload);
        showToast("上游渠道已添加", "success");
      }
      closeAllModals();
      await loadChannelsAndKeys();
    } catch (err) {
      showError("channel-form-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function renderKeys() {
    const container = $("keys-container");
    if (state.keys.length === 0) {
      container.innerHTML = `<div class="empty-state">尚未签发网关密钥。先添加一个上游渠道，再点击「签发密钥」生成客户端凭证。</div>`;
      return;
    }
    container.innerHTML = state.keys.map((k) => {
      const lastUsed = k.last_used_at ? `最近使用 ${formatTime(k.last_used_at)}` : "尚未使用";
      return `
        <div class="row-item">
          <div class="row-main">
            <div class="row-title-line">
              <span class="row-title">${escapeHTML(k.name)}</span>
              <span class="badge badge-info">${escapeHTML(k.channel_name || `渠道 #${k.channel_id}`)}</span>
            </div>
            <div class="row-meta">
              <span class="code-chip">${escapeHTML(k.key_prefix)}</span>
              <span>${escapeHTML(lastUsed)}</span>
              <span>创建于 ${escapeHTML(formatTime(k.created_at))}</span>
            </div>
          </div>
          <div class="row-actions">
            <button type="button" class="btn btn-danger-outline btn-sm js-del-key" data-id="${k.id}">吊销</button>
          </div>
        </div>`;
    }).join("");

    container.querySelectorAll(".js-del-key").forEach((btn) => {
      btn.addEventListener("click", () => {
        const keyItem = state.keys.find((k) => String(k.id) === btn.dataset.id);
        if (!keyItem) return;
        openConfirm({
          title: "吊销网关密钥",
          desc: `确定吊销密钥「${keyItem.name}」(${keyItem.key_prefix})？使用此密钥的客户端将立即失去访问权限。`,
          okText: "确认吊销",
          onConfirm: async () => {
            await apiRequest("DELETE", `/api/keys/${keyItem.id}`);
            showToast("密钥已吊销", "success");
            await loadChannelsAndKeys();
          },
        });
      });
    });
  }

  function openCreateKeyModal() {
    if (state.channels.length === 0) {
      showToast("请先至少添加一个上游模型渠道", "error");
      return;
    }
    hideError("key-form-error");
    $("key-name").value = "";
    $("key-channel-id").innerHTML = state.channels
      .map((ch) => `<option value="${ch.id}">${escapeHTML(ch.name)} (${escapeHTML(ch.base_url)})</option>`)
      .join("");
    openModal("modal-create-key");
    $("key-name").focus();
  }

  async function handleCreateKeySubmit(e) {
    e.preventDefault();
    hideError("key-form-error");
    const name = $("key-name").value.trim();
    const channelID = Number($("key-channel-id").value);
    const btn = $("btn-submit-key");
    btn.disabled = true;
    try {
      const data = await apiRequest("POST", "/api/keys", { name, channel_id: channelID });
      closeAllModals();
      await loadChannelsAndKeys();
      $("reveal-base-url").textContent = getOpenAIBaseURL();
      $("reveal-plain-key").textContent = data.plain_key;
      $("reveal-channel-name").textContent = data.key?.channel_name || `#${channelID}`;
      openModal("modal-key-reveal");
    } catch (err) {
      showError("key-form-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  // ===== 沙箱环境 =====
  const SANDBOX_STATE_MAP = {
    hot: { label: "运行中", cls: "badge-success" },
    frozen: { label: "已冻结", cls: "badge-info" },
    stopped: { label: "已停止", cls: "badge-neutral" },
    archived: { label: "已归档", cls: "badge-neutral" },
  };

  async function loadSandboxes() {
    try {
      const data = await apiRequest("GET", "/api/sandboxes");
      state.sandboxes = data.sandboxes || [];
      renderSandboxes();
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function renderSandboxes() {
    const hotCount = state.sandboxes.filter((s) => s.state === "hot").length;
    const quota = state.user?.max_concurrent_sandboxes ?? "-";
    $("sandbox-quota-summary").textContent = `当前活跃运行 ${hotCount} / 最大并发配额 ${quota}，空闲容器将自动冻结并回收内存。`;

    const container = $("sandboxes-container");
    if (state.sandboxes.length === 0) {
      container.innerHTML = `<div class="empty-state">暂无沙箱实例。在客户端发起携带代码执行任务的对话后将自动创建。</div>`;
      return;
    }
    container.innerHTML = state.sandboxes.map((sb) => {
      const st = SANDBOX_STATE_MAP[sb.state] || { label: sb.state, cls: "badge-neutral" };
      const quotaText = sb.disk_quota_mb ? `${sb.disk_quota_mb} MB 磁盘配额` : "默认配额";
      return `
        <div class="row-item">
          <div class="row-main">
            <div class="row-title-line">
              <span class="row-title mono">${escapeHTML(sb.id)}</span>
              <span class="badge ${st.cls}"><span class="dot"></span>${escapeHTML(st.label)}</span>
            </div>
            <div class="row-meta">
              <span>${escapeHTML(quotaText)}</span>
              <span title="${escapeHTML(sb.last_active_at || "")}">最近活跃 ${escapeHTML(formatTime(sb.last_active_at))}</span>
              <span>创建于 ${escapeHTML(formatTime(sb.created_at))}</span>
            </div>
          </div>
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-sm js-sbx-restart" data-id="${escapeHTML(sb.id)}">重启容器（保留文件）</button>
            <button type="button" class="btn btn-danger-outline btn-sm js-sbx-wipe" data-id="${escapeHTML(sb.id)}">清空工作区重置</button>
          </div>
        </div>`;
    }).join("");

    container.querySelectorAll(".js-sbx-restart").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.id;
        btn.disabled = true;
        try {
          await apiRequest("POST", `/api/sandboxes/${encodeURIComponent(id)}/reset`, { wipe_workspace: false });
          showToast(`沙箱 ${id} 已重启，工作区文件已保留`, "success");
          await loadSandboxes();
        } catch (err) {
          showToast(err.message, "error");
        } finally {
          btn.disabled = false;
        }
      });
    });
    container.querySelectorAll(".js-sbx-wipe").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.dataset.id;
        openConfirm({
          title: "清空工作区并重置沙箱",
          desc: `确定彻底重置沙箱 ${id}？此操作将停止容器并永久删除 /workspace 目录内的全部文件与产物，无法恢复。`,
          okText: "确认清空",
          onConfirm: async () => {
            await apiRequest("POST", `/api/sandboxes/${encodeURIComponent(id)}/reset`, { wipe_workspace: true });
            showToast(`沙箱 ${id} 已彻底重置`, "success");
            await loadSandboxes();
          },
        });
      });
    });
  }

  // ===== 管理员用户审批 =====
  const USER_STATUS_MAP = {
    pending: { label: "待审批", cls: "badge-warning" },
    active: { label: "已激活", cls: "badge-success" },
    disabled: { label: "已禁用", cls: "badge-danger" },
  };

  async function loadAdminUsers(silent) {
    try {
      const data = await apiRequest("GET", "/api/admin/users");
      state.users = data.users || [];
      const pendingCount = state.users.filter((u) => u.status === "pending").length;
      const badge = $("admin-pending-badge");
      badge.textContent = String(pendingCount);
      badge.classList.toggle("hidden", pendingCount === 0);
      if (!silent) renderAdminUsers();
    } catch (err) {
      if (!silent) showToast(err.message, "error");
    }
  }

  function renderAdminUsers() {
    const pendingCount = state.users.filter((u) => u.status === "pending").length;
    $("admin-summary").textContent = pendingCount > 0
      ? `共有 ${state.users.length} 个账号，其中 ${pendingCount} 个等待审批激活。`
      : `共有 ${state.users.length} 个账号，当前无待审批申请。`;

    const container = $("admin-users-container");
    if (state.users.length === 0) {
      container.innerHTML = `<div class="empty-state">暂无注册用户。</div>`;
      return;
    }

    container.innerHTML = state.users.map((u) => {
      const st = USER_STATUS_MAP[u.status] || { label: u.status, cls: "badge-neutral" };
      const roleTag = u.role === "admin" ? `<span class="badge badge-info">管理员</span>` : `<span class="badge badge-neutral">成员</span>`;
      const isSelf = state.user && u.id === state.user.id;
      const highlight = u.status === "pending" ? "row-highlight" : "";
      let statusBtns = "";
      if (u.status === "pending") {
        statusBtns = `
          <button type="button" class="btn btn-primary btn-sm js-user-status" data-id="${u.id}" data-status="active">批准激活</button>
          <button type="button" class="btn btn-danger-outline btn-sm js-user-status" data-id="${u.id}" data-status="disabled">拒绝禁用</button>`;
      } else if (u.status === "active") {
        statusBtns = isSelf
          ? `<button type="button" class="btn btn-ghost btn-sm" disabled title="不能禁用当前管理员账号">当前账号</button>`
          : `<button type="button" class="btn btn-danger-outline btn-sm js-user-status" data-id="${u.id}" data-status="disabled">禁用</button>`;
      } else {
        statusBtns = `<button type="button" class="btn btn-secondary btn-sm js-user-status" data-id="${u.id}" data-status="active">重新激活</button>`;
      }

      return `
        <div class="row-item ${highlight}">
          <div class="row-main">
            <div class="row-title-line">
              <span class="row-title mono">${escapeHTML(u.username)}</span>
              ${roleTag}
              <span class="badge ${st.cls}"><span class="dot"></span>${escapeHTML(st.label)}</span>
            </div>
            <div class="row-meta">
              <span>ID #${u.id}</span>
              <span>注册于 ${escapeHTML(formatTime(u.created_at))}</span>
            </div>
          </div>
          <div class="row-actions">
            <label class="quota-inline">
              <span>最大并发沙箱</span>
              <input type="number" min="1" max="100" value="${u.max_concurrent_sandboxes}" class="quota-input js-quota-val" data-id="${u.id}" />
            </label>
            <button type="button" class="btn btn-secondary btn-sm js-save-quota" data-id="${u.id}">保存配额</button>
            ${statusBtns}
          </div>
        </div>`;
    }).join("");

    container.querySelectorAll(".js-save-quota").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = Number(btn.dataset.id);
        const quota = Number(container.querySelector(`.js-quota-val[data-id="${id}"]`)?.value);
        if (!Number.isInteger(quota) || quota < 1 || quota > 100) {
          showToast("配额需为 1 到 100 之间的整数", "error");
          return;
        }
        btn.disabled = true;
        try {
          const data = await apiRequest("PATCH", `/api/admin/users/${id}`, { max_concurrent_sandboxes: quota });
          if (state.user && data.user && data.user.id === state.user.id) {
            state.user = data.user;
            $("topbar-quota").textContent = `并发配额 ${data.user.max_concurrent_sandboxes}`;
          }
          showToast("并发配额已更新", "success");
          await loadAdminUsers(false);
        } catch (err) {
          showToast(err.message, "error");
        } finally {
          btn.disabled = false;
        }
      });
    });

    container.querySelectorAll(".js-user-status").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = Number(btn.dataset.id);
        const nextStatus = btn.dataset.status;
        const target = state.users.find((u) => u.id === id);
        if (!target) return;
        const doUpdate = async () => {
          await apiRequest("PATCH", `/api/admin/users/${id}`, { status: nextStatus });
          showToast(nextStatus === "active" ? `已激活账号 ${target.username}` : `已禁用账号 ${target.username}`, "success");
          await loadAdminUsers(false);
        };
        if (nextStatus === "disabled") {
          openConfirm({
            title: "禁用账号",
            desc: `确定禁用账号「${target.username}」？禁用后将立即强制下线其控制台会话并阻断其网关密钥请求。`,
            okText: "确认禁用",
            onConfirm: doUpdate,
          });
        } else {
          btn.disabled = true;
          doUpdate().catch((err) => showToast(err.message, "error")).finally(() => { btn.disabled = false; });
        }
      });
    });
  }

  function bindEvents() {
    $("auth-tab-login").addEventListener("click", () => switchAuthMode("login"));
    $("auth-tab-register").addEventListener("click", () => switchAuthMode("register"));
    $("auth-form").addEventListener("submit", handleAuthSubmit);
    $("btn-pending-logout").addEventListener("click", handleLogout);
    $("btn-logout").addEventListener("click", handleLogout);
    $("btn-pending-refresh").addEventListener("click", async () => {
      const btn = $("btn-pending-refresh");
      btn.disabled = true;
      try {
        const data = await apiRequest("GET", "/api/auth/me");
        applySession(data.user, data.public_base_url);
        showToast(data.user.status === "pending" ? "仍处于等待审批状态" : "账号已激活，欢迎使用", data.user.status === "pending" ? "info" : "success");
      } catch (err) {
        showToast(err.message, "error");
        showView("view-auth");
      } finally {
        btn.disabled = false;
      }
    });

    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => selectTab(btn.dataset.tab));
    });
    $("btn-copy-base-url").addEventListener("click", () => copyText(getOpenAIBaseURL(), "已复制 Base URL"));
    $("btn-new-channel").addEventListener("click", () => openChannelModal(null));
    $("form-channel").addEventListener("submit", handleChannelSubmit);
    $("btn-new-key").addEventListener("click", openCreateKeyModal);
    $("form-create-key").addEventListener("submit", handleCreateKeySubmit);
    $("btn-copy-reveal-url").addEventListener("click", () => copyText($("reveal-base-url").textContent, "已复制客户端 Base URL"));
    $("btn-copy-reveal-key").addEventListener("click", () => copyText($("reveal-plain-key").textContent, "已复制明文网关密钥"));
    $("btn-refresh-sandboxes").addEventListener("click", () => loadSandboxes());
    $("btn-refresh-users").addEventListener("click", () => loadAdminUsers(false));

    $("btn-confirm-ok").addEventListener("click", async () => {
      if (!state.confirmCallback) return;
      const fn = state.confirmCallback;
      const btn = $("btn-confirm-ok");
      btn.disabled = true;
      try {
        await fn();
        closeAllModals();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });

    document.querySelectorAll(".js-close-modal").forEach((btn) => btn.addEventListener("click", closeAllModals));
    document.querySelectorAll(".modal-backdrop").forEach((backdrop) => {
      backdrop.addEventListener("click", (e) => { if (e.target === backdrop) closeAllModals(); });
    });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeAllModals(); });
  }

  window.ASGConsole = {
    apiRequest,
    escapeHTML,
    showToast,
    formatTime,
    openModal,
    closeAllModals,
    openConfirm,
    showError,
    hideError,
    copyText,
  };

  initTheme();
  bindEvents();
  bootstrap();
})();
