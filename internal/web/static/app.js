(() => {
  "use strict";

  const state = {
    user: null,
    publicBaseURL: "",
    needsSetup: false,
    pendingInviteCode: "",
    authMode: "login",
    activeTab: "channels",
    channels: [],
    keys: [],
    sandboxes: [],
    sandboxPolicy: null,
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
    return formatDateTime(iso);
  }

  function formatDateTime(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "-";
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
    ["view-loading", "view-auth", "view-app"].forEach((id) => {
      $(id).classList.toggle("hidden", id !== viewId);
    });
  }

  function renderAuthMode() {
    hideError("auth-error");
    const setupHeader = $("auth-setup-header");
    const segmented = $("auth-segmented");
    const inviteField = $("auth-invite-field");
    const inviteInput = $("auth-invite-code");
    const passwordInput = $("auth-password");
    const hint = $("auth-hint");
    const submitBtn = $("auth-submit");

    if (state.needsSetup) {
      state.authMode = "register";
      setupHeader.classList.remove("hidden");
      segmented.classList.add("hidden");
      inviteField.classList.add("hidden");
      inviteInput.required = false;
      passwordInput.setAttribute("autocomplete", "new-password");
      passwordInput.placeholder = "请设置管理员密码（至少 8 位）";
      hint.classList.add("hidden");
      submitBtn.textContent = "创建管理员并进入控制台";
      return;
    }

    setupHeader.classList.add("hidden");
    segmented.classList.remove("hidden");
    const isReg = state.authMode === "register";
    $("auth-tab-login").classList.toggle("active", !isReg);
    $("auth-tab-login").setAttribute("aria-selected", String(!isReg));
    $("auth-tab-register").classList.toggle("active", isReg);
    $("auth-tab-register").setAttribute("aria-selected", String(isReg));
    inviteField.classList.toggle("hidden", !isReg);
    inviteInput.required = isReg;
    passwordInput.setAttribute("autocomplete", isReg ? "new-password" : "current-password");
    passwordInput.placeholder = isReg ? "请设置密码（至少 8 位）" : "请输入密码";
    hint.classList.toggle("hidden", !isReg);
    submitBtn.textContent = isReg ? "注册并进入" : "登录";
  }

  function switchAuthMode(mode) {
    if (state.needsSetup) return;
    state.authMode = mode;
    renderAuthMode();
  }

  function showError(id, msg) { const el = $(id); el.textContent = msg; el.classList.remove("hidden"); }
  function hideError(id) { const el = $(id); el.textContent = ""; el.classList.add("hidden"); }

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

  // 解析 URL 中携带的邀请激活码并清理地址栏参数，避免后续刷新残留。
  function consumeURLInviteParam() {
    const params = new URLSearchParams(window.location.search);
    const invite = (params.get("invite") || "").trim();
    if (!invite) return;
    state.pendingInviteCode = invite;
    params.delete("invite");
    const nextSearch = params.toString();
    const cleanURL = window.location.pathname + (nextSearch ? `?${nextSearch}` : "") + window.location.hash;
    window.history.replaceState({}, document.title, cleanURL);
  }

  async function enterAuthView() {
    state.user = null;
    try {
      const boot = await apiRequest("GET", "/api/auth/bootstrap");
      state.needsSetup = Boolean(boot.needs_setup);
    } catch (_) {
      state.needsSetup = false;
    }

    if (!state.needsSetup && state.pendingInviteCode) {
      state.authMode = "register";
      $("auth-invite-code").value = state.pendingInviteCode;
      state.pendingInviteCode = "";
    } else if (!state.needsSetup) {
      state.authMode = "login";
    }

    renderAuthMode();
    showView("view-auth");
  }

  // 会话初始化
  async function bootstrap() {
    consumeURLInviteParam();
    try {
      const data = await apiRequest("GET", "/api/auth/me");
      applySession(data.user, data.public_base_url);
    } catch (_) {
      await enterAuthView();
    }
  }

  function applySession(user, publicBaseURL) {
    state.user = user;
    state.publicBaseURL = publicBaseURL || "";
    if (!user) {
      enterAuthView();
      return;
    }

    $("topbar-username").textContent = user.username;
    $("topbar-quota").textContent = `最多同时运行 ${user.max_concurrent_sandboxes} 个沙箱`;
    $("endpoint-base-url").textContent = getOpenAIBaseURL();

    const isAdmin = user.role === "admin";
    $("nav-tab-overview").classList.toggle("hidden", !isAdmin);
    $("nav-tab-admin").classList.toggle("hidden", !isAdmin);
    if (!isAdmin && (state.activeTab === "admin" || state.activeTab === "overview")) state.activeTab = "channels";

    showView("view-app");
    selectTab(state.activeTab);
  }

  function selectTab(tab) {
    const prev = state.activeTab;
    state.activeTab = tab;
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tab);
    });
    ["channels", "sandboxes", "agents", "automations", "overview", "admin"].forEach((name) => {
      $(`panel-${name}`).classList.toggle("hidden", name !== tab);
    });
    if (prev === "overview" && tab !== "overview") window.ASGOverviewPanel?.leave();
    if (tab === "channels") loadChannelsAndKeys();
    else if (tab === "sandboxes") { loadSandboxes(); window.ASGEnvPanel?.load(); }
    else if (tab === "agents") window.ASGFilesAgentsPanel?.load();
    else if (tab === "automations") window.ASGAutomationsPanel?.load();
    else if (tab === "overview") window.ASGOverviewPanel?.load();
    else if (tab === "admin") window.ASGAdminPanel?.load();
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

    const isRegister = state.needsSetup || state.authMode === "register";
    const payload = { username, password };
    if (isRegister && !state.needsSetup) {
      const inviteCode = $("auth-invite-code").value.trim();
      if (!inviteCode) {
        showError("auth-error", "请输入注册激活码");
        return;
      }
      payload.invite_code = inviteCode;
    }

    const btn = $("auth-submit");
    btn.disabled = true;
    try {
      const endpoint = isRegister ? "/api/auth/register" : "/api/auth/login";
      const data = await apiRequest("POST", endpoint, payload);
      const wasSetup = state.needsSetup;
      state.needsSetup = false;
      $("auth-password").value = "";
      $("auth-invite-code").value = "";
      applySession(data.user, data.public_base_url);
      if (isRegister) {
        showToast(wasSetup ? "管理员账号已初始化" : "注册成功，欢迎使用", "success");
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
    state.sandboxPolicy = null;
    window.ASGEnvPanel?.reset();
    window.ASGFilesAgentsPanel?.reset();
    window.ASGAutomationsPanel?.reset();
    window.ASGOverviewPanel?.reset();
    window.ASGAdminPanel?.reset();
    await enterAuthView();
    showToast("已退出登录");
  }

  function clearPasswordInputs() {
    ["pwd-current", "pwd-new", "pwd-confirm"].forEach((id) => { $(id).value = ""; });
  }

  function openPasswordModal() {
    hideError("password-form-error");
    clearPasswordInputs();
    openModal("modal-password");
    $("pwd-current").focus();
  }

  async function handlePasswordSubmit(e) {
    e.preventDefault();
    hideError("password-form-error");
    const currentPassword = $("pwd-current").value;
    const newPassword = $("pwd-new").value;
    const confirmPassword = $("pwd-confirm").value;
    if (!currentPassword || !newPassword) return showError("password-form-error", "请填写当前密码和新密码");
    if (newPassword.length < 8) return showError("password-form-error", "新密码长度至少需要 8 位");
    if (newPassword !== confirmPassword) return showError("password-form-error", "两次输入的新密码不一致");
    if (newPassword === currentPassword) return showError("password-form-error", "新密码不能与当前密码相同");

    const btn = $("btn-submit-password");
    btn.disabled = true;
    try {
      await apiRequest("POST", "/api/auth/password", { current_password: currentPassword, new_password: newPassword });
      clearPasswordInputs();
      closeAllModals();
      showToast("登录密码已更新", "success");
    } catch (err) {
      showError("password-form-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  // ===== 托管的原 API 与中转 API Key =====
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
      container.innerHTML = `<div class="empty-state">还没有托管任何原 API。点击右上角「添加原 API」，填入你原本在用的服务地址和 Key。</div>`;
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
          title: "删除原 API",
          desc: `确定删除「${ch.name}」？删除后，绑定它的中转 API Key 将无法继续转发请求。`,
          okText: "确认删除",
          onConfirm: async () => {
            await apiRequest("DELETE", `/api/channels/${ch.id}`);
            showToast("原 API 已删除", "success");
            await loadChannelsAndKeys();
          },
        });
      });
    });
  }

  function openChannelModal(channel) {
    hideError("channel-form-error");
    const isEdit = Boolean(channel);
    $("modal-channel-title").textContent = isEdit ? "编辑原 API" : "添加原 API";
    $("btn-save-channel").textContent = "保存";
    $("channel-id").value = isEdit ? String(channel.id) : "";
    $("channel-name").value = isEdit ? channel.name : "";
    $("channel-base-url").value = isEdit ? channel.base_url : "";
    $("channel-api-key").value = "";
    $("channel-api-key").required = !isEdit;
    $("channel-api-key").placeholder = isEdit ? "留空则保留原 Key 不变" : "sk-...";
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
        showToast("原 API 已更新", "success");
      } else {
        await apiRequest("POST", "/api/channels", payload);
        showToast("原 API 已添加", "success");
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
      container.innerHTML = `<div class="empty-state">还没有生成 API Key。先在上面添加一个原 API，再点击「生成 API Key」给聊天软件用。</div>`;
      return;
    }
    container.innerHTML = state.keys.map((k) => {
      const lastUsed = k.last_used_at ? `最近使用 ${formatTime(k.last_used_at)}` : "尚未使用";
      const agentBadge = k.agent_id
        ? `<span class="badge badge-accent" title="${escapeHTML(k.agent_id)}">Agent: ${escapeHTML(k.agent_name || k.agent_id)}</span>`
        : "";
      return `
        <div class="row-item">
          <div class="row-main">
            <div class="row-title-line">
              <span class="row-title">${escapeHTML(k.name)}</span>
              <span class="badge badge-info">${escapeHTML(k.channel_name || `原 API #${k.channel_id}`)}</span>
              ${agentBadge}
            </div>
            <div class="row-meta">
              <span class="code-chip">${escapeHTML(k.key_prefix)}</span>
              <span>${escapeHTML(lastUsed)}</span>
              <span>创建于 ${escapeHTML(formatTime(k.created_at))}</span>
            </div>
          </div>
          <div class="row-actions">
            <button type="button" class="btn btn-danger-outline btn-sm js-del-key" data-id="${k.id}">删除</button>
          </div>
        </div>`;
    }).join("");

    container.querySelectorAll(".js-del-key").forEach((btn) => {
      btn.addEventListener("click", () => {
        const keyItem = state.keys.find((k) => String(k.id) === btn.dataset.id);
        if (!keyItem) return;
        openConfirm({
          title: "删除 API Key",
          desc: `确定删除 API Key「${keyItem.name}」(${keyItem.key_prefix})？删除后，填了这个 Key 的客户端将立刻无法继续请求。`,
          okText: "确认删除",
          onConfirm: async () => {
            await apiRequest("DELETE", `/api/keys/${keyItem.id}`);
            showToast("API Key 已删除", "success");
            await loadChannelsAndKeys();
          },
        });
      });
    });
  }

  async function openCreateKeyModal() {
    if (state.channels.length === 0) {
      showToast("请先在上方至少添加一个原 API", "error");
      return;
    }
    hideError("key-form-error");
    $("key-name").value = "";
    $("key-channel-id").innerHTML = state.channels
      .map((ch) => `<option value="${ch.id}">${escapeHTML(ch.name)} (${escapeHTML(ch.base_url)})</option>`)
      .join("");
    await window.ASGFilesAgentsPanel?.populateKeyAgentSelect();
    openModal("modal-create-key");
    $("key-name").focus();
  }

  async function handleCreateKeySubmit(e) {
    e.preventDefault();
    hideError("key-form-error");
    const name = $("key-name").value.trim();
    const channelID = Number($("key-channel-id").value);
    const agentID = ($("key-agent-id")?.value || "").trim();
    const payload = { name, channel_id: channelID };
    if (agentID) payload.agent_id = agentID;
    const btn = $("btn-submit-key");
    btn.disabled = true;
    try {
      const data = await apiRequest("POST", "/api/keys", payload);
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

  // ===== 我的沙箱 =====
  const SANDBOX_STATE_MAP = {
    hot: { label: "运行中", cls: "badge-success" },
    frozen: { label: "休眠中", cls: "badge-info" },
    stopped: { label: "已停机（文件仍在）", cls: "badge-neutral" },
    archived: { label: "已压缩归档", cls: "badge-neutral" },
  };

  const formatIdleMinutes = (m) => (m >= 60 && m % 60 === 0 ? `${m / 60} 小时` : `${m} 分钟`);
  const formatIdleHours = (h) => (h >= 24 && h % 24 === 0 ? `${h / 24} 天` : `${h} 小时`);

  function buildSandboxSummaryText(hotCount, quota, policy) {
    const p = policy || {};
    const maxRetained = Number(p.max_retained || 0);
    const stopMins = Number(p.stop_idle_minutes || 0);
    const expireHours = Number(p.expire_idle_hours || 0);
    const head = maxRetained > 0
      ? `当前运行中 ${hotCount} / 最多同时运行 ${quota} 个（最多保留 ${maxRetained} 个历史沙箱）。`
      : `当前运行中 ${hotCount} / 最多同时运行 ${quota} 个。`;
    const rules = [];
    if (stopMins > 0) rules.push(`闲置 ${formatIdleMinutes(stopMins)}自动停机释放内存`);
    if (expireHours > 0 && maxRetained > 0) rules.push(`超过 ${formatIdleHours(expireHours)}未用或超出保留上限时会自动清理最旧的沙箱`);
    else if (expireHours > 0) rules.push(`超过 ${formatIdleHours(expireHours)}未用时会自动清理`);
    else if (maxRetained > 0) rules.push("超出保留上限时会自动清理最旧的沙箱");
    return rules.length > 0 ? `${head}${rules.join("，")}。` : head;
  }

  async function loadSandboxes() {
    try {
      const data = await apiRequest("GET", "/api/sandboxes");
      state.sandboxes = data.sandboxes || [];
      state.sandboxPolicy = data.policy || null;
      renderSandboxes();
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function renderSandboxes() {
    const hotCount = state.sandboxes.filter((s) => s.state === "hot").length;
    const quota = state.user?.max_concurrent_sandboxes ?? "-";
    $("sandbox-quota-summary").textContent = buildSandboxSummaryText(hotCount, quota, state.sandboxPolicy);

    const container = $("sandboxes-container");
    if (state.sandboxes.length === 0) {
      container.innerHTML = `<div class="empty-state">还没有沙箱。你在聊天软件里让 AI 跑代码或处理文件时，这里会自动创建。</div>`;
      return;
    }
    container.innerHTML = state.sandboxes.map((sb) => {
      const st = SANDBOX_STATE_MAP[sb.state] || { label: sb.state, cls: "badge-neutral" };
      const quotaText = sb.disk_quota_mb ? `${sb.disk_quota_mb} MB 磁盘空间` : "默认磁盘空间";
      return `
        <div class="row-item">
          <div class="row-main">
            <div class="row-title-line">
              <span class="row-title mono">${escapeHTML(sb.id)}</span>
              <span class="badge ${st.cls}"><span class="dot"></span>${escapeHTML(st.label)}</span>
            </div>
            <div class="row-meta">
              <span>${escapeHTML(quotaText)}</span>
              <span title="${escapeHTML(sb.last_active_at || "")}">最近使用 ${escapeHTML(formatTime(sb.last_active_at))}</span>
              <span>创建于 ${escapeHTML(formatTime(sb.created_at))}</span>
            </div>
          </div>
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-sm js-sbx-files" data-id="${escapeHTML(sb.id)}">文件管理</button>
            <button type="button" class="btn btn-secondary btn-sm js-sbx-restart" data-id="${escapeHTML(sb.id)}">重启（保留文件）</button>
            <button type="button" class="btn btn-secondary btn-sm js-sbx-wipe" data-id="${escapeHTML(sb.id)}">清空文件</button>
            <button type="button" class="btn btn-danger-outline btn-sm js-sbx-delete" data-id="${escapeHTML(sb.id)}">删除</button>
          </div>
        </div>`;
    }).join("");

    container.querySelectorAll(".js-sbx-files").forEach((btn) => {
      btn.addEventListener("click", () => {
        window.ASGFilesAgentsPanel?.openSandboxFiles(btn.dataset.id);
      });
    });

    container.querySelectorAll(".js-sbx-restart").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.id;
        btn.disabled = true;
        try {
          await apiRequest("POST", `/api/sandboxes/${encodeURIComponent(id)}/reset`, { wipe_workspace: false });
          showToast(`沙箱 ${id} 已重启，里面的文件已保留`, "success");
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
          title: "清空沙箱文件",
          desc: `确定清空沙箱 ${id} 里的所有文件？/workspace 目录里的文件会被全部清掉，无法恢复。`,
          okText: "确认清空",
          onConfirm: async () => {
            await apiRequest("POST", `/api/sandboxes/${encodeURIComponent(id)}/reset`, { wipe_workspace: true });
            showToast(`沙箱 ${id} 的文件已清空`, "success");
            await loadSandboxes();
          },
        });
      });
    });
    container.querySelectorAll(".js-sbx-delete").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.dataset.id;
        openConfirm({
          title: "删除沙箱",
          desc: `确定删除沙箱 ${id}？容器与里面的所有文件都会被永久删掉。`,
          okText: "确认删除",
          onConfirm: async () => {
            await apiRequest("DELETE", `/api/sandboxes/${encodeURIComponent(id)}`);
            showToast(`沙箱 ${id} 已删除`, "success");
            await loadSandboxes();
          },
        });
      });
    });
  }

  function updateCurrentUser(user) {
    if (!user || !state.user || user.id !== state.user.id) return;
    state.user = user;
    $("topbar-quota").textContent = `最多同时运行 ${user.max_concurrent_sandboxes} 个沙箱`;
  }

  function bindEvents() {
    $("auth-tab-login").addEventListener("click", () => switchAuthMode("login"));
    $("auth-tab-register").addEventListener("click", () => switchAuthMode("register"));
    $("auth-form").addEventListener("submit", handleAuthSubmit);
    $("btn-change-password").addEventListener("click", openPasswordModal);
    $("form-password").addEventListener("submit", handlePasswordSubmit);
    $("btn-logout").addEventListener("click", handleLogout);

    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => selectTab(btn.dataset.tab));
    });
    $("btn-copy-base-url").addEventListener("click", () => copyText(getOpenAIBaseURL(), "已复制中转接口地址"));
    $("btn-new-channel").addEventListener("click", () => openChannelModal(null));
    $("form-channel").addEventListener("submit", handleChannelSubmit);
    $("btn-new-key").addEventListener("click", openCreateKeyModal);
    $("form-create-key").addEventListener("submit", handleCreateKeySubmit);
    $("btn-copy-reveal-url").addEventListener("click", () => copyText($("reveal-base-url").textContent, "已复制接口地址"));
    $("btn-copy-reveal-key").addEventListener("click", () => copyText($("reveal-plain-key").textContent, "已复制 API Key"));
    $("btn-refresh-sandboxes").addEventListener("click", () => loadSandboxes());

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
    formatDateTime,
    openModal,
    closeAllModals,
    openConfirm,
    showError,
    hideError,
    copyText,
    getCurrentUser: () => state.user,
    updateCurrentUser,
  };

  initTheme();
  bindEvents();
  bootstrap();
})();
