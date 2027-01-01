(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  let channels = [];
  let sharedChannels = [];
  let keys = [];
  let todayUsage = null;

  function core() {
    return window.ASGConsole;
  }

  function mountKeyLimitsModal() {
    if ($("modal-key-limits")) return;
    const wrap = document.createElement("div");
    wrap.innerHTML = `
      <div id="modal-key-limits" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="modal-key-limits-title">
        <div class="modal-card">
          <div class="modal-head">
            <h3 id="modal-key-limits-title">调整 Key 每日熔断限额</h3>
            <button type="button" class="icon-btn js-ck-close" aria-label="关闭">&times;</button>
          </div>
          <form id="form-key-limits" class="form-stack">
            <input type="hidden" id="edit-key-limits-id" />
            <p id="edit-key-limits-desc" class="field-hint"></p>
            <div class="field">
              <label for="edit-key-daily-tokens">每日 Token 熔断上限（0 为不限）</label>
              <input id="edit-key-daily-tokens" class="mono" type="number" min="0" step="1000" required />
            </div>
            <div class="field">
              <label for="edit-key-daily-requests">每日调用次数上限（0 为不限）</label>
              <input id="edit-key-daily-requests" class="mono" type="number" min="0" step="1" required />
            </div>
            <p id="key-limits-form-error" class="form-error hidden" role="alert"></p>
            <div class="modal-actions">
              <button type="button" class="btn btn-ghost js-ck-close">取消</button>
              <button type="submit" id="btn-save-key-limits" class="btn btn-primary">保存限额</button>
            </div>
          </form>
        </div>
      </div>`;
    document.body.appendChild(wrap.firstElementChild);

    document.querySelectorAll(".js-ck-close").forEach((btn) => {
      btn.addEventListener("click", () => core()?.closeAllModals());
    });
    $("modal-key-limits")?.addEventListener("click", (e) => {
      if (e.target === $("modal-key-limits")) core()?.closeAllModals();
    });
    $("form-key-limits")?.addEventListener("submit", handleKeyLimitsSubmit);
  }

  function renderProtocolBadge(proto) {
    return proto === "anthropic"
      ? `<span class="badge badge-accent mono">Anthropic</span>`
      : `<span class="badge badge-neutral mono">OpenAI</span>`;
  }

  async function loadChannelsAndKeys() {
    const c = core();
    if (!c) return;
    try {
      const [chData, keyData] = await Promise.all([
        c.apiRequest("GET", "/api/channels"),
        c.apiRequest("GET", "/api/keys"),
      ]);
      channels = chData.channels || [];
      sharedChannels = chData.shared_channels || [];
      keys = keyData.keys || [];
      todayUsage = keyData.today_usage || null;
      renderChannels();
      renderKeys();
    } catch (err) {
      c.showToast(err.message, "error");
    }
  }

  function renderChannels() {
    const c = core();
    const container = $("channels-container");
    if (!container || !c) return;

    const ownHTML = channels.map((ch) => {
      const modelBadge = ch.default_model ? `<span class="badge badge-neutral mono">${c.escapeHTML(ch.default_model)}</span>` : "";
      const sharedBadge = ch.is_shared
        ? `<span class="badge badge-success">公共共享${ch.shared_daily_token_limit > 0 ? ` · 日限 ${c.formatTokens(ch.shared_daily_token_limit)}` : ""}</span>`
        : "";
      return `
        <div class="row-item">
          <div class="row-main">
            <div class="row-title-line">
              <span class="row-title">${c.escapeHTML(ch.name)}</span>
              ${renderProtocolBadge(ch.protocol)}
              ${sharedBadge}
              ${modelBadge}
            </div>
            <div class="row-meta">
              <span class="code-chip">${c.escapeHTML(ch.base_url)}</span>
              <span class="code-chip">${c.escapeHTML(ch.masked_api_key)}</span>
            </div>
          </div>
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-sm js-edit-channel" data-id="${ch.id}">编辑</button>
            <button type="button" class="btn btn-danger-outline btn-sm js-del-channel" data-id="${ch.id}">删除</button>
          </div>
        </div>`;
    }).join("");

    const sharedHTML = sharedChannels.length > 0
      ? `<div class="shared-channels-divider"><div class="shared-channels-heading">管理员开放的公共共享渠道（可直接用于下方生成 API Key 与定时任务）</div>${sharedChannels.map((ch) => {
          const modelBadge = ch.default_model ? `<span class="badge badge-neutral mono">${c.escapeHTML(ch.default_model)}</span>` : "";
          const limitText = ch.shared_daily_token_limit > 0 ? `单人每日免费 ${c.formatTokens(ch.shared_daily_token_limit)} Tokens` : "每日不限额";
          return `
            <div class="row-item">
              <div class="row-main">
                <div class="row-title-line">
                  <span class="row-title">${c.escapeHTML(ch.name)}</span>
                  <span class="badge badge-success">公共共享</span>
                  ${renderProtocolBadge(ch.protocol)}
                  ${modelBadge}
                </div>
                <div class="row-meta">
                  <span class="code-chip">${c.escapeHTML(ch.masked_api_key || "管理员公共共享")}</span>
                  <span>${c.escapeHTML(limitText)}</span>
                </div>
              </div>
            </div>`;
        }).join("")}</div>`
      : "";

    if (channels.length === 0 && sharedChannels.length === 0) {
      container.innerHTML = `<div class="empty-state">还没有托管任何原 API。点击右上角「添加原 API」，填入你原本在用的服务地址和 Key。</div>`;
      return;
    }
    container.innerHTML = (ownHTML || `<div class="empty-state">你尚未托管个人原 API，可直接选用下方管理员共享渠道，或点右上角添加自己的原 API。</div>`) + sharedHTML;

    container.querySelectorAll(".js-edit-channel").forEach((btn) => {
      btn.addEventListener("click", () => {
        const ch = channels.find((item) => String(item.id) === btn.dataset.id);
        if (ch) openChannelModal(ch);
      });
    });
    container.querySelectorAll(".js-del-channel").forEach((btn) => {
      btn.addEventListener("click", () => {
        const ch = channels.find((item) => String(item.id) === btn.dataset.id);
        if (!ch) return;
        c.openConfirm({
          title: "删除原 API",
          desc: `确定删除「${ch.name}」？删除后，绑定它的中转 API Key 将无法继续转发请求。`,
          okText: "确认删除",
          onConfirm: async () => {
            await c.apiRequest("DELETE", `/api/channels/${ch.id}`);
            c.showToast("原 API 已删除", "success");
            await loadChannelsAndKeys();
          },
        });
      });
    });
  }

  function syncChannelProtocolUI() {
    const isAnthropic = $("channel-protocol")?.value === "anthropic";
    const urlInput = $("channel-base-url");
    if (urlInput) {
      urlInput.placeholder = isAnthropic ? "https://api.anthropic.com" : "https://api.openai.com/v1";
    }
  }

  function syncChannelSharedUI() {
    const isAdmin = core()?.getCurrentUser()?.role === "admin";
    $("channel-shared-box")?.classList.toggle("hidden", !isAdmin);
    $("channel-shared-limit-wrap")?.classList.toggle("hidden", !isAdmin || !$("channel-is-shared")?.checked);
  }

  function openChannelModal(channel) {
    const c = core();
    if (!c) return;
    c.hideError("channel-form-error");
    const isEdit = Boolean(channel);
    $("modal-channel-title").textContent = isEdit ? "编辑原 API" : "添加原 API";
    $("btn-save-channel").textContent = "保存";
    $("channel-id").value = isEdit ? String(channel.id) : "";
    $("channel-name").value = isEdit ? channel.name : "";
    $("channel-protocol").value = isEdit ? (channel.protocol || "openai") : "openai";
    $("channel-base-url").value = isEdit ? channel.base_url : "";
    $("channel-api-key").value = "";
    $("channel-api-key").required = !isEdit;
    $("channel-api-key").placeholder = isEdit ? "留空则保留原 Key 不变" : "sk-...";
    $("channel-key-hint").classList.toggle("hidden", !isEdit);
    $("channel-default-model").value = isEdit ? channel.default_model || "" : "";
    $("channel-is-shared").checked = isEdit ? Boolean(channel.is_shared) : false;
    $("channel-shared-daily-limit").value = isEdit ? String(Number(channel.shared_daily_token_limit || 0)) : "0";
    syncChannelProtocolUI();
    syncChannelSharedUI();
    c.openModal("modal-channel");
    $("channel-name").focus();
  }

  async function handleChannelSubmit(e) {
    e.preventDefault();
    const c = core();
    if (!c) return;
    c.hideError("channel-form-error");
    const id = $("channel-id").value.trim();
    const payload = {
      name: $("channel-name").value.trim(),
      protocol: $("channel-protocol").value || "openai",
      base_url: $("channel-base-url").value.trim(),
      api_key: $("channel-api-key").value.trim(),
      default_model: $("channel-default-model").value.trim(),
    };
    if (c.getCurrentUser()?.role === "admin") {
      payload.is_shared = $("channel-is-shared").checked;
      payload.shared_daily_token_limit = payload.is_shared
        ? Math.max(0, Math.floor(Number($("channel-shared-daily-limit").value || 0)))
        : 0;
    }
    const btn = $("btn-save-channel");
    btn.disabled = true;
    try {
      if (id) {
        await c.apiRequest("PUT", `/api/channels/${id}`, payload);
        c.showToast("原 API 已更新", "success");
      } else {
        await c.apiRequest("POST", "/api/channels", payload);
        c.showToast("原 API 已添加", "success");
      }
      c.closeAllModals();
      await loadChannelsAndKeys();
    } catch (err) {
      c.showError("channel-form-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function renderKeys() {
    const c = core();
    if (!c) return;

    const todayBadge = $("keys-today-usage");
    if (todayBadge) {
      const showToday = todayUsage && (Number(todayUsage.total_tokens || 0) > 0 || Number(todayUsage.request_count || 0) > 0);
      todayBadge.classList.toggle("hidden", !showToday);
      if (showToday) {
        todayBadge.textContent = `今日合计 ${c.formatTokens(todayUsage.total_tokens)} Tokens · ${Number(todayUsage.request_count || 0)} 次`;
      }
    }

    const container = $("keys-container");
    if (!container) return;
    if (keys.length === 0) {
      container.innerHTML = `<div class="empty-state">还没有生成 API Key。选好原 API 或管理员共享渠道，点击「生成 API Key」给聊天软件用。</div>`;
      return;
    }

    const protoByChan = new Map([...channels, ...sharedChannels].map((ch) => [ch.id, ch.protocol || "openai"]));
    container.innerHTML = keys.map((k) => {
      const lastUsed = k.last_used_at ? `最近使用 ${c.formatTime(k.last_used_at)}` : "尚未使用";
      const agentBadge = k.agent_id
        ? `<span class="badge badge-accent" title="${c.escapeHTML(k.agent_id)}">Agent: ${c.escapeHTML(k.agent_name || k.agent_id)}</span>`
        : "";
      const sharedTag = k.channel_is_shared ? `<span class="badge badge-success">公共共享</span>` : "";
      const protoTag = protoByChan.has(k.channel_id) ? renderProtocolBadge(protoByChan.get(k.channel_id)) : "";
      const todayTokenText = Number(k.daily_token_limit || 0) > 0
        ? `今日 ${c.formatTokens(k.today_tokens)} / ${c.formatTokens(k.daily_token_limit)} Tokens`
        : `今日 ${c.formatTokens(k.today_tokens)} Tokens`;
      const todayReqText = Number(k.daily_request_limit || 0) > 0
        ? `<span>今日请求 ${Number(k.today_requests || 0)} / ${Number(k.daily_request_limit)}</span>`
        : "";
      const totalTokens = Number(k.total_prompt_tokens || 0) + Number(k.total_completion_tokens || 0);
      return `
        <div class="row-item">
          <div class="row-main">
            <div class="row-title-line">
              <span class="row-title">${c.escapeHTML(k.name)}</span>
              <span class="badge badge-info">${c.escapeHTML(k.channel_name || `原 API #${k.channel_id}`)}</span>
              ${sharedTag}${protoTag}${agentBadge}
            </div>
            <div class="row-meta">
              <span class="code-chip">${c.escapeHTML(k.key_prefix)}</span>
              <span class="usage-stat-chip">${c.escapeHTML(todayTokenText)}</span>
              ${todayReqText}
              <span>累计 ${c.escapeHTML(c.formatTokens(totalTokens))} Tokens / ${Number(k.total_requests || 0)} 次</span>
              <span>${c.escapeHTML(lastUsed)}</span>
            </div>
          </div>
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-sm js-edit-key-limits" data-id="${k.id}">限额</button>
            <button type="button" class="btn btn-danger-outline btn-sm js-del-key" data-id="${k.id}">删除</button>
          </div>
        </div>`;
    }).join("");

    container.querySelectorAll(".js-edit-key-limits").forEach((btn) => {
      btn.addEventListener("click", () => {
        const keyItem = keys.find((k) => String(k.id) === btn.dataset.id);
        if (keyItem) openKeyLimitsModal(keyItem);
      });
    });
    container.querySelectorAll(".js-del-key").forEach((btn) => {
      btn.addEventListener("click", () => {
        const keyItem = keys.find((k) => String(k.id) === btn.dataset.id);
        if (!keyItem) return;
        c.openConfirm({
          title: "删除 API Key",
          desc: `确定删除 API Key「${keyItem.name}」(${keyItem.key_prefix})？删除后，填了这个 Key 的客户端将立刻无法继续请求。`,
          okText: "确认删除",
          onConfirm: async () => {
            await c.apiRequest("DELETE", `/api/keys/${keyItem.id}`);
            c.showToast("API Key 已删除", "success");
            await loadChannelsAndKeys();
          },
        });
      });
    });
  }

  async function openCreateKeyModal() {
    const c = core();
    if (!c) return;
    if (channels.length === 0 && sharedChannels.length === 0) {
      c.showToast("请先在上方至少添加一个原 API", "error");
      return;
    }
    c.hideError("key-form-error");
    $("key-name").value = "";
    $("key-daily-token-limit").value = "0";
    $("key-daily-request-limit").value = "0";
    const opts = [
      ...channels.map((ch) => `<option value="${ch.id}">${c.escapeHTML(ch.name)} (${c.escapeHTML(ch.base_url)})</option>`),
      ...sharedChannels.map((ch) => `<option value="${ch.id}">[公共共享] ${c.escapeHTML(ch.name)}${ch.shared_daily_token_limit > 0 ? ` (日限 ${c.formatTokens(ch.shared_daily_token_limit)})` : ""}</option>`),
    ];
    $("key-channel-id").innerHTML = opts.join("");
    await window.ASGFilesAgentsPanel?.populateKeyAgentSelect();
    c.openModal("modal-create-key");
    $("key-name").focus();
  }

  async function handleCreateKeySubmit(e) {
    e.preventDefault();
    const c = core();
    if (!c) return;
    c.hideError("key-form-error");
    const name = $("key-name").value.trim();
    const channelID = Number($("key-channel-id").value);
    const agentID = ($("key-agent-id")?.value || "").trim();
    const payload = {
      name,
      channel_id: channelID,
      daily_token_limit: Math.max(0, Math.floor(Number($("key-daily-token-limit").value || 0))),
      daily_request_limit: Math.max(0, Math.floor(Number($("key-daily-request-limit").value || 0))),
    };
    if (agentID) payload.agent_id = agentID;
    const btn = $("btn-submit-key");
    btn.disabled = true;
    try {
      const data = await c.apiRequest("POST", "/api/keys", payload);
      c.closeAllModals();
      await loadChannelsAndKeys();
      $("reveal-base-url").textContent = c.getOpenAIBaseURL();
      $("reveal-plain-key").textContent = data.plain_key;
      $("reveal-channel-name").textContent = data.key?.channel_name || `#${channelID}`;
      c.openModal("modal-key-reveal");
    } catch (err) {
      c.showError("key-form-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function openKeyLimitsModal(keyItem) {
    const c = core();
    if (!c || !keyItem) return;
    mountKeyLimitsModal();
    c.hideError("key-limits-form-error");
    $("edit-key-limits-id").value = String(keyItem.id);
    $("edit-key-limits-desc").textContent = `Key「${keyItem.name}」(${keyItem.key_prefix}) · 今日已用 ${c.formatTokens(keyItem.today_tokens)} Tokens / ${Number(keyItem.today_requests || 0)} 次请求`;
    $("edit-key-daily-tokens").value = String(Number(keyItem.daily_token_limit || 0));
    $("edit-key-daily-requests").value = String(Number(keyItem.daily_request_limit || 0));
    c.openModal("modal-key-limits");
    $("edit-key-daily-tokens").focus();
  }

  async function handleKeyLimitsSubmit(e) {
    e.preventDefault();
    const c = core();
    if (!c) return;
    c.hideError("key-limits-form-error");

    const id = $("edit-key-limits-id").value.trim();
    const dailyTokenLimit = Number($("edit-key-daily-tokens").value || 0);
    const dailyRequestLimit = Number($("edit-key-daily-requests").value || 0);
    if (!Number.isFinite(dailyTokenLimit) || dailyTokenLimit < 0 || !Number.isFinite(dailyRequestLimit) || dailyRequestLimit < 0) {
      return c.showError("key-limits-form-error", "限额必须为大于等于 0 的整数");
    }

    const btn = $("btn-save-key-limits");
    btn.disabled = true;
    try {
      await c.apiRequest("PATCH", `/api/keys/${encodeURIComponent(id)}`, {
        daily_token_limit: Math.floor(dailyTokenLimit),
        daily_request_limit: Math.floor(dailyRequestLimit),
      });
      c.closeAllModals();
      c.showToast("API Key 每日限额已更新", "success");
      await loadChannelsAndKeys();
    } catch (err) {
      c.showError("key-limits-form-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function resetState() {
    channels = [];
    sharedChannels = [];
    keys = [];
    todayUsage = null;
    if ($("channels-container")) $("channels-container").innerHTML = "";
    if ($("keys-container")) $("keys-container").innerHTML = "";
    $("keys-today-usage")?.classList.add("hidden");
  }

  function bindEvents() {
    $("btn-new-channel")?.addEventListener("click", () => openChannelModal(null));
    $("channel-protocol")?.addEventListener("change", syncChannelProtocolUI);
    $("channel-is-shared")?.addEventListener("change", syncChannelSharedUI);
    $("form-channel")?.addEventListener("submit", handleChannelSubmit);
    $("btn-new-key")?.addEventListener("click", openCreateKeyModal);
    $("form-create-key")?.addEventListener("submit", handleCreateKeySubmit);
  }

  window.ASGChannelsKeysPanel = {
    load: loadChannelsAndKeys,
    reset: resetState,
  };

  bindEvents();
})();
