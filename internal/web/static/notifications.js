(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  let notifications = [];
  let editingOriginProvider = "";

  const PROVIDERS = {
    bark: {
      label: "Bark (iOS)",
      fields: [
        { key: "url", label: "Bark 推送地址", type: "url", required: true, placeholder: "https://api.day.app/你的Key", hint: "复制 Bark App 里的推送链接，仅支持公网 HTTPS 地址。" },
      ],
    },
    telegram: {
      label: "Telegram Bot",
      fields: [
        { key: "bot_token", label: "Bot Token", type: "password", required: true, placeholder: "123456:ABC-DEF..." },
        { key: "chat_id", label: "Chat ID", type: "text", required: true, placeholder: "例如：123456789 或 -100..." },
        { key: "api_base", label: "自定义 API 地址（选填）", type: "url", required: false, placeholder: "留空默认 https://api.telegram.org" },
      ],
    },
    feishu: {
      label: "飞书群机器人",
      fields: [
        { key: "url", label: "飞书 Webhook 地址", type: "url", required: true, placeholder: "https://open.feishu.cn/open-apis/bot/v2/hook/..." },
        { key: "secret", label: "签名密钥（选填）", type: "password", required: false, placeholder: "若群机器人开启了签名校验请填写" },
      ],
    },
    wecom: {
      label: "企业微信群机器人",
      fields: [
        { key: "url", label: "企微 Webhook 地址", type: "url", required: true, placeholder: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=..." },
      ],
    },
    discord: {
      label: "Discord Webhook",
      fields: [
        { key: "url", label: "Discord Webhook 地址", type: "url", required: true, placeholder: "https://discord.com/api/webhooks/..." },
      ],
    },
    webhook: {
      label: "通用 Webhook",
      fields: [
        { key: "url", label: "HTTPS 接收地址", type: "url", required: true, placeholder: "https://example.com/hooks/asg" },
        { key: "secret", label: "HMAC 签名密钥（选填）", type: "password", required: false, placeholder: "填写后将附带签名请求头" },
      ],
    },
  };

  function core() {
    return window.ASGConsole;
  }

  // 动态挂载推送渠道卡片及编辑弹窗，避免撑大 index.html。
  function mountDOM() {
    const root = $("notifications-panel-root");
    if (root && !$("notifications-container")) {
      root.innerHTML = `
        <div class="panel-card">
          <div class="panel-head">
            <div>
              <h2>任务结果主动推送 (Bark / Telegram / Webhook)</h2>
              <p class="panel-sub">配置推送渠道后，定时任务跑完或失败告警会第一时间推送到你的手机、聊天群或 Webhook（最多 10 个，敏感密钥加密保存）。</p>
            </div>
            <div class="panel-head-actions">
              <button type="button" id="btn-refresh-notifications" class="btn btn-secondary btn-sm">刷新</button>
              <button type="button" id="btn-new-notification" class="btn btn-primary btn-sm">添加推送渠道</button>
            </div>
          </div>
          <div id="notifications-container" class="list-body"></div>
        </div>`;
    }

    if (!$("modal-notification")) {
      const providerOptions = Object.entries(PROVIDERS)
        .map(([k, v]) => `<option value="${k}">${v.label}</option>`)
        .join("");
      const wrap = document.createElement("div");
      wrap.innerHTML = `
        <div id="modal-notification" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="modal-notify-title">
          <div class="modal-card modal-scrollable">
            <div class="modal-head">
              <h3 id="modal-notify-title">添加推送渠道</h3>
              <button type="button" class="icon-btn js-notify-close" aria-label="关闭">&times;</button>
            </div>
            <form id="form-notification" class="form-stack">
              <input type="hidden" id="notify-id" />
              <div class="field">
                <label for="notify-name">渠道名称</label>
                <input id="notify-name" type="text" maxlength="64" placeholder="例如：我的 iPhone Bark / 研发告警群" required />
              </div>
              <div class="field">
                <label for="notify-provider">推送平台</label>
                <select id="notify-provider">${providerOptions}</select>
              </div>
              <div id="notify-config-fields" class="form-stack"></div>
              <p id="notify-edit-hint" class="field-hint hidden">编辑时若保留当前推送平台，配置项全部留空将保持已加密保存的原配置不变。</p>
              <div class="notify-checks-row">
                <label class="checkbox-inline"><input type="checkbox" id="notify-enabled" checked /><span>启用渠道</span></label>
                <label class="checkbox-inline"><input type="checkbox" id="notify-on-success" checked /><span>完成后通知</span></label>
                <label class="checkbox-inline"><input type="checkbox" id="notify-on-failure" checked /><span>失败时告警</span></label>
              </div>
              <p id="notify-form-error" class="form-error hidden" role="alert"></p>
              <div class="modal-actions">
                <button type="button" class="btn btn-ghost js-notify-close">取消</button>
                <button type="submit" id="btn-save-notification" class="btn btn-primary">保存渠道</button>
              </div>
            </form>
          </div>
        </div>`;
      while (wrap.firstElementChild) {
        document.body.appendChild(wrap.firstElementChild);
      }

      document.querySelectorAll(".js-notify-close").forEach((btn) => {
        btn.addEventListener("click", () => core()?.closeAllModals());
      });
      $("modal-notification")?.addEventListener("click", (e) => {
        if (e.target === $("modal-notification")) core()?.closeAllModals();
      });
    }
  }

  function renderProviderFields(providerKey, isEdit) {
    const c = core();
    const box = $("notify-config-fields");
    if (!box || !c) return;
    const def = PROVIDERS[providerKey] || PROVIDERS.webhook;
    const mustRequire = !isEdit || providerKey !== editingOriginProvider;

    box.innerHTML = def.fields.map((f) => {
      const reqAttr = f.required && mustRequire ? "required" : "";
      const ph = !mustRequire && f.required ? "留空则保留原配置不变" : (f.placeholder || "");
      const hint = f.hint ? `<span class="field-hint">${c.escapeHTML(f.hint)}</span>` : "";
      return `
        <div class="field">
          <label for="notify-cfg-${c.escapeHTML(f.key)}">${c.escapeHTML(f.label)}</label>
          <input id="notify-cfg-${c.escapeHTML(f.key)}" class="mono js-notify-cfg-input" data-key="${c.escapeHTML(f.key)}" type="${c.escapeHTML(f.type || "text")}" autocomplete="off" spellcheck="false" placeholder="${c.escapeHTML(ph)}" ${reqAttr} />
          ${hint}
        </div>`;
    }).join("");
  }

  async function loadNotifications() {
    const c = core();
    if (!c) return;
    mountDOM();
    try {
      const data = await c.apiRequest("GET", "/api/notifications");
      notifications = data.notifications || [];
      renderNotifications();
    } catch (err) {
      c.showToast(err.message, "error");
    }
  }

  function renderNotifications() {
    const c = core();
    const container = $("notifications-container");
    if (!container || !c) return;

    if (notifications.length === 0) {
      container.innerHTML = `<div class="empty-state">还没有配置消息推送渠道。点右上角「添加推送渠道」，支持 Bark、Telegram Bot、飞书、企业微信、Discord 和通用 Webhook。</div>`;
      return;
    }

    container.innerHTML = notifications.map((item) => {
      const prov = PROVIDERS[item.provider]?.label || item.provider || "-";
      const statusBadge = item.enabled
        ? `<span class="badge badge-success"><span class="dot"></span>已启用</span>`
        : `<span class="badge badge-neutral"><span class="dot"></span>已停用</span>`;
      const triggers = [];
      if (item.on_success) triggers.push("完成后通知");
      if (item.on_failure) triggers.push("失败告警");
      const triggerText = triggers.length > 0 ? triggers.join(" / ") : "不自动触发";

      return `
        <div class="row-item">
          <div class="row-main">
            <div class="row-title-line">
              <span class="row-title">${c.escapeHTML(item.name)}</span>
              <span class="badge badge-info">${c.escapeHTML(prov)}</span>
              ${statusBadge}
            </div>
            <div class="row-meta">
              <span class="code-chip">${c.escapeHTML(item.masked_target || "已加密配置")}</span>
              <span>策略：${c.escapeHTML(triggerText)}</span>
              <span>更新于 ${c.escapeHTML(c.formatTime(item.updated_at))}</span>
            </div>
          </div>
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-sm js-notify-test" data-id="${item.id}">测试推送</button>
            <button type="button" class="btn btn-secondary btn-sm js-notify-edit" data-id="${item.id}">编辑</button>
            <button type="button" class="btn btn-danger-outline btn-sm js-notify-del" data-id="${item.id}">删除</button>
          </div>
        </div>`;
    }).join("");

    container.querySelectorAll(".js-notify-test").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const item = notifications.find((n) => String(n.id) === btn.dataset.id);
        if (!item) return;
        btn.disabled = true;
        const orig = btn.textContent;
        btn.textContent = "发送中...";
        try {
          await c.apiRequest("POST", `/api/notifications/${item.id}/test`, {});
          c.showToast(`已向「${item.name}」发送测试消息，请查收`, "success");
        } catch (err) {
          c.showToast(err.message, "error");
        } finally {
          btn.disabled = false;
          btn.textContent = orig;
        }
      });
    });

    container.querySelectorAll(".js-notify-edit").forEach((btn) => {
      btn.addEventListener("click", () => {
        const item = notifications.find((n) => String(n.id) === btn.dataset.id);
        if (item) openNotificationModal(item);
      });
    });

    container.querySelectorAll(".js-notify-del").forEach((btn) => {
      btn.addEventListener("click", () => {
        const item = notifications.find((n) => String(n.id) === btn.dataset.id);
        if (!item) return;
        c.openConfirm({
          title: "删除推送渠道",
          desc: `确定删除推送渠道「${item.name}」？删除后定时任务将不再向该目标发送通知。`,
          okText: "确认删除",
          onConfirm: async () => {
            await c.apiRequest("DELETE", `/api/notifications/${item.id}`);
            c.showToast(`已删除推送渠道「${item.name}」`, "success");
            await loadNotifications();
          },
        });
      });
    });
  }

  function openNotificationModal(existing) {
    const c = core();
    if (!c) return;
    mountDOM();
    c.hideError("notify-form-error");

    const isEdit = Boolean(existing);
    editingOriginProvider = isEdit ? (existing.provider || "bark") : "";
    const provider = isEdit ? (existing.provider || "bark") : "bark";

    $("modal-notify-title").textContent = isEdit ? "编辑推送渠道" : "添加推送渠道";
    $("btn-save-notification").textContent = isEdit ? "保存修改" : "保存渠道";
    $("notify-id").value = isEdit ? String(existing.id) : "";
    $("notify-name").value = isEdit ? (existing.name || "") : "";
    $("notify-provider").value = provider;
    $("notify-enabled").checked = isEdit ? Boolean(existing.enabled) : true;
    $("notify-on-success").checked = isEdit ? Boolean(existing.on_success) : true;
    $("notify-on-failure").checked = isEdit ? Boolean(existing.on_failure) : true;
    $("notify-edit-hint").classList.toggle("hidden", !isEdit);

    renderProviderFields(provider, isEdit);
    c.openModal("modal-notification");
    $("notify-name").focus();
  }

  async function handleNotificationSubmit(e) {
    e.preventDefault();
    const c = core();
    if (!c) return;
    c.hideError("notify-form-error");

    const id = $("notify-id").value.trim();
    const isEdit = Boolean(id);
    const name = $("notify-name").value.trim();
    const provider = $("notify-provider").value;
    if (!name) return c.showError("notify-form-error", "请填写推送渠道名称");

    const configObj = {};
    let hasAnyCfg = false;
    $("notify-config-fields").querySelectorAll(".js-notify-cfg-input").forEach((input) => {
      const val = input.value.trim();
      if (val !== "") {
        configObj[input.dataset.key] = val;
        hasAnyCfg = true;
      }
    });

    if (!isEdit && !hasAnyCfg) {
      return c.showError("notify-form-error", "请填写完整的推送配置");
    }
    if (isEdit && provider !== editingOriginProvider && !hasAnyCfg) {
      return c.showError("notify-form-error", "切换推送平台时请重新填写推送配置");
    }

    const payload = {
      name,
      provider,
      enabled: $("notify-enabled").checked,
      on_success: $("notify-on-success").checked,
      on_failure: $("notify-on-failure").checked,
    };
    if (hasAnyCfg) payload.config = configObj;

    const btn = $("btn-save-notification");
    btn.disabled = true;
    try {
      if (isEdit) {
        await c.apiRequest("PUT", `/api/notifications/${encodeURIComponent(id)}`, payload);
        c.showToast("推送渠道已更新", "success");
      } else {
        await c.apiRequest("POST", "/api/notifications", payload);
        c.showToast("推送渠道已添加", "success");
      }
      c.closeAllModals();
      await loadNotifications();
    } catch (err) {
      c.showError("notify-form-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function resetState() {
    notifications = [];
    editingOriginProvider = "";
    const el = $("notifications-container");
    if (el) el.innerHTML = "";
  }

  function bindEvents() {
    mountDOM();
    $("btn-refresh-notifications")?.addEventListener("click", loadNotifications);
    $("btn-new-notification")?.addEventListener("click", () => openNotificationModal(null));
    $("notify-provider")?.addEventListener("change", () => {
      const isEdit = Boolean($("notify-id")?.value.trim());
      renderProviderFields($("notify-provider").value, isEdit);
    });
    $("form-notification")?.addEventListener("submit", handleNotificationSubmit);
  }

  window.ASGNotificationsPanel = {
    load: loadNotifications,
    reset: resetState,
  };

  bindEvents();
})();
