(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  let invites = [];
  let users = [];

  function core() {
    return window.ASGConsole;
  }

  function getInviteStatus(inv) {
    const used = Number(inv.used_count || 0);
    const max = Number(inv.max_uses || 1);
    if (used >= max) {
      return { label: `已用完 ${used}/${max}`, cls: "badge-neutral", available: false };
    }
    if (inv.expires_at) {
      const exp = new Date(inv.expires_at);
      if (!Number.isNaN(exp.getTime()) && exp.getTime() <= Date.now()) {
        return { label: "已过期", cls: "badge-danger", available: false };
      }
    }
    return { label: `可用 ${used}/${max}`, cls: "badge-success", available: true };
  }

  async function loadInvites() {
    const c = core();
    if (!c) return;
    try {
      const data = await c.apiRequest("GET", "/api/admin/invites");
      invites = data.invites || [];
      renderInvites();
    } catch (err) {
      c.showToast(err.message, "error");
    }
  }

  function renderInvites() {
    const c = core();
    const container = $("admin-invites-container");
    if (!container || !c) return;

    const availableCount = invites.filter((inv) => getInviteStatus(inv).available).length;
    $("admin-invites-summary").textContent = invites.length > 0
      ? `共 ${invites.length} 个激活码，当前可用 ${availableCount} 个。`
      : "生成注册激活码并设置最多同时运行的沙箱数，朋友凭码注册后可直接开始使用。";

    if (invites.length === 0) {
      container.innerHTML = `<div class="empty-state">还没有激活码。点击右上角「生成激活码」发给要邀请的朋友。</div>`;
      return;
    }

    container.innerHTML = invites.map((inv) => {
      const st = getInviteStatus(inv);
      const expText = inv.expires_at ? `有效期至 ${c.formatDateTime(inv.expires_at)}` : "永不过期";
      const noteHTML = inv.note
        ? `<span>${c.escapeHTML(inv.note)}</span>`
        : `<span class="muted">无备注</span>`;
      return `
        <div class="row-item">
          <div class="row-main">
            <div class="row-title-line">
              <span class="code-chip invite-code-chip">${c.escapeHTML(inv.code)}</span>
              <span class="badge ${st.cls}"><span class="dot"></span>${c.escapeHTML(st.label)}</span>
              <span class="badge badge-info">最多同时运行 ${Number(inv.max_concurrent_sandboxes || 0)} 个沙箱</span>
            </div>
            <div class="row-meta">
              ${noteHTML}
              <span>${c.escapeHTML(expText)}</span>
              <span>创建于 ${c.escapeHTML(c.formatTime(inv.created_at))}</span>
            </div>
          </div>
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-sm js-copy-invite" data-code="${c.escapeHTML(inv.code)}">复制激活码</button>
            <button type="button" class="btn btn-secondary btn-sm js-copy-invite-link" data-code="${c.escapeHTML(inv.code)}">复制带码注册链接</button>
            <button type="button" class="btn btn-danger-outline btn-sm js-del-invite" data-id="${inv.id}">删除</button>
          </div>
        </div>`;
    }).join("");

    container.querySelectorAll(".js-copy-invite").forEach((btn) => {
      btn.addEventListener("click", () => {
        c.copyText(btn.dataset.code, "已复制激活码");
      });
    });

    container.querySelectorAll(".js-copy-invite-link").forEach((btn) => {
      btn.addEventListener("click", () => {
        const code = btn.dataset.code;
        const link = `${window.location.origin}/?invite=${encodeURIComponent(code)}`;
        c.copyText(link, "已复制带激活码的注册链接");
      });
    });

    container.querySelectorAll(".js-del-invite").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = invites.find((item) => String(item.id) === btn.dataset.id);
        if (!target) return;
        c.openConfirm({
          title: "删除激活码",
          desc: `确定删除激活码「${target.code}」？删除后该激活码将立即失效，已通过它注册的账号不受影响。`,
          okText: "确认删除",
          onConfirm: async () => {
            await c.apiRequest("DELETE", `/api/admin/invites/${target.id}`);
            c.showToast("激活码已删除", "success");
            await loadInvites();
          },
        });
      });
    });
  }

  function openCreateInviteModal() {
    const c = core();
    if (!c) return;
    c.hideError("invite-form-error");
    $("invite-note").value = "";
    $("invite-max-uses").value = "1";
    $("invite-quota").value = "3";
    $("invite-expires").value = "168";
    c.openModal("modal-create-invite");
    $("invite-note").focus();
  }

  async function handleCreateInviteSubmit(e) {
    e.preventDefault();
    const c = core();
    if (!c) return;
    c.hideError("invite-form-error");

    const note = $("invite-note").value.trim();
    const maxUses = Number($("invite-max-uses").value);
    const quota = Number($("invite-quota").value);
    const expiresInHours = Number($("invite-expires").value);

    if (!Number.isInteger(maxUses) || maxUses < 1 || maxUses > 1000) {
      c.showError("invite-form-error", "可用次数需为 1 到 1000 之间的整数");
      return;
    }
    if (!Number.isInteger(quota) || quota < 1 || quota > 32) {
      c.showError("invite-form-error", "最多同时运行沙箱数需为 1 到 32 之间的整数");
      return;
    }

    const btn = $("btn-submit-invite");
    btn.disabled = true;
    try {
      const data = await c.apiRequest("POST", "/api/admin/invites", {
        note,
        max_uses: maxUses,
        max_concurrent_sandboxes: quota,
        expires_in_hours: expiresInHours,
      });
      c.closeAllModals();
      c.showToast(`激活码 ${data.invite?.code || ""} 已生成`, "success");
      await loadInvites();
    } catch (err) {
      c.showError("invite-form-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  const USER_STATUS_MAP = {
    active: { label: "正常", cls: "badge-success" },
    disabled: { label: "已禁用", cls: "badge-danger" },
  };

  async function loadUsers() {
    const c = core();
    if (!c) return;
    try {
      const data = await c.apiRequest("GET", "/api/admin/users");
      users = data.users || [];
      renderUsers();
    } catch (err) {
      c.showToast(err.message, "error");
    }
  }

  function renderUsers() {
    const c = core();
    const container = $("admin-users-container");
    if (!container || !c) return;

    const activeCount = users.filter((u) => u.status === "active").length;
    $("admin-summary").textContent = `共有 ${users.length} 个已注册账号，其中 ${activeCount} 个正常启用。`;

    if (users.length === 0) {
      container.innerHTML = `<div class="empty-state">暂无已注册用户。</div>`;
      return;
    }

    const me = c.getCurrentUser();
    container.innerHTML = users.map((u) => {
      const st = USER_STATUS_MAP[u.status] || { label: u.status, cls: "badge-neutral" };
      const roleTag = u.role === "admin"
        ? `<span class="badge badge-info">管理员</span>`
        : `<span class="badge badge-neutral">成员</span>`;
      const twoFATag = u.two_factor_enabled
        ? `<span class="badge badge-accent">已开启 2FA</span>`
        : "";
      const isSelf = me && u.id === me.id;
      const sourceHTML = u.role === "admin" && !u.invite_code
        ? `<span>来源：初始创建</span>`
        : (u.invite_code
          ? `<span>来源：<span class="code-chip">${c.escapeHTML(u.invite_code)}</span></span>`
          : `<span>来源：-</span>`);

      const resetPwdBtn = isSelf
        ? ""
        : `<button type="button" class="btn btn-secondary btn-sm js-reset-user-pwd" data-id="${u.id}">重置密码</button>`;
      const reset2FABtn = !isSelf && u.two_factor_enabled
        ? `<button type="button" class="btn btn-secondary btn-sm js-reset-user-2fa" data-id="${u.id}">重置 2FA</button>`
        : "";
      let statusBtn = "";
      if (u.status === "active") {
        statusBtn = isSelf
          ? `<button type="button" class="btn btn-ghost btn-sm" disabled title="不能禁用当前管理员账号">当前账号</button>`
          : `<button type="button" class="btn btn-danger-outline btn-sm js-user-status" data-id="${u.id}" data-status="disabled">禁用</button>`;
      } else {
        statusBtn = `<button type="button" class="btn btn-secondary btn-sm js-user-status" data-id="${u.id}" data-status="active">启用</button>`;
      }

      return `
        <div class="row-item">
          <div class="row-main">
            <div class="row-title-line">
              <span class="row-title mono">${c.escapeHTML(u.username)}</span>
              ${roleTag}
              ${twoFATag}
              <span class="badge ${st.cls}"><span class="dot"></span>${c.escapeHTML(st.label)}</span>
            </div>
            <div class="row-meta">
              <span>ID #${u.id}</span>
              ${sourceHTML}
              <span>注册于 ${c.escapeHTML(c.formatTime(u.created_at))}</span>
            </div>
          </div>
          <div class="row-actions">
            <label class="quota-inline">
              <span>最多同时运行沙箱数</span>
              <input type="number" min="1" max="100" value="${u.max_concurrent_sandboxes}" class="quota-input js-quota-val" data-id="${u.id}" />
            </label>
            <button type="button" class="btn btn-secondary btn-sm js-save-quota" data-id="${u.id}">保存</button>
            ${resetPwdBtn}
            ${reset2FABtn}
            ${statusBtn}
          </div>
        </div>`;
    }).join("");

    container.querySelectorAll(".js-save-quota").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = Number(btn.dataset.id);
        const quota = Number(container.querySelector(`.js-quota-val[data-id="${id}"]`)?.value);
        if (!Number.isInteger(quota) || quota < 1 || quota > 100) {
          c.showToast("最多同时运行沙箱数需为 1 到 100 之间的整数", "error");
          return;
        }
        btn.disabled = true;
        try {
          const data = await c.apiRequest("PATCH", `/api/admin/users/${id}`, { max_concurrent_sandboxes: quota });
          if (data.user) c.updateCurrentUser(data.user);
          c.showToast("已更新最多同时运行沙箱数", "success");
          await loadUsers();
        } catch (err) {
          c.showToast(err.message, "error");
        } finally {
          btn.disabled = false;
        }
      });
    });

    container.querySelectorAll(".js-reset-user-pwd").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = Number(btn.dataset.id);
        const target = users.find((u) => u.id === id);
        if (!target) return;
        c.hideError("reset-pwd-form-error");
        $("reset-pwd-user-id").value = String(target.id);
        $("reset-pwd-desc").textContent = `正在为账号「${target.username}」设置新密码。保存后，对方当前已登录的网页会话将立即退出。`;
        $("reset-pwd-new").value = "";
        c.openModal("modal-admin-reset-pwd");
        $("reset-pwd-new").focus();
      });
    });

    container.querySelectorAll(".js-reset-user-2fa").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = Number(btn.dataset.id);
        const target = users.find((u) => u.id === id);
        if (!target) return;
        c.openConfirm({
          title: "重置双因素认证 (2FA)",
          desc: `确定重置账号「${target.username}」的双因素认证？该账号绑定的 TOTP、Passkey 与恢复码将被清空并关闭 2FA，方便丢失设备的成员重新登录。`,
          okText: "确认重置",
          onConfirm: async () => {
            await c.apiRequest("POST", `/api/admin/users/${target.id}/reset-2fa`, {});
            c.showToast(`已重置账号 ${target.username} 的双因素认证`, "success");
            await loadUsers();
          },
        });
      });
    });

    container.querySelectorAll(".js-user-status").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = Number(btn.dataset.id);
        const nextStatus = btn.dataset.status;
        const target = users.find((u) => u.id === id);
        if (!target) return;
        const doUpdate = async () => {
          await c.apiRequest("PATCH", `/api/admin/users/${id}`, { status: nextStatus });
          c.showToast(nextStatus === "active" ? `已启用账号 ${target.username}` : `已禁用账号 ${target.username}`, "success");
          await loadUsers();
        };
        if (nextStatus === "disabled") {
          c.openConfirm({
            title: "禁用账号",
            desc: `确定禁用账号「${target.username}」？禁用后对方会立即退出登录，名下的 API Key 也会停止生效。`,
            okText: "确认禁用",
            onConfirm: doUpdate,
          });
        } else {
          btn.disabled = true;
          doUpdate().catch((err) => c.showToast(err.message, "error")).finally(() => { btn.disabled = false; });
        }
      });
    });
  }

  function loadAll() {
    loadInvites();
    loadUsers();
  }

  function resetState() {
    invites = [];
    users = [];
    const invEl = $("admin-invites-container");
    if (invEl) invEl.innerHTML = "";
    const usrEl = $("admin-users-container");
    if (usrEl) usrEl.innerHTML = "";
  }

  async function handleAdminResetPwdSubmit(e) {
    e.preventDefault();
    const c = core();
    if (!c) return;
    c.hideError("reset-pwd-form-error");

    const userID = Number($("reset-pwd-user-id").value);
    const newPassword = $("reset-pwd-new").value;
    if (!userID) return;
    if (newPassword.length < 8) {
      c.showError("reset-pwd-form-error", "新密码长度至少需要 8 位");
      return;
    }

    const target = users.find((u) => u.id === userID);
    const btn = $("btn-submit-reset-pwd");
    btn.disabled = true;
    try {
      await c.apiRequest("POST", `/api/admin/users/${userID}/password`, { new_password: newPassword });
      $("reset-pwd-new").value = "";
      c.closeAllModals();
      c.showToast(`已重置账号 ${target?.username || `#${userID}`} 的登录密码`, "success");
    } catch (err) {
      c.showError("reset-pwd-form-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function bindAdminEvents() {
    const refreshInvites = $("btn-refresh-invites");
    if (refreshInvites) refreshInvites.addEventListener("click", loadInvites);

    const newInvite = $("btn-new-invite");
    if (newInvite) newInvite.addEventListener("click", openCreateInviteModal);

    const inviteForm = $("form-create-invite");
    if (inviteForm) inviteForm.addEventListener("submit", handleCreateInviteSubmit);

    const resetPwdForm = $("form-admin-reset-pwd");
    if (resetPwdForm) resetPwdForm.addEventListener("submit", handleAdminResetPwdSubmit);

    const refreshUsers = $("btn-refresh-users");
    if (refreshUsers) refreshUsers.addEventListener("click", loadUsers);
  }

  window.ASGAdminPanel = {
    load: loadAll,
    reset: resetState,
  };

  bindAdminEvents();
})();
