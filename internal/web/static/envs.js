(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  // 与后端 envutil 保持一致的保留变量名集合，仅用于前端即时反馈，最终校验由服务端强制执行。
  const RESERVED_ENV_KEYS = new Set([
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY",
    "PATH", "HOME", "USER", "LOGNAME", "UID", "EUID", "GID", "PWD",
    "SHELL", "IFS", "ENV", "BASH_ENV", "PROMPT_COMMAND", "SHELLOPTS",
    "BASHOPTS", "PS4", "CDPATH", "GLOBIGNORE",
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_DEBUG", "LD_DEBUG_OUTPUT",
    "LD_PROFILE", "LD_ORIGIN_PATH", "LD_USE_LOAD_BIAS", "LD_DYNAMIC_WEAK",
    "GCONV_PATH", "GETCONF_DIR", "HOSTALIASES", "LOCALDOMAIN", "LOCPATH",
    "MALLOC_TRACE", "NIS_PATH", "NLSPATH", "RESOLV_HOST_CONF", "RES_OPTIONS",
    "TMPDIR", "TZDIR", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
  ]);

  let envs = [];
  let isEditMode = false;

  function core() {
    return window.ASGConsole;
  }

  function validateKeyClient(rawKey) {
    const key = rawKey.trim();
    if (!key) {
      return { ok: false, empty: true, msg: "须以字母或下划线开头，仅允许字母、数字与下划线（如 GITHUB_TOKEN）。" };
    }
    if (key.length > 128) {
      return { ok: false, msg: "变量名长度不能超过 128 个字符。" };
    }
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      return { ok: false, msg: "不符合 POSIX 变量名规范：须以字母或下划线开头，仅含字母、数字与下划线。" };
    }
    const upper = key.toUpperCase();
    if (
      RESERVED_ENV_KEYS.has(upper) ||
      upper.startsWith("LD_") ||
      upper.startsWith("DYLD_") ||
      upper.startsWith("BASH_FUNC_")
    ) {
      return { ok: false, msg: `${key} 属于受保护的系统或网络代理变量，禁止覆盖。` };
    }
    return { ok: true, msg: "变量名符合 POSIX 规范。" };
  }

  function updateKeyHint() {
    const hint = $("env-key-hint");
    if (!hint) return;
    if (isEditMode) {
      hint.textContent = "正在更新已有变量的加密值与备注说明，提交后将覆盖原值。";
      hint.className = "field-hint";
      return;
    }
    const res = validateKeyClient($("env-key").value);
    hint.textContent = res.msg;
    if (res.empty) {
      hint.className = "field-hint";
    } else if (res.ok) {
      hint.className = "field-hint field-hint-ok";
    } else {
      hint.className = "field-hint field-hint-warn";
    }
  }

  function setValueVisible(visible) {
    const input = $("env-value");
    const btn = $("btn-toggle-env-value");
    if (!input || !btn) return;
    input.type = visible ? "text" : "password";
    btn.textContent = visible ? "隐藏" : "显示";
    btn.setAttribute("aria-pressed", String(visible));
  }

  async function loadEnvs() {
    const c = core();
    if (!c) return;
    try {
      const data = await c.apiRequest("GET", "/api/sandbox-envs");
      envs = data.envs || [];
      renderEnvs();
    } catch (err) {
      c.showToast(err.message, "error");
    }
  }

  function renderEnvs() {
    const c = core();
    const container = $("sandbox-envs-container");
    if (!container || !c) return;

    const countEl = $("sandbox-env-count");
    if (countEl) {
      countEl.textContent = `${envs.length} / 64`;
    }

    if (envs.length === 0) {
      container.innerHTML = `<div class="empty-state">还没有添加环境变量。点击右上角「添加变量」，可以预先存好令牌或配置供 AI 跑脚本时使用。</div>`;
      return;
    }

    container.innerHTML = envs.map((item) => {
      const descHTML = item.description
        ? `<span class="env-desc">${c.escapeHTML(item.description)}</span>`
        : `<span class="muted">无备注</span>`;
      return `
        <div class="row-item">
          <div class="row-main">
            <div class="row-title-line">
              <span class="code-chip env-key-chip">${c.escapeHTML(item.key)}</span>
              <span class="code-chip env-mask-chip" title="服务端已加密保存，仅展示脱敏掩码">${c.escapeHTML(item.masked_value)}</span>
            </div>
            <div class="row-meta">
              ${descHTML}
              <span title="${c.escapeHTML(item.updated_at || "")}">更新于 ${c.escapeHTML(c.formatTime(item.updated_at))}</span>
            </div>
          </div>
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-sm js-edit-env" data-id="${item.id}">更新值</button>
            <button type="button" class="btn btn-danger-outline btn-sm js-del-env" data-id="${item.id}">删除</button>
          </div>
        </div>`;
    }).join("");

    container.querySelectorAll(".js-edit-env").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = envs.find((item) => String(item.id) === btn.dataset.id);
        if (target) openEnvModal(target);
      });
    });

    container.querySelectorAll(".js-del-env").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = envs.find((item) => String(item.id) === btn.dataset.id);
        if (!target) return;
        c.openConfirm({
          title: "删除环境变量",
          desc: `确定删除环境变量「${target.key}」？删除后，之后在沙箱里跑代码时将不再自动带上它。`,
          okText: "确认删除",
          onConfirm: async () => {
            await c.apiRequest("DELETE", `/api/sandbox-envs/${target.id}`);
            c.showToast(`环境变量 ${target.key} 已删除`, "success");
            await loadEnvs();
          },
        });
      });
    });
  }

  function openEnvModal(existing) {
    const c = core();
    if (!c) return;
    c.hideError("env-form-error");
    isEditMode = Boolean(existing);

    $("modal-env-title").textContent = isEditMode ? "更新环境变量" : "添加环境变量";
    $("btn-save-env").textContent = isEditMode ? "保存更新" : "保存变量";

    const keyInput = $("env-key");
    keyInput.value = isEditMode ? existing.key : "";
    keyInput.readOnly = isEditMode;

    $("env-value").value = "";
    $("env-value").placeholder = isEditMode ? "输入新的变量值以覆盖原值" : "输入令牌或配置值";
    setValueVisible(false);

    $("env-description").value = isEditMode ? (existing.description || "") : "";
    updateKeyHint();

    c.openModal("modal-sandbox-env");
    if (isEditMode) {
      $("env-value").focus();
    } else {
      keyInput.focus();
    }
  }

  async function handleEnvSubmit(e) {
    e.preventDefault();
    const c = core();
    if (!c) return;
    c.hideError("env-form-error");

    const key = $("env-key").value.trim();
    const value = $("env-value").value;
    const description = $("env-description").value.trim();

    const check = validateKeyClient(key);
    if (!check.ok) {
      c.showError("env-form-error", check.msg);
      return;
    }

    const btn = $("btn-save-env");
    btn.disabled = true;
    try {
      await c.apiRequest("POST", "/api/sandbox-envs", { key, value, description });
      setValueVisible(false);
      $("env-value").value = "";
      c.closeAllModals();
      c.showToast(isEditMode ? `环境变量 ${key} 已更新` : `环境变量 ${key} 已保存`, "success");
      await loadEnvs();
    } catch (err) {
      c.showError("env-form-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function resetState() {
    envs = [];
    setValueVisible(false);
    const container = $("sandbox-envs-container");
    if (container) container.innerHTML = "";
  }

  function bindEnvEvents() {
    const newBtn = $("btn-new-env");
    if (newBtn) newBtn.addEventListener("click", () => openEnvModal(null));

    const form = $("form-sandbox-env");
    if (form) form.addEventListener("submit", handleEnvSubmit);

    const keyInput = $("env-key");
    if (keyInput) keyInput.addEventListener("input", updateKeyHint);

    const toggleBtn = $("btn-toggle-env-value");
    if (toggleBtn) {
      toggleBtn.addEventListener("click", () => {
        const isHidden = $("env-value").type === "password";
        setValueVisible(isHidden);
      });
    }

    // 任意关闭模态框触发时确保敏感输入框恢复密文态，避免残留可见明文。
    document.querySelectorAll("#modal-sandbox-env .js-close-modal").forEach((btn) => {
      btn.addEventListener("click", () => setValueVisible(false));
    });
  }

  window.ASGEnvPanel = {
    load: loadEnvs,
    reset: resetState,
  };

  bindEnvEvents();
})();
