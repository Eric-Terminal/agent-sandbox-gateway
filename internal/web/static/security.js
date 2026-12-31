(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const core = () => window.ASGConsole;

  // 2FA 登录暂存态与账号安全中心状态（关闭弹窗或登出时自动清空敏感临时态）
  let twoFAState = null; // { token, username, methods, activeMethod }
  const secState = {
    loading: false,
    data: null,
    currentPassword: "",
    showPassword: false,
    freshRecoveryCodes: [],
    totpSetup: null,
    showAddPasskey: false,
    renamingPasskeyId: null,
    inlineConfirm: null,
  };

  // ===== WebAuthn 编解码与环境检测 =====
  function base64URLToBytes(b64url) {
    const str = String(b64url || "").replace(/-/g, "+").replace(/_/g, "/");
    const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
    const bin = window.atob(str + pad);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  function bytesToBase64URL(buf) {
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return window.btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function getWebAuthnAvailability() {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      return { supported: false, reason: "当前浏览器不支持 Passkey（WebAuthn），请使用较新版本的 Chrome、Safari、Edge 或 Firefox。" };
    }
    const host = window.location.hostname;
    if (host && (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":") || host.startsWith("["))) {
      return { supported: false, reason: `当前正通过纯 IP (${host}) 访问，浏览器安全策略禁止在纯 IP 下使用 Passkey。请改用域名或 localhost 访问。` };
    }
    if (!window.isSecureContext) {
      return { supported: false, reason: "Passkey 需要在 HTTPS 或 localhost 安全上下文下使用，当前页面地址不支持。" };
    }
    return { supported: true, reason: "" };
  }

  function translateWebAuthnError(err) {
    if (!err) return "Passkey 验证失败，请重试";
    const map = {
      NotAllowedError: "已取消 Passkey 验证或操作超时",
      InvalidStateError: "该设备上的 Passkey 已经绑定过当前账号，无需重复添加",
      NotSupportedError: "当前设备或浏览器不支持此认证方式，请检查是否已开启屏幕锁或生物识别",
      SecurityError: "安全域名校验未通过，请通过正确的 HTTPS 域名或 localhost 访问",
      AbortError: "Passkey 操作已中止",
    };
    return map[err.name] || err.message || "Passkey 操作失败，请重试";
  }

  function prepareWebAuthnOptions(pk, isCreate) {
    const mapIds = (list) => (Array.isArray(list) ? list.map((item) => ({ ...item, id: base64URLToBytes(item.id) })) : undefined);
    const out = { ...pk, challenge: base64URLToBytes(pk.challenge) };
    if (isCreate) {
      out.user = { ...pk.user, id: base64URLToBytes(pk.user.id) };
      const excl = mapIds(pk.excludeCredentials);
      if (excl) out.excludeCredentials = excl;
    } else {
      const allow = mapIds(pk.allowCredentials);
      if (allow) out.allowCredentials = allow;
    }
    return out;
  }

  function serializeCredential(cred, isCreate) {
    const r = cred.response;
    const response = isCreate
      ? {
        clientDataJSON: bytesToBase64URL(r.clientDataJSON),
        attestationObject: bytesToBase64URL(r.attestationObject),
        transports: typeof r.getTransports === "function" ? r.getTransports() : [],
      }
      : {
        clientDataJSON: bytesToBase64URL(r.clientDataJSON),
        authenticatorData: bytesToBase64URL(r.authenticatorData),
        signature: bytesToBase64URL(r.signature),
        userHandle: r.userHandle ? bytesToBase64URL(r.userHandle) : "",
      };
    return { id: cred.id, rawId: bytesToBase64URL(cred.rawId), type: cred.type, response };
  }

  function suggestDeviceName() {
    const ua = navigator.userAgent || "";
    const rules = [[/Macintosh|Mac OS X/i, "MacBook Touch ID"], [/iPhone/i, "iPhone 面容/触控 ID"], [/iPad/i, "iPad 通行密钥"], [/Windows/i, "Windows Hello"], [/Android/i, "Android 通行密钥"]];
    return rules.find(([re]) => re.test(ua))?.[1] || "我的通行密钥";
  }

  // ===== 登录页 Passkey 免密登录与 2FA 两步验证 =====
  function refreshPasskeyLoginUI() {
    const btn = $("btn-passkey-login");
    const hint = $("auth-passkey-hint");
    if (!btn || !hint) return;
    const avail = getWebAuthnAvailability();
    btn.disabled = !avail.supported;
    hint.textContent = avail.supported ? "可留空用户名一键生物识别登录，或填写用户名定向验证。" : avail.reason;
    hint.classList.toggle("field-hint-warn", !avail.supported);
  }

  function syncAuthMode({ needsSetup, authMode }) {
    const pkSec = $("auth-passkey-section");
    if (!pkSec) return;
    const showPasskey = !twoFAState && !needsSetup && authMode === "login";
    pkSec.classList.toggle("hidden", !showPasskey);
    if (showPasskey) refreshPasskeyLoginUI();
  }

  function resetAuthUI() {
    twoFAState = null;
    const box = $("auth-2fa-box");
    if (box) { box.classList.add("hidden"); box.innerHTML = ""; }
    $("auth-form")?.classList.remove("hidden");
  }

  async function runPasskeyLogin({ username, twoFactorToken, btn, errorId, successMsg, onFinally }) {
    const c = core();
    if (!c || !btn) return;
    c.hideError(errorId);
    const avail = getWebAuthnAvailability();
    if (!avail.supported) return c.showError(errorId, avail.reason);

    const origText = btn.textContent;
    btn.disabled = true;
    btn.textContent = "正在唤起 Passkey...";
    try {
      const beginBody = twoFactorToken ? { two_factor_token: twoFactorToken } : { username: username || "" };
      const begin = await c.apiRequest("POST", "/api/auth/passkey/login/begin", beginBody);
      const cred = await navigator.credentials.get({ publicKey: prepareWebAuthnOptions(begin.publicKey, false) });
      if (!cred) throw new Error("未获取到 Passkey 凭证");
      const finish = await c.apiRequest("POST", "/api/auth/passkey/login/finish", {
        ceremony_id: begin.ceremony_id,
        two_factor_token: twoFactorToken || "",
        credential: serializeCredential(cred, false),
      });
      c.completeLogin(finish.user, finish.public_base_url);
      c.showToast(successMsg, "success");
    } catch (err) {
      c.showError(errorId, translateWebAuthnError(err));
    } finally {
      if (btn.isConnected) { btn.disabled = false; btn.textContent = origText; }
      onFinally?.();
    }
  }

  function enter2FA(data) {
    const methods = Array.isArray(data.methods) ? data.methods : [];
    const activeMethod = methods.includes("totp") ? "totp" : (methods.includes("recovery_code") ? "recovery_code" : "");
    twoFAState = {
      token: data.two_factor_token || "",
      username: data.username || ($("auth-username")?.value || "").trim(),
      methods,
      activeMethod,
    };
    ["auth-setup-header", "auth-segmented", "auth-form", "auth-passkey-section"].forEach((id) => $(id)?.classList.add("hidden"));
    $("auth-2fa-box")?.classList.remove("hidden");
    render2FABox();
  }

  function exit2FA() {
    resetAuthUI();
    $("auth-segmented")?.classList.remove("hidden");
    $("auth-passkey-section")?.classList.remove("hidden");
    refreshPasskeyLoginUI();
    $("auth-password")?.focus();
  }

  function render2FABox() {
    const c = core();
    const box = $("auth-2fa-box");
    if (!box || !c || !twoFAState) return;
    const { username, methods, activeMethod } = twoFAState;
    const hasPasskey = methods.includes("passkey");
    const hasTotp = methods.includes("totp");
    const hasRecovery = methods.includes("recovery_code");
    const avail = getWebAuthnAvailability();
    const isRec = activeMethod === "recovery_code";

    const passkeyHTML = hasPasskey ? `<div class="form-stack">
      <button type="button" id="btn-2fa-passkey" class="btn btn-primary btn-block" ${avail.supported ? "" : "disabled"}>使用 Passkey 通行密钥验证</button>
      ${avail.supported ? "" : `<p class="field-hint field-hint-warn">${c.escapeHTML(avail.reason)}</p>`}
    </div>` : "";
    const dividerHTML = hasPasskey && (hasTotp || hasRecovery) ? `<div class="auth-divider"><span>或使用验证码</span></div>` : "";
    const tabsHTML = hasTotp && hasRecovery ? `<div class="segmented twofa-tabs" role="tablist" aria-label="两步验证方式">
      <button type="button" class="segmented-btn js-2fa-tab ${activeMethod === "totp" ? "active" : ""}" data-method="totp" role="tab" aria-selected="${activeMethod === "totp"}">动态口令 (TOTP)</button>
      <button type="button" class="segmented-btn js-2fa-tab ${isRec ? "active" : ""}" data-method="recovery_code" role="tab" aria-selected="${isRec}">应急恢复码</button>
    </div>` : "";

    const codeFormHTML = activeMethod ? `<form id="form-auth-2fa" class="form-stack" novalidate>
      ${tabsHTML}
      <div class="field">
        <label for="auth-2fa-code">${isRec ? "一次性应急恢复码" : "6 位动态验证码"}</label>
        <input id="auth-2fa-code" class="mono twofa-code-input ${isRec ? "is-recovery" : ""}" type="text"
          autocomplete="${isRec ? "off" : "one-time-code"}" inputmode="${isRec ? "text" : "numeric"}"
          spellcheck="false" maxlength="${isRec ? "24" : "12"}" placeholder="${isRec ? "XXXX-XXXX" : "000000"}" required />
        <span class="field-hint">${isRec ? "输入您保存的 8 位应急恢复码，验证成功后该恢复码将作废。" : "请输入验证器 App 中显示的 6 位动态口令。"}</span>
      </div>
      <button type="submit" id="btn-2fa-submit" class="btn ${hasPasskey ? "btn-secondary" : "btn-primary"} btn-block">验证并登录</button>
    </form>` : "";

    box.innerHTML = `<div class="twofa-header"><h2>两步安全验证</h2>
      <p>账号 <span class="code-chip">${c.escapeHTML(username)}</span> 已开启双因素认证，请完成第二步身份验证。</p></div>
      ${passkeyHTML}${dividerHTML}${codeFormHTML}
      <p id="auth-2fa-error" class="form-error hidden" role="alert"></p>
      <div class="twofa-footer"><button type="button" id="btn-2fa-back" class="btn btn-ghost btn-sm">返回重新登录</button></div>`;

    $("btn-2fa-back")?.addEventListener("click", exit2FA);
    $("btn-2fa-passkey")?.addEventListener("click", () => twoFAState && runPasskeyLogin({
      twoFactorToken: twoFAState.token,
      btn: $("btn-2fa-passkey"),
      errorId: "auth-2fa-error",
      successMsg: "两步验证通过，欢迎回来",
    }));
    $("form-auth-2fa")?.addEventListener("submit", handle2FACodeSubmit);
    box.querySelectorAll(".js-2fa-tab").forEach((btn) => btn.addEventListener("click", () => {
      if (!twoFAState || btn.dataset.method === twoFAState.activeMethod) return;
      twoFAState.activeMethod = btn.dataset.method;
      render2FABox();
      $("auth-2fa-code")?.focus();
    }));
    if (!hasPasskey && activeMethod) $("auth-2fa-code")?.focus();
  }

  async function handle2FACodeSubmit(e) {
    e.preventDefault();
    const c = core();
    if (!c || !twoFAState) return;
    c.hideError("auth-2fa-error");
    const raw = ($("auth-2fa-code")?.value || "").trim();
    const code = twoFAState.activeMethod === "totp" ? raw.replace(/\s+/g, "") : raw;
    if (!code) return c.showError("auth-2fa-error", twoFAState.activeMethod === "recovery_code" ? "请输入应急恢复码" : "请输入 6 位动态验证码");
    const btn = $("btn-2fa-submit");
    btn.disabled = true;
    try {
      const data = await c.apiRequest("POST", "/api/auth/login/2fa", {
        two_factor_token: twoFAState.token,
        method: twoFAState.activeMethod,
        code,
      });
      c.completeLogin(data.user, data.public_base_url);
      c.showToast("两步验证通过，欢迎回来", "success");
    } catch (err) {
      c.showError("auth-2fa-error", err.message);
    } finally {
      if (btn.isConnected) btn.disabled = false;
    }
  }

  // ===== 已登录「账号安全」中心模态框 =====
  function resetModalTransientState() {
    Object.assign(secState, {
      currentPassword: "", showPassword: false, freshRecoveryCodes: [],
      totpSetup: null, showAddPasskey: false, renamingPasskeyId: null, inlineConfirm: null,
    });
  }

  function resetAll() {
    resetModalTransientState();
    secState.data = null;
    if ($("security-modal-body")) $("security-modal-body").innerHTML = "";
  }

  async function openSecurityModal() {
    const c = core();
    if (!c) return;
    resetModalTransientState();
    c.openModal("modal-security");
    await loadSecurityStatus();
  }

  async function loadSecurityStatus() {
    const c = core();
    if (!c) return;
    secState.loading = true;
    renderSecurityModal();
    try { secState.data = await c.apiRequest("GET", "/api/auth/security"); }
    catch (err) { c.showToast(err.message, "error"); }
    finally { secState.loading = false; renderSecurityModal(); }
  }

  // 读取顶部「身份验证密码」；未填写时高亮提醒并聚焦，避免弹出原生 prompt。
  function requireCurrentPassword() {
    const input = $("sec-current-password");
    const val = input ? input.value : secState.currentPassword;
    secState.currentPassword = val;
    if (val) return val;
    const bar = $("sec-verify-bar");
    if (bar) {
      bar.classList.remove("is-attention");
      void bar.offsetWidth;
      bar.classList.add("is-attention");
      bar.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
    input?.focus();
    core()?.showToast("请先在顶部「身份验证密码」栏输入当前登录密码", "error");
    return "";
  }

  async function runSensitiveAction(btn, fn) {
    const currentPassword = requireCurrentPassword();
    if (!currentPassword || !btn) return;
    btn.disabled = true;
    try {
      await fn(currentPassword);
    } catch (err) {
      core()?.showToast(err.message, "error");
      if (btn.isConnected) btn.disabled = false;
    }
  }

  function showFreshRecoveryCodes(codes) {
    if (!Array.isArray(codes) || codes.length === 0) return;
    secState.freshRecoveryCodes = codes;
    $("modal-security")?.querySelector(".modal-card")?.scrollTo({ top: 0, behavior: "smooth" });
  }

  function renderSectionCard(title, badgeHTML, desc, actionHTML, bodyHTML) {
    return `<section class="security-section">
      <div class="security-section-head">
        <div class="security-section-title-group">
          <div class="security-section-title-line"><h4>${title}</h4>${badgeHTML || ""}</div>
          <p class="security-section-desc">${desc}</p>
        </div>
        ${actionHTML ? `<div>${actionHTML}</div>` : ""}
      </div>
      <div class="security-section-body">${bodyHTML}</div>
    </section>`;
  }

  function renderInlineConfirm(text, confirmBtnHTML, fullWidth) {
    return `<div class="inline-confirm-bar"${fullWidth ? ' style="width:100%;"' : ""}>
      <span class="inline-confirm-text">${text}</span>
      <div class="inline-confirm-actions">
        <button type="button" class="btn btn-ghost btn-sm js-inline-confirm-cancel">取消</button>${confirmBtnHTML}
      </div>
    </div>`;
  }

  function renderRecoveryRevealHTML(c) {
    if (!secState.freshRecoveryCodes.length) return "";
    const grid = secState.freshRecoveryCodes.map((code) => `<div class="recovery-code-item">${c.escapeHTML(code)}</div>`).join("");
    return `<div class="recovery-reveal-card" role="region" aria-label="新生成的应急恢复码">
      <div class="recovery-reveal-head"><div>
        <h4 class="recovery-reveal-title">请立即保存您的应急恢复码（仅展示这一次）</h4>
        <p class="recovery-reveal-desc">当验证器或 Passkey 设备遗失时，可使用以下任意一组恢复码登录，每个恢复码仅限使用一次。</p>
      </div></div>
      <div class="recovery-codes-grid">${grid}</div>
      <div class="recovery-reveal-actions">
        <button type="button" id="btn-copy-recovery-codes" class="btn btn-primary btn-sm">一键复制全部恢复码</button>
        <button type="button" id="btn-dismiss-recovery-codes" class="btn btn-secondary btn-sm">我已保存，收起</button>
      </div>
    </div>`;
  }

  function renderTwoFASectionHTML(data) {
    const enabled = Boolean(data.two_factor_enabled);
    const hasFactor = Boolean(data.totp_bound) || (Array.isArray(data.passkeys) && data.passkeys.length > 0);
    const remaining = Number(data.recovery_codes_remaining || 0);
    const badge = enabled
      ? `<span class="badge badge-success"><span class="dot"></span>已开启</span>`
      : `<span class="badge badge-neutral"><span class="dot"></span>未开启</span>`;
    const action = enabled
      ? `<button type="button" id="btn-2fa-disable" class="btn btn-danger-outline btn-sm">关闭 2FA</button>`
      : `<button type="button" id="btn-2fa-enable" class="btn btn-primary btn-sm" ${hasFactor ? "" : "disabled"}>开启 2FA</button>`;

    const body = [];
    if (!enabled && !hasFactor) {
      body.push(`<div class="security-notice security-notice-info">请先在下方绑定 TOTP 验证器或添加至少一个 Passkey 通行密钥，再开启 2FA 双因素保护。</div>`);
    }
    if (secState.inlineConfirm?.type === "disable_2fa") {
      body.push(renderInlineConfirm(
        "确定关闭密码登录两步验证 (2FA)？关闭后仅凭用户名与密码即可登录（已绑定的验证器与 Passkey 仍会保留）。",
        `<button type="button" id="btn-2fa-disable-confirm" class="btn btn-danger btn-sm">确认关闭</button>`,
      ));
    }
    if (enabled || remaining > 0) {
      body.push(`<div class="security-sub-row">
        <div class="security-sub-info"><span>应急恢复码</span>
          <span class="security-sub-meta">当前剩余可用 <strong class="mono">${remaining}</strong> 个（用于遗失设备时救急登录）</span></div>
        <button type="button" id="btn-regen-recovery-codes" class="btn btn-secondary btn-sm">重新生成恢复码</button>
      </div>`);
      if (secState.inlineConfirm?.type === "regen_codes") {
        body.push(renderInlineConfirm(
          "重新生成后，此前保存的所有应急恢复码将立即作废并替换为新的 8 个恢复码。",
          `<button type="button" id="btn-regen-codes-confirm" class="btn btn-danger btn-sm">确认重新生成</button>`,
        ));
      }
    }
    if (!body.length) body.push(`<div class="security-empty">已绑定验证方式，点击右上角「开启 2FA」即可启用密码登录两步验证。</div>`);
    return renderSectionCard(
      "1. 双因素认证 (2FA) 与应急恢复码", badge,
      "开启后，使用密码登录控制台必须通过 Passkey、动态口令或应急恢复码完成第二步验证。", action, body.join(""),
    );
  }

  function renderTOTPSectionHTML(c, data) {
    const bound = Boolean(data.totp_bound);
    const badge = bound ? `<span class="badge badge-success"><span class="dot"></span>已绑定</span>` : `<span class="badge badge-neutral">未绑定</span>`;
    const action = bound
      ? `<button type="button" id="btn-totp-unbind" class="btn btn-danger-outline btn-sm">解绑</button>`
      : (secState.totpSetup ? "" : `<button type="button" id="btn-totp-start" class="btn btn-primary btn-sm">绑定验证器</button>`);

    let bodyHTML = `<div class="security-empty">尚未绑定动态口令验证器。支持 Google Authenticator、Apple 密码、1Password、Authy 等标准 App。</div>`;
    if (bound) {
      const updated = data.totp_updated_at ? `绑定于 ${c.formatDateTime(data.totp_updated_at)}` : "已完成绑定";
      const confirmHTML = secState.inlineConfirm?.type === "unbind_totp"
        ? renderInlineConfirm(
          "确定解绑 TOTP 动态口令验证器？若账号未绑定其他 Passkey 且开启了 2FA，请先关闭 2FA。",
          `<button type="button" id="btn-totp-unbind-confirm" class="btn btn-danger btn-sm">确认解绑</button>`,
        )
        : "";
      bodyHTML = `<div class="security-sub-row"><div class="security-sub-info"><span>动态口令验证器已启用</span><span class="security-sub-meta">${c.escapeHTML(updated)}</span></div></div>${confirmHTML}`;
    } else if (secState.totpSetup) {
      const setup = secState.totpSetup;
      const enableOpt = !data.two_factor_enabled
        ? `<label class="checkbox-inline"><input type="checkbox" id="totp-enable-2fa" checked /><span>绑定成功后同时开启 2FA 双因素保护</span></label>`
        : "";
      bodyHTML = `<div class="totp-setup-box">
        <div class="totp-qr-wrap">
          <div class="totp-qr-frame"><img src="${c.escapeHTML(setup.qr_svg_data_uri)}" alt="TOTP 验证器二维码" /></div>
          <span class="field-hint">使用验证器 App 扫描</span>
        </div>
        <form id="form-totp-verify" class="totp-setup-right" novalidate>
          <div class="field"><label>无法扫码？手动输入密钥 (Base32)</label>
            <div class="totp-secret-row"><code class="totp-secret-code">${c.escapeHTML(setup.secret)}</code>
              <button type="button" id="btn-copy-totp-secret" class="btn btn-secondary btn-sm">复制密钥</button></div>
          </div>
          <div class="field"><label for="totp-verify-code">输入验证器生成的 6 位验证码</label>
            <input id="totp-verify-code" class="mono" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="12" placeholder="例如：123456" required /></div>
          ${enableOpt}
          <p id="totp-verify-error" class="form-error hidden" role="alert"></p>
          <div class="row-actions">
            <button type="submit" id="btn-totp-confirm" class="btn btn-primary btn-sm">确认绑定</button>
            <button type="button" id="btn-totp-cancel" class="btn btn-ghost btn-sm">取消</button>
          </div>
        </form>
      </div>`;
    }
    return renderSectionCard(
      "2. TOTP 动态口令验证器", badge,
      "离线生成每 30 秒刷新的 6 位动态验证码，作为密码登录后的两步安全校验。", action, bodyHTML,
    );
  }

  function renderPasskeySectionHTML(c, data) {
    const passkeys = Array.isArray(data.passkeys) ? data.passkeys : [];
    const avail = getWebAuthnAvailability();
    const badge = passkeys.length > 0 ? `<span class="badge badge-success">已绑定 ${passkeys.length} 个</span>` : `<span class="badge badge-neutral">未绑定</span>`;
    const action = `<button type="button" id="btn-passkey-add-toggle" class="btn btn-primary btn-sm" ${avail.supported ? "" : "disabled"}>${secState.showAddPasskey ? "收起添加" : "添加 Passkey"}</button>`;
    const envNotice = avail.supported ? "" : `<div class="security-notice security-notice-warn">${c.escapeHTML(avail.reason)}</div>`;

    const addBox = secState.showAddPasskey && avail.supported ? `<form id="form-passkey-add" class="passkey-add-box" novalidate>
      <div class="field"><label for="passkey-new-name">设备备注名</label>
        <input id="passkey-new-name" type="text" maxlength="64" placeholder="例如：${c.escapeHTML(suggestDeviceName())}" required />
        <span class="field-hint">给这把通行密钥起一个好辨认的名字，方便日后管理或移除。</span></div>
      ${!data.two_factor_enabled ? `<label class="checkbox-inline"><input type="checkbox" id="passkey-enable-2fa" checked /><span>绑定成功后同时开启 2FA 双因素保护</span></label>` : ""}
      <p id="passkey-add-error" class="form-error hidden" role="alert"></p>
      <div class="row-actions">
        <button type="submit" id="btn-passkey-register" class="btn btn-primary btn-sm">开始设备验证并绑定</button>
        <button type="button" id="btn-passkey-add-cancel" class="btn btn-ghost btn-sm">取消</button>
      </div>
    </form>` : "";

    const listHTML = !passkeys.length
      ? `<div class="security-empty">还没有添加任何 Passkey。添加后可直接使用指纹、面容或硬件安全密钥免密登录。</div>`
      : `<div class="passkey-list">${passkeys.map((pk) => {
        if (secState.renamingPasskeyId === pk.id) {
          return `<div class="passkey-item"><div class="passkey-rename-row">
            <input type="text" id="passkey-rename-input" maxlength="64" value="${c.escapeHTML(pk.name)}" placeholder="输入新名称" />
            <button type="button" class="btn btn-primary btn-sm js-pk-rename-save" data-id="${pk.id}">保存</button>
            <button type="button" class="btn btn-ghost btn-sm js-pk-rename-cancel">取消</button>
          </div></div>`;
        }
        const delConfirm = secState.inlineConfirm?.type === "delete_passkey" && secState.inlineConfirm?.id === pk.id
          ? renderInlineConfirm(
            `确定删除 Passkey「${c.escapeHTML(pk.name)}」？删除后该设备将无法再使用此通行密钥登录。`,
            `<button type="button" class="btn btn-danger btn-sm js-pk-delete-confirm" data-id="${pk.id}">确认删除</button>`,
            true,
          )
          : "";
        return `<div class="passkey-item">
          <div class="passkey-main">
            <span class="passkey-name">${c.escapeHTML(pk.name)}</span>
            <div class="passkey-meta">
              <span>创建于 ${c.escapeHTML(c.formatTime(pk.created_at))}</span>
              <span>${c.escapeHTML(pk.last_used_at ? `最近使用 ${c.formatTime(pk.last_used_at)}` : "尚未使用")}</span>
            </div>
          </div>
          <div class="passkey-actions">
            <button type="button" class="btn btn-secondary btn-sm js-pk-rename" data-id="${pk.id}">重命名</button>
            <button type="button" class="btn btn-danger-outline btn-sm js-pk-delete" data-id="${pk.id}">删除</button>
          </div>${delConfirm}
        </div>`;
      }).join("")}</div>`;

    return renderSectionCard(
      "3. Passkey 通行密钥", badge,
      "支持 Touch ID、Face ID、Windows Hello 与硬件安全密钥，既可免密一键登录，也可作为 2FA 验证。",
      action, envNotice + addBox + listHTML,
    );
  }

  function renderPasswordSectionHTML() {
    const formHTML = `<form id="form-password" class="form-stack" novalidate>
      <div class="field"><label for="pwd-current">当前密码</label>
        <input id="pwd-current" type="password" autocomplete="current-password" placeholder="请输入当前正在使用的密码" required /></div>
      <div class="form-grid-2">
        <div class="field"><label for="pwd-new">新密码</label>
          <input id="pwd-new" type="password" autocomplete="new-password" minlength="8" maxlength="72" placeholder="至少 8 位" required /></div>
        <div class="field"><label for="pwd-confirm">确认新密码</label>
          <input id="pwd-confirm" type="password" autocomplete="new-password" minlength="8" maxlength="72" placeholder="再次输入新密码" required /></div>
      </div>
      <p id="password-form-error" class="form-error hidden" role="alert"></p>
      <div class="modal-actions"><button type="submit" id="btn-submit-password" class="btn btn-primary btn-sm">更新密码</button></div>
    </form>`;
    return renderSectionCard("4. 修改登录密码", "", "定期更换强密码以保障账号安全，新密码长度至少 8 位。", "", formHTML);
  }

  function renderSecurityModal() {
    const c = core();
    const container = $("security-modal-body");
    if (!container || !c) return;
    if (secState.loading && !secState.data) {
      container.innerHTML = `<div class="security-loading"><span class="spinner" aria-hidden="true"></span><span>正在加载账号安全配置...</span></div>`;
      return;
    }

    const data = secState.data || { two_factor_enabled: false, totp_bound: false, passkeys: [], recovery_codes_remaining: 0 };
    const verifyBar = `<div id="sec-verify-bar" class="security-verify-bar">
      <div class="security-verify-head">
        <label for="sec-current-password" class="security-verify-title">身份验证密码</label>
        <span class="security-verify-tip">修改下方 2FA / TOTP / Passkey 设置时需验证当前登录密码（关闭弹窗后自动清除）</span>
      </div>
      <div class="input-with-action">
        <input id="sec-current-password" type="${secState.showPassword ? "text" : "password"}" autocomplete="current-password"
          placeholder="请输入当前登录密码" value="${c.escapeHTML(secState.currentPassword)}" />
        <button type="button" id="btn-toggle-sec-pwd" class="btn btn-secondary btn-sm input-action-btn" aria-pressed="${secState.showPassword}">
          ${secState.showPassword ? "隐藏" : "显示"}</button>
      </div>
    </div>`;

    container.innerHTML = [
      renderRecoveryRevealHTML(c), verifyBar,
      renderTwoFASectionHTML(data), renderTOTPSectionHTML(c, data),
      renderPasskeySectionHTML(c, data), renderPasswordSectionHTML(),
    ].join("");
    bindSecurityModalEvents(container);
  }

  function bindSecurityModalEvents(container) {
    const c = core();
    if (!c) return;
    const on = (id, fn) => $(id)?.addEventListener("click", fn);
    const askConfirm = (confirm) => { secState.inlineConfirm = confirm; secState.renamingPasskeyId = null; renderSecurityModal(); };
    const runAndReload = (btnId, reqFn, toastMsg) => runSensitiveAction($(btnId), async (pwd) => {
      const res = await reqFn(pwd);
      secState.inlineConfirm = null;
      if (res?.recovery_codes) showFreshRecoveryCodes(res.recovery_codes);
      c.showToast(toastMsg, "success");
      await loadSecurityStatus();
    });

    const secPwd = $("sec-current-password");
    secPwd?.addEventListener("input", () => { secState.currentPassword = secPwd.value; $("sec-verify-bar")?.classList.remove("is-attention"); });
    on("btn-toggle-sec-pwd", () => {
      secState.showPassword = !secState.showPassword;
      if (secPwd) secPwd.type = secState.showPassword ? "text" : "password";
      const btn = $("btn-toggle-sec-pwd");
      if (btn) { btn.textContent = secState.showPassword ? "隐藏" : "显示"; btn.setAttribute("aria-pressed", String(secState.showPassword)); }
    });

    on("btn-copy-recovery-codes", () => c.copyText(secState.freshRecoveryCodes.join("\n"), "已复制全部 8 个应急恢复码"));
    on("btn-dismiss-recovery-codes", () => { secState.freshRecoveryCodes = []; renderSecurityModal(); });
    container.querySelectorAll(".js-inline-confirm-cancel").forEach((b) => b.addEventListener("click", () => askConfirm(null)));

    // 分区 1：2FA 开关与恢复码
    on("btn-2fa-enable", () => runAndReload("btn-2fa-enable", (pwd) => c.apiRequest("POST", "/api/auth/2fa", { enabled: true, current_password: pwd }), "已开启双因素认证 (2FA)"));
    on("btn-2fa-disable", () => askConfirm({ type: "disable_2fa" }));
    on("btn-2fa-disable-confirm", () => runAndReload("btn-2fa-disable-confirm", (pwd) => c.apiRequest("POST", "/api/auth/2fa", { enabled: false, current_password: pwd }), "已关闭双因素认证 (2FA)"));
    on("btn-regen-recovery-codes", () => askConfirm({ type: "regen_codes" }));
    on("btn-regen-codes-confirm", () => runAndReload("btn-regen-codes-confirm", (pwd) => c.apiRequest("POST", "/api/auth/2fa/recovery-codes", { current_password: pwd }), "已重新生成应急恢复码，请妥善保存"));

    // 分区 2：TOTP 绑定 / 验证 / 解绑
    on("btn-totp-start", () => runSensitiveAction($("btn-totp-start"), async (pwd) => {
      secState.totpSetup = await c.apiRequest("POST", "/api/auth/totp/setup", { current_password: pwd });
      renderSecurityModal();
      $("totp-verify-code")?.focus();
    }));
    on("btn-copy-totp-secret", () => secState.totpSetup?.secret && c.copyText(secState.totpSetup.secret, "已复制 Base32 密钥"));
    on("btn-totp-cancel", () => { secState.totpSetup = null; renderSecurityModal(); });
    $("form-totp-verify")?.addEventListener("submit", handleTOTPVerifySubmit);
    on("btn-totp-unbind", () => askConfirm({ type: "unbind_totp" }));
    on("btn-totp-unbind-confirm", () => runAndReload("btn-totp-unbind-confirm", (pwd) => c.apiRequest("DELETE", "/api/auth/totp", { current_password: pwd }), "已解绑 TOTP 验证器"));

    // 分区 3：Passkey 添加 / 重命名 / 删除
    on("btn-passkey-add-toggle", () => { secState.showAddPasskey = !secState.showAddPasskey; renderSecurityModal(); if (secState.showAddPasskey) $("passkey-new-name")?.focus(); });
    on("btn-passkey-add-cancel", () => { secState.showAddPasskey = false; renderSecurityModal(); });
    $("form-passkey-add")?.addEventListener("submit", handlePasskeyRegisterSubmit);

    container.querySelectorAll(".js-pk-rename").forEach((b) => b.addEventListener("click", () => {
      secState.renamingPasskeyId = Number(b.dataset.id);
      secState.inlineConfirm = null;
      renderSecurityModal();
      const input = $("passkey-rename-input");
      if (input) { input.focus(); input.select(); }
    }));
    container.querySelectorAll(".js-pk-rename-cancel").forEach((b) => b.addEventListener("click", () => { secState.renamingPasskeyId = null; renderSecurityModal(); }));
    container.querySelectorAll(".js-pk-rename-save").forEach((b) => b.addEventListener("click", () => handlePasskeyRename(b)));
    $("passkey-rename-input")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); container.querySelector(".js-pk-rename-save")?.click(); }
      else if (e.key === "Escape") { e.stopPropagation(); secState.renamingPasskeyId = null; renderSecurityModal(); }
    });
    container.querySelectorAll(".js-pk-delete").forEach((b) => b.addEventListener("click", () => askConfirm({ type: "delete_passkey", id: Number(b.dataset.id) })));
    container.querySelectorAll(".js-pk-delete-confirm").forEach((b) => b.addEventListener("click", () => runSensitiveAction(b, async (pwd) => {
      await c.apiRequest("DELETE", `/api/auth/passkeys/${Number(b.dataset.id)}`, { current_password: pwd });
      secState.inlineConfirm = null;
      c.showToast("Passkey 已删除", "success");
      await loadSecurityStatus();
    })));

    // 分区 4：修改登录密码
    $("form-password")?.addEventListener("submit", handlePasswordSubmit);
  }

  async function handleTOTPVerifySubmit(e) {
    e.preventDefault();
    const c = core();
    if (!c) return;
    c.hideError("totp-verify-error");
    const code = ($("totp-verify-code")?.value || "").replace(/\s+/g, "");
    if (!code) return c.showError("totp-verify-error", "请输入验证器中的 6 位动态验证码");
    const enableEl = $("totp-enable-2fa");
    const enable2FA = enableEl ? enableEl.checked : Boolean(secState.data?.two_factor_enabled);
    const btn = $("btn-totp-confirm");
    btn.disabled = true;
    try {
      const res = await c.apiRequest("POST", "/api/auth/totp/verify", { code, enable_2fa: enable2FA });
      secState.totpSetup = null;
      showFreshRecoveryCodes(res.recovery_codes);
      c.showToast(res.two_factor_enabled ? "验证器已绑定并开启 2FA" : "TOTP 验证器已绑定", "success");
      await loadSecurityStatus();
    } catch (err) {
      c.showError("totp-verify-error", err.message);
      if (btn.isConnected) btn.disabled = false;
    }
  }

  async function handlePasskeyRename(btn) {
    const c = core();
    const name = ($("passkey-rename-input")?.value || "").trim();
    if (!name) return c?.showToast("通行密钥名称不能为空", "error");
    btn.disabled = true;
    try {
      await c.apiRequest("PATCH", `/api/auth/passkeys/${Number(btn.dataset.id)}`, { name });
      secState.renamingPasskeyId = null;
      c.showToast("Passkey 名称已更新", "success");
      await loadSecurityStatus();
    } catch (err) {
      c.showToast(err.message, "error");
      if (btn.isConnected) btn.disabled = false;
    }
  }

  async function handlePasskeyRegisterSubmit(e) {
    e.preventDefault();
    const c = core();
    if (!c) return;
    c.hideError("passkey-add-error");
    const name = ($("passkey-new-name")?.value || "").trim();
    if (!name) return c.showError("passkey-add-error", "请填写设备备注名（如 MacBook Touch ID）");
    const currentPassword = requireCurrentPassword();
    if (!currentPassword) return;

    const enableEl = $("passkey-enable-2fa");
    const enable2FA = enableEl ? enableEl.checked : Boolean(secState.data?.two_factor_enabled);
    const btn = $("btn-passkey-register");
    const origText = btn.textContent;
    btn.disabled = true;
    btn.textContent = "等待设备验证...";
    try {
      const begin = await c.apiRequest("POST", "/api/auth/passkeys/register/begin", { current_password: currentPassword });
      const cred = await navigator.credentials.create({ publicKey: prepareWebAuthnOptions(begin.publicKey, true) });
      if (!cred) throw new Error("未获取到设备生成的通行密钥");
      const finish = await c.apiRequest("POST", "/api/auth/passkeys/register/finish", {
        ceremony_id: begin.ceremony_id,
        name,
        enable_2fa: enable2FA,
        credential: serializeCredential(cred, true),
      });
      secState.showAddPasskey = false;
      showFreshRecoveryCodes(finish.recovery_codes);
      c.showToast(finish.two_factor_enabled ? "Passkey 已添加并开启 2FA" : "Passkey 添加成功", "success");
      await loadSecurityStatus();
    } catch (err) {
      c.showError("passkey-add-error", translateWebAuthnError(err));
      if (btn.isConnected) { btn.disabled = false; btn.textContent = origText; }
    }
  }

  async function handlePasswordSubmit(e) {
    e.preventDefault();
    const c = core();
    if (!c) return;
    c.hideError("password-form-error");
    const currentPassword = $("pwd-current").value;
    const newPassword = $("pwd-new").value;
    const confirmPassword = $("pwd-confirm").value;
    if (!currentPassword || !newPassword) return c.showError("password-form-error", "请填写当前密码和新密码");
    if (newPassword.length < 8) return c.showError("password-form-error", "新密码长度至少需要 8 位");
    if (newPassword !== confirmPassword) return c.showError("password-form-error", "两次输入的新密码不一致");
    if (newPassword === currentPassword) return c.showError("password-form-error", "新密码不能与当前密码相同");

    const btn = $("btn-submit-password");
    btn.disabled = true;
    try {
      await c.apiRequest("POST", "/api/auth/password", { current_password: currentPassword, new_password: newPassword });
      ["pwd-current", "pwd-new", "pwd-confirm", "sec-current-password"].forEach((id) => { const el = $(id); if (el) el.value = ""; });
      secState.currentPassword = "";
      c.showToast("登录密码已更新", "success");
    } catch (err) {
      c.showError("password-form-error", err.message);
    } finally {
      if (btn.isConnected) btn.disabled = false;
    }
  }

  function bindGlobalEvents() {
    $("btn-passkey-login")?.addEventListener("click", () => runPasskeyLogin({
      username: ($("auth-username")?.value || "").trim(),
      twoFactorToken: "",
      btn: $("btn-passkey-login"),
      errorId: "auth-error",
      successMsg: "已通过 Passkey 登录",
      onFinally: refreshPasskeyLoginUI,
    }));
    $("btn-change-password")?.addEventListener("click", openSecurityModal);
    refreshPasskeyLoginUI();
  }

  window.ASGSecurity = {
    syncAuthMode,
    enter2FA,
    exit2FA,
    resetAuthUI,
    openSecurityModal,
    onCloseModal: resetModalTransientState,
    reset: resetAll,
  };

  bindGlobalEvents();
})();
