(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  let agents = [];
  let skills = [];
  let agentsLoaded = false;

  // 沙箱文件管理器当前状态
  const fileState = {
    sandboxId: "",
    dir: "",
    entries: [],
    uploading: false,
  };

  let editingAgentHasEnv = false;

  function core() {
    return window.ASGConsole;
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function basename(relPath) {
    const clean = String(relPath || "").replace(/\/+$/, "");
    const idx = clean.lastIndexOf("/");
    return idx >= 0 ? clean.slice(idx + 1) : clean;
  }

  function parentDir(dir) {
    const clean = String(dir || "").replace(/^\/+|\/+$/g, "");
    if (!clean) return "";
    const idx = clean.lastIndexOf("/");
    return idx >= 0 ? clean.slice(0, idx) : "";
  }

  // ===== 沙箱可视化文件管理器 =====
  async function openSandboxFiles(sandboxId) {
    const c = core();
    if (!c || !sandboxId) return;
    fileState.sandboxId = sandboxId;
    fileState.dir = "";
    fileState.entries = [];
    $("sandbox-files-subtitle").textContent = `沙箱 ${sandboxId}`;
    c.openModal("modal-sandbox-files");
    await loadSandboxFiles("");
  }

  async function loadSandboxFiles(dir) {
    const c = core();
    if (!c || !fileState.sandboxId) return;
    const cleanDir = String(dir || "").replace(/^\/+|\/+$/g, "");
    fileState.dir = cleanDir;
    $("sandbox-files-cwd").textContent = cleanDir ? `/workspace/${cleanDir}` : "/workspace";
    $("btn-files-up").disabled = cleanDir === "";

    const listEl = $("sandbox-files-list");
    listEl.innerHTML = `<div class="empty-state">正在读取目录内容...</div>`;

    try {
      const qs = cleanDir ? `?dir=${encodeURIComponent(cleanDir)}` : "";
      const data = await c.apiRequest("GET", `/api/sandboxes/${encodeURIComponent(fileState.sandboxId)}/files${qs}`);
      fileState.entries = data.files || [];
      renderSandboxFiles();
    } catch (err) {
      listEl.innerHTML = `<div class="empty-state">${c.escapeHTML(err.message)}</div>`;
    }
  }

  function renderSandboxFiles() {
    const c = core();
    const listEl = $("sandbox-files-list");
    if (!listEl || !c) return;

    if (fileState.entries.length === 0) {
      listEl.innerHTML = `<div class="empty-state">这个目录里还没有文件。点右上角「上传文件到当前目录」，就能直接把表格、文档或代码包传进沙箱。</div>`;
      return;
    }

    const sorted = [...fileState.entries].sort((a, b) => {
      if (Boolean(a.is_dir) !== Boolean(b.is_dir)) return a.is_dir ? -1 : 1;
      return String(a.path || "").localeCompare(String(b.path || ""));
    });

    listEl.innerHTML = sorted.map((entry) => {
      const relPath = String(entry.path || "").replace(/^\/+/, "");
      const name = basename(relPath) || relPath;
      const timeText = entry.modified_at ? c.formatTime(entry.modified_at) : "-";
      if (entry.is_dir) {
        return `
          <div class="file-row">
            <div class="file-row-main">
              <span class="file-icon" aria-hidden="true">📁</span>
              <div>
                <button type="button" class="file-name-btn js-file-enter" data-path="${c.escapeHTML(relPath)}">${c.escapeHTML(name)}/</button>
                <div class="file-meta"><span>目录</span><span>修改于 ${c.escapeHTML(timeText)}</span></div>
              </div>
            </div>
            <div class="row-actions">
              <button type="button" class="btn btn-secondary btn-sm js-file-enter" data-path="${c.escapeHTML(relPath)}">打开</button>
              <button type="button" class="btn btn-danger-outline btn-sm js-file-del" data-path="${c.escapeHTML(relPath)}" data-dir="1">删除</button>
            </div>
          </div>`;
      }
      const downloadURL = `/api/sandboxes/${encodeURIComponent(fileState.sandboxId)}/files/download?path=${encodeURIComponent(relPath)}`;
      return `
        <div class="file-row">
          <div class="file-row-main">
            <span class="file-icon" aria-hidden="true">📄</span>
            <div>
              <div class="file-name-text">${c.escapeHTML(name)}</div>
              <div class="file-meta">
                <span class="mono">${c.escapeHTML(formatBytes(entry.size))}</span>
                <span>修改于 ${c.escapeHTML(timeText)}</span>
              </div>
            </div>
          </div>
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-sm js-file-preview" data-path="${c.escapeHTML(relPath)}">预览</button>
            <a class="btn btn-secondary btn-sm" href="${c.escapeHTML(downloadURL)}" download="${c.escapeHTML(name)}">下载</a>
            <button type="button" class="btn btn-danger-outline btn-sm js-file-del" data-path="${c.escapeHTML(relPath)}" data-dir="0">删除</button>
          </div>
        </div>`;
    }).join("");

    listEl.querySelectorAll(".js-file-enter").forEach((btn) => {
      btn.addEventListener("click", () => loadSandboxFiles(btn.dataset.path));
    });

    listEl.querySelectorAll(".js-file-preview").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const targetPath = btn.dataset.path;
        if (!targetPath || !fileState.sandboxId) return;
        btn.disabled = true;
        try {
          const data = await c.apiRequest(
            "POST",
            `/api/sandboxes/${encodeURIComponent(fileState.sandboxId)}/files/preview`,
            { path: targetPath }
          );
          if (!data.preview_url) {
            c.showToast("未能生成预览链接", "error");
            return;
          }
          const win = window.open(data.preview_url, "_blank", "noopener,noreferrer");
          if (!win) {
            c.showToast("浏览器拦截了新标签页弹窗，请允许弹窗后重试", "error");
          }
        } catch (err) {
          c.showToast(err.message || "生成预览链接失败", "error");
        } finally {
          btn.disabled = false;
        }
      });
    });

    listEl.querySelectorAll(".js-file-del").forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetPath = btn.dataset.path;
        const isDir = btn.dataset.dir === "1";
        c.openConfirm({
          title: isDir ? "删除目录" : "删除文件",
          desc: `确定删除沙箱中的「/workspace/${targetPath}」${isDir ? "及其里面的所有文件" : ""}？删除后无法恢复。`,
          okText: "确认删除",
          onConfirm: async () => {
            await c.apiRequest(
              "DELETE",
              `/api/sandboxes/${encodeURIComponent(fileState.sandboxId)}/files?path=${encodeURIComponent(targetPath)}`
            );
            c.showToast(`已删除 ${basename(targetPath)}`, "success");
            // 确认框关闭后会收起所有弹窗，删除完成后重新打开文件管理弹窗并刷新当前目录。
            window.setTimeout(() => {
              c.openModal("modal-sandbox-files");
              loadSandboxFiles(fileState.dir);
            }, 0);
          },
        });
      });
    });
  }

  async function handleUploadFiles(fileList) {
    const c = core();
    if (!c || !fileState.sandboxId || !fileList || fileList.length === 0 || fileState.uploading) return;

    const files = Array.from(fileList);
    const btn = $("btn-upload-sandbox-files");
    fileState.uploading = true;
    btn.disabled = true;
    const origText = btn.textContent;

    let okCount = 0;
    let firstErr = "";

    try {
      for (let i = 0; i < files.length; i++) {
        const f = files[i];
        btn.textContent = `正在上传 (${i + 1}/${files.length})...`;
        const fd = new FormData();
        const targetPath = fileState.dir ? `${fileState.dir}/${f.name}` : f.name;
        fd.append("path", targetPath);
        fd.append("file", f, f.name);

        const resp = await fetch(`/api/sandboxes/${encodeURIComponent(fileState.sandboxId)}/files`, {
          method: "POST",
          headers: {
            Accept: "application/json",
            "X-Requested-With": "XMLHttpRequest",
          },
          credentials: "same-origin",
          body: fd,
        });
        let data = {};
        try { data = await resp.json(); } catch (_) {}
        if (!resp.ok) {
          if (!firstErr) firstErr = `${f.name}：${data.error || `上传失败 (${resp.status})`}`;
        } else {
          okCount++;
        }
      }

      if (okCount > 0 && !firstErr) {
        c.showToast(`已上传 ${okCount} 个文件到当前目录`, "success");
      } else if (okCount > 0 && firstErr) {
        c.showToast(`成功 ${okCount} 个，部分失败：${firstErr}`, "error");
      } else if (firstErr) {
        c.showToast(firstErr, "error");
      }
      await loadSandboxFiles(fileState.dir);
    } catch (err) {
      c.showToast(err.message || "上传文件失败", "error");
    } finally {
      fileState.uploading = false;
      btn.disabled = false;
      btn.textContent = origText;
      $("sandbox-file-upload-input").value = "";
    }
  }

  // ===== 预设 Agent 角色与技能包 (SKILL.md) =====
  async function loadAgentsAndSkills() {
    const c = core();
    if (!c) return;
    try {
      const [agData, skData] = await Promise.all([
        c.apiRequest("GET", "/api/agents"),
        c.apiRequest("GET", "/api/skills"),
      ]);
      agents = agData.agents || [];
      skills = skData.skills || [];
      agentsLoaded = true;
      renderAgents();
      renderSkills();
    } catch (err) {
      c.showToast(err.message, "error");
    }
  }

  async function populateKeyAgentSelect() {
    const c = core();
    const sel = $("key-agent-id");
    if (!sel || !c) return;
    if (!agentsLoaded) {
      try {
        const data = await c.apiRequest("GET", "/api/agents");
        agents = data.agents || [];
        agentsLoaded = true;
      } catch (_) {}
    }
    const opts = [`<option value="">不绑定（通用中转 Key）</option>`];
    agents.forEach((ag) => {
      const modelNote = ag.model ? ` · ${ag.model}` : "";
      opts.push(`<option value="${c.escapeHTML(ag.id)}">${c.escapeHTML(ag.name)}${c.escapeHTML(modelNote)}</option>`);
    });
    sel.innerHTML = opts.join("");
  }

  function renderAgents() {
    const c = core();
    const container = $("agents-container");
    if (!container || !c) return;

    if (agents.length === 0) {
      container.innerHTML = `<div class="empty-state">还没有预设 Agent 角色。点右上角「新建 Agent」，把常用的提示词和技能包存成模板，以后随时一键复用。</div>`;
      return;
    }

    const skillNameById = new Map(skills.map((s) => [s.id, s.name]));

    container.innerHTML = agents.map((ag) => {
      const modelBadge = ag.model
        ? `<span class="badge badge-info mono">${c.escapeHTML(ag.model)}</span>`
        : `<span class="badge badge-neutral">沿用默认模型</span>`;
      const skillIds = ag.skill_ids || [];
      const skillNames = skillIds.map((id) => skillNameById.get(id) || id);
      const skillBadge = skillNames.length > 0
        ? `<span class="badge badge-success" title="${c.escapeHTML(skillNames.join(", "))}">已挂 ${skillNames.length} 个技能包</span>`
        : "";
      const envKeys = ag.env_keys || [];
      const envBadge = envKeys.length > 0
        ? `<span class="badge badge-neutral mono" title="${c.escapeHTML(envKeys.join(", "))}">变量: ${c.escapeHTML(envKeys.join(", "))}</span>`
        : "";
      const descLine = ag.description
        ? `<div class="agent-desc-text">${c.escapeHTML(ag.description)}</div>`
        : "";

      return `
        <div class="row-item">
          <div class="row-main">
            <div class="row-title-line">
              <span class="row-title">${c.escapeHTML(ag.name)}</span>
              ${modelBadge}
              ${skillBadge}
              ${envBadge}
            </div>
            ${descLine}
            <div class="row-meta">
              <span class="code-chip">${c.escapeHTML(ag.id)}</span>
              <span>更新于 ${c.escapeHTML(c.formatTime(ag.updated_at))}</span>
            </div>
          </div>
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-sm js-copy-agent-id" data-id="${c.escapeHTML(ag.id)}">复制 ID</button>
            <button type="button" class="btn btn-secondary btn-sm js-edit-agent" data-id="${c.escapeHTML(ag.id)}">编辑</button>
            <button type="button" class="btn btn-danger-outline btn-sm js-del-agent" data-id="${c.escapeHTML(ag.id)}">删除</button>
          </div>
        </div>`;
    }).join("");

    container.querySelectorAll(".js-copy-agent-id").forEach((btn) => {
      btn.addEventListener("click", () => c.copyText(btn.dataset.id, "已复制 Agent ID，可在聊天软件模型列表直接使用"));
    });

    container.querySelectorAll(".js-edit-agent").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = agents.find((a) => a.id === btn.dataset.id);
        if (target) openAgentModal(target);
      });
    });

    container.querySelectorAll(".js-del-agent").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = agents.find((a) => a.id === btn.dataset.id);
        if (!target) return;
        c.openConfirm({
          title: "删除 Agent 角色",
          desc: `确定删除预设角色「${target.name}」？已经绑定了它的 API Key 会自动解绑，恢复为通用中转 Key。`,
          okText: "确认删除",
          onConfirm: async () => {
            await c.apiRequest("DELETE", `/api/agents/${encodeURIComponent(target.id)}`);
            c.showToast(`已删除角色 ${target.name}`, "success");
            await loadAgentsAndSkills();
          },
        });
      });
    });
  }

  function renderAgentSkillChecklist(selectedIds) {
    const c = core();
    const box = $("agent-skills-checklist");
    if (!box || !c) return;
    const selected = new Set(selectedIds || []);
    if (skills.length === 0) {
      box.innerHTML = `<span class="muted">还没有技能包，可以先在下方「技能包 (SKILL.md)」卡片里新建。</span>`;
      return;
    }
    box.innerHTML = skills.map((sk) => {
      const checked = selected.has(sk.id) ? "checked" : "";
      const disabledHint = sk.enabled ? "" : ` <span class="muted">(当前已停用)</span>`;
      return `
        <label class="skill-check-item">
          <input type="checkbox" class="js-agent-skill-cb" value="${c.escapeHTML(sk.id)}" ${checked} />
          <span>
            <strong class="mono">${c.escapeHTML(sk.name)}</strong>${disabledHint}
            <span class="muted"> — ${c.escapeHTML(sk.description)}</span>
          </span>
        </label>`;
    }).join("");
  }

  function appendAgentEnvRow(key = "", value = "") {
    const c = core();
    const container = $("agent-env-rows");
    if (!container || !c) return;
    const row = document.createElement("div");
    row.className = "env-kv-row";
    row.innerHTML = `
      <input type="text" class="mono js-agent-env-key" maxlength="128" placeholder="变量名，如 API_TOKEN" value="${c.escapeHTML(key)}" />
      <input type="password" class="mono js-agent-env-val" autocomplete="off" placeholder="变量值" value="${c.escapeHTML(value)}" />
      <button type="button" class="btn btn-ghost btn-sm js-remove-env-row">移除</button>`;
    row.querySelector(".js-remove-env-row").addEventListener("click", () => row.remove());
    container.appendChild(row);
  }

  function syncPreserveEnvUI() {
    const preserveCb = $("agent-preserve-env");
    const rowsEl = $("agent-env-rows");
    const addBtn = $("btn-add-agent-env");
    if (!preserveCb || !rowsEl || !addBtn) return;
    const locked = editingAgentHasEnv && preserveCb.checked;
    rowsEl.classList.toggle("hidden", locked);
    addBtn.disabled = locked;
  }

  function openAgentModal(existing) {
    const c = core();
    if (!c) return;
    c.hideError("agent-form-error");
    const isEdit = Boolean(existing);

    $("modal-agent-title").textContent = isEdit ? "编辑 Agent 角色" : "新建 Agent 角色";
    $("btn-save-agent").textContent = isEdit ? "保存修改" : "创建角色";
    $("agent-id").value = isEdit ? existing.id : "";
    $("agent-name").value = isEdit ? existing.name : "";
    $("agent-model").value = isEdit ? (existing.model || "") : "";
    $("agent-description").value = isEdit ? (existing.description || "") : "";
    $("agent-instructions").value = isEdit ? (existing.instructions || "") : "";

    renderAgentSkillChecklist(isEdit ? existing.skill_ids : []);

    const envKeys = isEdit ? (existing.env_keys || []) : [];
    editingAgentHasEnv = isEdit && envKeys.length > 0;
    const preserveBox = $("agent-preserve-env-box");
    const preserveCb = $("agent-preserve-env");
    $("agent-env-rows").innerHTML = "";

    if (editingAgentHasEnv) {
      preserveBox.classList.remove("hidden");
      preserveCb.checked = true;
      $("agent-preserve-env-text").textContent = `保留已保存的加密变量不变（${envKeys.join(", ")}）；取消勾选可重新填写或清空`;
    } else {
      preserveBox.classList.add("hidden");
      preserveCb.checked = false;
    }
    syncPreserveEnvUI();

    c.openModal("modal-agent");
    $("agent-name").focus();
  }

  async function handleAgentSubmit(e) {
    e.preventDefault();
    const c = core();
    if (!c) return;
    c.hideError("agent-form-error");

    const id = $("agent-id").value.trim();
    const skillIds = Array.from(document.querySelectorAll(".js-agent-skill-cb:checked")).map((el) => el.value);
    const preserveEnv = editingAgentHasEnv && $("agent-preserve-env").checked;

    const payload = {
      name: $("agent-name").value.trim(),
      model: $("agent-model").value.trim(),
      description: $("agent-description").value.trim(),
      instructions: $("agent-instructions").value,
      skill_ids: skillIds,
      preserve_env: preserveEnv,
    };

    if (!preserveEnv) {
      const envMap = {};
      const rows = $("agent-env-rows").querySelectorAll(".env-kv-row");
      for (const row of rows) {
        const k = row.querySelector(".js-agent-env-key").value.trim();
        const v = row.querySelector(".js-agent-env-val").value;
        if (!k && !v) continue;
        if (!k) {
          c.showError("agent-form-error", "存在未填写变量名的环境变量行，请补全或移除");
          return;
        }
        envMap[k] = v;
      }
      if (Object.keys(envMap).length > 0) {
        payload.env = envMap;
      }
    }

    const btn = $("btn-save-agent");
    btn.disabled = true;
    try {
      if (id) {
        await c.apiRequest("PUT", `/api/agents/${encodeURIComponent(id)}`, payload);
        c.showToast("Agent 角色已更新", "success");
      } else {
        await c.apiRequest("POST", "/api/agents", payload);
        c.showToast("Agent 角色已创建", "success");
      }
      c.closeAllModals();
      await loadAgentsAndSkills();
    } catch (err) {
      c.showError("agent-form-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  // ===== 技能包 (SKILL.md) =====
  function renderSkills() {
    const c = core();
    const container = $("skills-container");
    if (!container || !c) return;

    if (skills.length === 0) {
      container.innerHTML = `<div class="empty-state">还没有技能包。点右上角「新建技能包」，把团队规范或领域操作手册写成 SKILL.md 挂载进沙箱。</div>`;
      return;
    }

    container.innerHTML = skills.map((sk) => {
      const statusBadge = sk.enabled
        ? `<span class="badge badge-success"><span class="dot"></span>已启用</span>`
        : `<span class="badge badge-neutral"><span class="dot"></span>已停用</span>`;
      const toggleLabel = sk.enabled ? "停用" : "启用";
      return `
        <div class="row-item">
          <div class="row-main">
            <div class="row-title-line">
              <span class="code-chip env-key-chip">${c.escapeHTML(sk.name)}</span>
              ${statusBadge}
            </div>
            <div class="agent-desc-text">${c.escapeHTML(sk.description)}</div>
            <div class="row-meta">
              <span class="mono">${c.escapeHTML(formatBytes(new Blob([sk.content || ""]).size))}</span>
              <span>更新于 ${c.escapeHTML(c.formatTime(sk.updated_at))}</span>
            </div>
          </div>
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-sm js-toggle-skill" data-id="${c.escapeHTML(sk.id)}">${toggleLabel}</button>
            <button type="button" class="btn btn-secondary btn-sm js-edit-skill" data-id="${c.escapeHTML(sk.id)}">编辑</button>
            <button type="button" class="btn btn-danger-outline btn-sm js-del-skill" data-id="${c.escapeHTML(sk.id)}">删除</button>
          </div>
        </div>`;
    }).join("");

    container.querySelectorAll(".js-toggle-skill").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const target = skills.find((s) => s.id === btn.dataset.id);
        if (!target) return;
        btn.disabled = true;
        try {
          await c.apiRequest("PUT", `/api/skills/${encodeURIComponent(target.id)}`, {
            enabled: !target.enabled,
          });
          c.showToast(target.enabled ? `已停用技能包 ${target.name}` : `已启用技能包 ${target.name}`, "success");
          await loadAgentsAndSkills();
        } catch (err) {
          c.showToast(err.message, "error");
        } finally {
          btn.disabled = false;
        }
      });
    });

    container.querySelectorAll(".js-edit-skill").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = skills.find((s) => s.id === btn.dataset.id);
        if (target) openSkillModal(target);
      });
    });

    container.querySelectorAll(".js-del-skill").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = skills.find((s) => s.id === btn.dataset.id);
        if (!target) return;
        c.openConfirm({
          title: "删除技能包",
          desc: `确定删除技能包「${target.name}」？删除后将不再挂载到任何沙箱中。`,
          okText: "确认删除",
          onConfirm: async () => {
            await c.apiRequest("DELETE", `/api/skills/${encodeURIComponent(target.id)}`);
            c.showToast(`技能包 ${target.name} 已删除`, "success");
            await loadAgentsAndSkills();
          },
        });
      });
    });
  }

  function updateSkillSlugHint() {
    const hint = $("skill-name-hint");
    const val = ($("skill-name")?.value || "").trim();
    if (!hint) return;
    if (!val) {
      hint.textContent = "2~64 位小写字母、数字或连字符（如 data-analyst）。";
      hint.className = "field-hint";
    } else if (/^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$/.test(val)) {
      hint.textContent = "标识格式合法。";
      hint.className = "field-hint field-hint-ok";
    } else {
      hint.textContent = "须为 2~64 位小写字母、数字或连字符，且不能以连字符开头或结尾。";
      hint.className = "field-hint field-hint-warn";
    }
  }

  function openSkillModal(existing) {
    const c = core();
    if (!c) return;
    c.hideError("skill-form-error");
    const isEdit = Boolean(existing);
    $("modal-skill-title").textContent = isEdit ? "编辑技能包" : "新建技能包";
    $("btn-save-skill").textContent = isEdit ? "保存修改" : "保存技能包";
    $("skill-id").value = isEdit ? existing.id : "";
    $("skill-name").value = isEdit ? existing.name : "";
    $("skill-description").value = isEdit ? existing.description : "";
    $("skill-content").value = isEdit ? existing.content : "";
    $("skill-enabled").checked = isEdit ? Boolean(existing.enabled) : true;
    updateSkillSlugHint();
    c.openModal("modal-skill");
    $("skill-name").focus();
  }

  async function handleSkillSubmit(e) {
    e.preventDefault();
    const c = core();
    if (!c) return;
    c.hideError("skill-form-error");

    const id = $("skill-id").value.trim();
    const payload = {
      name: $("skill-name").value.trim(),
      description: $("skill-description").value.trim(),
      content: $("skill-content").value,
      enabled: $("skill-enabled").checked,
    };

    const btn = $("btn-save-skill");
    btn.disabled = true;
    try {
      if (id) {
        await c.apiRequest("PUT", `/api/skills/${encodeURIComponent(id)}`, payload);
        c.showToast("技能包已更新", "success");
      } else {
        await c.apiRequest("POST", "/api/skills", payload);
        c.showToast("技能包已创建", "success");
      }
      c.closeAllModals();
      await loadAgentsAndSkills();
    } catch (err) {
      c.showError("skill-form-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function resetState() {
    agents = [];
    skills = [];
    agentsLoaded = false;
    fileState.sandboxId = "";
    fileState.dir = "";
    fileState.entries = [];
    const agEl = $("agents-container");
    if (agEl) agEl.innerHTML = "";
    const skEl = $("skills-container");
    if (skEl) skEl.innerHTML = "";
  }

  function bindEvents() {
    $("btn-files-up")?.addEventListener("click", () => {
      if (fileState.dir) loadSandboxFiles(parentDir(fileState.dir));
    });
    $("btn-files-refresh")?.addEventListener("click", () => loadSandboxFiles(fileState.dir));
    $("btn-upload-sandbox-files")?.addEventListener("click", () => {
      $("sandbox-file-upload-input")?.click();
    });
    $("sandbox-file-upload-input")?.addEventListener("change", (e) => {
      handleUploadFiles(e.target.files);
    });

    $("btn-refresh-agents")?.addEventListener("click", loadAgentsAndSkills);
    $("btn-refresh-skills")?.addEventListener("click", loadAgentsAndSkills);
    $("btn-new-agent")?.addEventListener("click", () => openAgentModal(null));
    $("btn-new-skill")?.addEventListener("click", () => openSkillModal(null));

    $("btn-add-agent-env")?.addEventListener("click", () => appendAgentEnvRow("", ""));
    $("agent-preserve-env")?.addEventListener("change", syncPreserveEnvUI);
    $("form-agent")?.addEventListener("submit", handleAgentSubmit);

    $("skill-name")?.addEventListener("input", updateSkillSlugHint);
    $("form-skill")?.addEventListener("submit", handleSkillSubmit);
  }

  window.ASGFilesAgentsPanel = {
    load: loadAgentsAndSkills,
    reset: resetState,
    openSandboxFiles,
    populateKeyAgentSelect,
  };

  bindEvents();
})();
