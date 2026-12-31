package web

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

func registerTwoUsersForTest(t *testing.T, env *testEnv) (aliceID int64, aliceCookie *http.Cookie, bobID int64, bobCookie *http.Cookie) {
	t.Helper()
	regA := env.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username": "alice_admin",
		"password": "StrongPassword123!",
	}, nil, true)
	if regA.Code != http.StatusCreated {
		t.Fatalf("注册首个管理员失败: %d %s", regA.Code, regA.Body.String())
	}
	aliceCookie = findSessionCookie(t, regA)
	var aResp struct {
		User model.User `json:"user"`
	}
	_ = json.Unmarshal(regA.Body.Bytes(), &aResp)
	aliceID = aResp.User.ID

	invRR := env.doJSON(t, http.MethodPost, "/api/admin/invites", map[string]any{
		"note":                     "给 Bob",
		"max_uses":                 1,
		"max_concurrent_sandboxes": 3,
		"expires_in_hours":         24,
	}, aliceCookie, true)
	if invRR.Code != http.StatusCreated {
		t.Fatalf("生成邀请码失败: %d %s", invRR.Code, invRR.Body.String())
	}
	var invResp struct {
		Invite model.InviteCode `json:"invite"`
	}
	_ = json.Unmarshal(invRR.Body.Bytes(), &invResp)

	regB := env.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username":    "bob_user",
		"password":    "StrongPassword123!",
		"invite_code": invResp.Invite.Code,
	}, nil, true)
	if regB.Code != http.StatusCreated {
		t.Fatalf("Bob 注册失败: %d %s", regB.Code, regB.Body.String())
	}
	bobCookie = findSessionCookie(t, regB)
	var bResp struct {
		User model.User `json:"user"`
	}
	_ = json.Unmarshal(regB.Body.Bytes(), &bResp)
	bobID = bResp.User.ID
	return aliceID, aliceCookie, bobID, bobCookie
}

func doMultipartUpload(t *testing.T, env *testEnv, target string, cookie *http.Cookie, withCSRF bool, relPath, filename string, content []byte) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if relPath != "" {
		if err := writer.WriteField("path", relPath); err != nil {
			t.Fatalf("写入 path 字段失败: %v", err)
		}
	}
	part, err := writer.CreateFormFile("file", filename)
	if err != nil {
		t.Fatalf("创建 file 表单段失败: %v", err)
	}
	if _, err := part.Write(content); err != nil {
		t.Fatalf("写入文件内容失败: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("关闭 multipart writer 失败: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, target, &body)
	req.Host = "gateway.example.com"
	req.Header.Set("Content-Type", writer.FormDataContentType())
	if withCSRF {
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rr := httptest.NewRecorder()
	env.mux.ServeHTTP(rr, req)
	return rr
}

func TestSandboxFilesManagerAndIsolation(t *testing.T) {
	env := newTestEnv(t)
	aliceID, aliceCookie, _, bobCookie := registerTwoUsersForTest(t, env)

	wsDir := t.TempDir()
	now := time.Now().UTC()
	sbInfo := model.SandboxInfo{
		ID:           "sbx_alice_files",
		UserID:       aliceID,
		State:        model.SandboxHot,
		WorkspaceDir: wsDir,
		DiskQuotaMB:  512,
		LastActiveAt: now,
		CreatedAt:    now,
	}
	_ = env.repo.UpsertSandbox(context.Background(), &sbInfo)
	env.sbx.items[sbInfo.ID] = sbInfo

	// 1. 缺少 CSRF 头上传被 403 拒绝
	noCSRF := doMultipartUpload(t, env, "/api/sandboxes/sbx_alice_files/files", aliceCookie, false, "", "report.csv", []byte("a,b\n1,2\n"))
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("缺少 CSRF 头上传期望 403，实际 %d", noCSRF.Code)
	}

	// 2. 不传 path 默认存入 uploads/<干净文件名>
	csvPayload := []byte("city,sales\nShanghai,120\nBeijing,98\n")
	upDefault := doMultipartUpload(t, env, "/api/sandboxes/sbx_alice_files/files", aliceCookie, true, "", "report.csv", csvPayload)
	if upDefault.Code != http.StatusCreated {
		t.Fatalf("默认路径上传失败: %d %s", upDefault.Code, upDefault.Body.String())
	}
	var upResp struct {
		Path string `json:"path"`
		Size int64  `json:"size"`
	}
	if err := json.Unmarshal(upDefault.Body.Bytes(), &upResp); err != nil {
		t.Fatalf("解析上传响应失败: %v", err)
	}
	if upResp.Path != "uploads/report.csv" || upResp.Size != int64(len(csvPayload)) {
		t.Fatalf("默认上传路径或大小不符: %+v", upResp)
	}

	// 3. 指定目录路径上传
	upSub := doMultipartUpload(t, env, "/api/sandboxes/sbx_alice_files/files", aliceCookie, true, "docs/readme.txt", "readme.txt", []byte("hello sandbox"))
	if upSub.Code != http.StatusCreated {
		t.Fatalf("指定路径上传失败: %d %s", upSub.Code, upSub.Body.String())
	}

	// 4. 列表查询根目录与子目录 uploads
	listRoot := env.doJSON(t, http.MethodGet, "/api/sandboxes/sbx_alice_files/files", nil, aliceCookie, false)
	if listRoot.Code != http.StatusOK {
		t.Fatalf("列出根目录失败: %d %s", listRoot.Code, listRoot.Body.String())
	}
	var listResp struct {
		Dir   string                     `json:"dir"`
		Files []model.ContainerFileEntry `json:"files"`
	}
	if err := json.Unmarshal(listRoot.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("解析目录响应失败: %v", err)
	}
	if len(listResp.Files) != 2 {
		t.Fatalf("期望根目录有 2 个子目录 (uploads, docs)，实际 %+v", listResp.Files)
	}

	listUploads := env.doJSON(t, http.MethodGet, "/api/sandboxes/sbx_alice_files/files?dir=uploads", nil, aliceCookie, false)
	if listUploads.Code != http.StatusOK {
		t.Fatalf("列出 uploads 子目录失败: %d %s", listUploads.Code, listUploads.Body.String())
	}
	if err := json.Unmarshal(listUploads.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("解析 uploads 响应失败: %v", err)
	}
	if len(listResp.Files) != 1 || listResp.Files[0].Path != "uploads/report.csv" || listResp.Files[0].Size != int64(len(csvPayload)) {
		t.Fatalf("uploads 子目录内容不符合预期: %+v", listResp.Files)
	}

	// 5. 下载文件并校验安全响应头与字节完全一致
	dlRR := env.doJSON(t, http.MethodGet, "/api/sandboxes/sbx_alice_files/files/download?path="+url.QueryEscape("uploads/report.csv"), nil, aliceCookie, false)
	if dlRR.Code != http.StatusOK {
		t.Fatalf("下载文件失败: %d %s", dlRR.Code, dlRR.Body.String())
	}
	if !bytes.Equal(dlRR.Body.Bytes(), csvPayload) {
		t.Fatalf("下载内容不一致: got=%q want=%q", dlRR.Body.String(), string(csvPayload))
	}
	if cd := dlRR.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") || !strings.Contains(cd, `filename="report.csv"`) {
		t.Fatalf("Content-Disposition 响应头不符合安全要求: %q", cd)
	}
	if nosniff := dlRR.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("X-Content-Type-Options 应为 nosniff，实际 %q", nosniff)
	}

	// 6. 路径穿越拦截返回 400
	escapeRR := env.doJSON(t, http.MethodGet, "/api/sandboxes/sbx_alice_files/files/download?path="+url.QueryEscape("../etc/passwd"), nil, aliceCookie, false)
	if escapeRR.Code != http.StatusBadRequest {
		t.Fatalf("路径穿越应返回 400，实际 %d", escapeRR.Code)
	}

	// 7. 跨用户越权访问他人沙箱文件全部返回 404
	if rr := env.doJSON(t, http.MethodGet, "/api/sandboxes/sbx_alice_files/files", nil, bobCookie, false); rr.Code != http.StatusNotFound {
		t.Fatalf("Bob 列表越权访问 Alice 沙箱应返回 404，实际 %d", rr.Code)
	}
	if rr := doMultipartUpload(t, env, "/api/sandboxes/sbx_alice_files/files", bobCookie, true, "", "evil.txt", []byte("x")); rr.Code != http.StatusNotFound {
		t.Fatalf("Bob 上传越权访问 Alice 沙箱应返回 404，实际 %d", rr.Code)
	}
	if rr := env.doJSON(t, http.MethodGet, "/api/sandboxes/sbx_alice_files/files/download?path=uploads/report.csv", nil, bobCookie, false); rr.Code != http.StatusNotFound {
		t.Fatalf("Bob 下载越权访问 Alice 沙箱应返回 404，实际 %d", rr.Code)
	}
	if rr := env.doJSON(t, http.MethodDelete, "/api/sandboxes/sbx_alice_files/files?path=uploads/report.csv", nil, bobCookie, true); rr.Code != http.StatusNotFound {
		t.Fatalf("Bob 删除越权访问 Alice 沙箱应返回 404，实际 %d", rr.Code)
	}

	// 8. Alice 删除文件后无法再下载
	delRR := env.doJSON(t, http.MethodDelete, "/api/sandboxes/sbx_alice_files/files?path="+url.QueryEscape("uploads/report.csv"), nil, aliceCookie, true)
	if delRR.Code != http.StatusOK {
		t.Fatalf("删除文件失败: %d %s", delRR.Code, delRR.Body.String())
	}
	dlAfterDel := env.doJSON(t, http.MethodGet, "/api/sandboxes/sbx_alice_files/files/download?path="+url.QueryEscape("uploads/report.csv"), nil, aliceCookie, false)
	if dlAfterDel.Code != http.StatusNotFound {
		t.Fatalf("删除后下载应返回 404，实际 %d", dlAfterDel.Code)
	}
}

func TestSkillsCRUDAndValidation(t *testing.T) {
	env := newTestEnv(t)
	_, aliceCookie, _, bobCookie := registerTwoUsersForTest(t, env)

	// 非法 slug 全部返回 400
	badNames := []string{"a", "BadSlug", "bad_slug", "-lead", "trail-", "has space"}
	for _, name := range badNames {
		rr := env.doJSON(t, http.MethodPost, "/api/skills", map[string]any{
			"name":        name,
			"description": "测试描述",
			"content":     "# Skill",
		}, aliceCookie, true)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("非法 slug %q 期望 400，实际 %d: %s", name, rr.Code, rr.Body.String())
		}
	}

	// 合法创建技能包
	createRR := env.doJSON(t, http.MethodPost, "/api/skills", map[string]any{
		"name":        "data-analyst",
		"description": "CSV 数据清洗与统计出图规范",
		"content":     "# Data Analyst\n使用 pandas 分析数据。",
		"enabled":     true,
	}, aliceCookie, true)
	if createRR.Code != http.StatusCreated {
		t.Fatalf("创建技能包失败: %d %s", createRR.Code, createRR.Body.String())
	}
	var createResp struct {
		Skill model.Skill `json:"skill"`
	}
	if err := json.Unmarshal(createRR.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("解析技能包响应失败: %v", err)
	}
	sk := createResp.Skill
	if !strings.HasPrefix(sk.ID, "skill_") || sk.Name != "data-analyst" || !sk.Enabled {
		t.Fatalf("技能包字段异常: %+v", sk)
	}

	// 重复名称返回 409
	dupRR := env.doJSON(t, http.MethodPost, "/api/skills", map[string]any{
		"name":        "data-analyst",
		"description": "重复",
		"content":     "# Dup",
	}, aliceCookie, true)
	if dupRR.Code != http.StatusConflict {
		t.Fatalf("同名技能包期望 409，实际 %d", dupRR.Code)
	}

	// 轻量切换启用状态为 false
	toggleRR := env.doJSON(t, http.MethodPut, "/api/skills/"+sk.ID, map[string]any{
		"enabled": false,
	}, aliceCookie, true)
	if toggleRR.Code != http.StatusOK {
		t.Fatalf("切换技能包启用状态失败: %d %s", toggleRR.Code, toggleRR.Body.String())
	}
	var updResp struct {
		Skill model.Skill `json:"skill"`
	}
	_ = json.Unmarshal(toggleRR.Body.Bytes(), &updResp)
	if updResp.Skill.Enabled || updResp.Skill.Name != "data-analyst" {
		t.Fatalf("切换后状态异常: %+v", updResp.Skill)
	}

	// Bob 越权修改/删除 Alice 的技能包返回 404
	if rr := env.doJSON(t, http.MethodPut, "/api/skills/"+sk.ID, map[string]any{"enabled": true}, bobCookie, true); rr.Code != http.StatusNotFound {
		t.Fatalf("Bob 修改 Alice 技能包期望 404，实际 %d", rr.Code)
	}
	if rr := env.doJSON(t, http.MethodDelete, "/api/skills/"+sk.ID, nil, bobCookie, true); rr.Code != http.StatusNotFound {
		t.Fatalf("Bob 删除 Alice 技能包期望 404，实际 %d", rr.Code)
	}

	// Alice 删除技能包
	delRR := env.doJSON(t, http.MethodDelete, "/api/skills/"+sk.ID, nil, aliceCookie, true)
	if delRR.Code != http.StatusOK {
		t.Fatalf("删除技能包失败: %d %s", delRR.Code, delRR.Body.String())
	}
	listRR := env.doJSON(t, http.MethodGet, "/api/skills", nil, aliceCookie, false)
	var listResp struct {
		Skills []model.Skill `json:"skills"`
	}
	_ = json.Unmarshal(listRR.Body.Bytes(), &listResp)
	if len(listResp.Skills) != 0 {
		t.Fatalf("删除后技能包列表应为空，实际 %+v", listResp.Skills)
	}
}

func TestAgentsCRUDKeyBindingAndAutoUnbind(t *testing.T) {
	env := newTestEnv(t)
	aliceID, aliceCookie, _, bobCookie := registerTwoUsersForTest(t, env)

	// 先创建一个技能包与一个上游渠道
	skRR := env.doJSON(t, http.MethodPost, "/api/skills", map[string]any{
		"name":        "sql-helper",
		"description": "SQL 调优手册",
		"content":     "# SQL Helper\n优先查看索引执行计划。",
	}, aliceCookie, true)
	if skRR.Code != http.StatusCreated {
		t.Fatalf("创建技能包失败: %d %s", skRR.Code, skRR.Body.String())
	}
	var skResp struct {
		Skill model.Skill `json:"skill"`
	}
	_ = json.Unmarshal(skRR.Body.Bytes(), &skResp)

	chRR := env.doJSON(t, http.MethodPost, "/api/channels", map[string]string{
		"name":     "OpenAI",
		"base_url": "https://api.openai.com/v1",
		"api_key":  "sk-secret-channel-0001",
	}, aliceCookie, true)
	if chRR.Code != http.StatusCreated {
		t.Fatalf("创建上游渠道失败: %d %s", chRR.Code, chRR.Body.String())
	}
	var chResp struct {
		Channel model.UpstreamChannel `json:"channel"`
	}
	_ = json.Unmarshal(chRR.Body.Bytes(), &chResp)

	// 校验高危保留环境变量拦截
	badEnvRR := env.doJSON(t, http.MethodPost, "/api/agents", map[string]any{
		"name": "Bad Env Agent",
		"env":  map[string]string{"LD_PRELOAD": "/tmp/evil.so"},
	}, aliceCookie, true)
	if badEnvRR.Code != http.StatusBadRequest {
		t.Fatalf("含高危环境变量创建 Agent 期望 400，实际 %d", badEnvRR.Code)
	}

	// 创建完整 Agent 模板（含 skill_ids 与加密 env）
	secretVal := "db-secret-token-xyz-999"
	createAgRR := env.doJSON(t, http.MethodPost, "/api/agents", map[string]any{
		"name":         "数据分析专家",
		"description":  "处理表格与 SQL 报表",
		"model":        "gpt-4.1",
		"instructions": "请先校验数据完整性再给结论。",
		"skill_ids":    []string{skResp.Skill.ID},
		"env": map[string]string{
			"Z_TOKEN": secretVal,
			"A_MODE":  "strict",
		},
	}, aliceCookie, true)
	if createAgRR.Code != http.StatusCreated {
		t.Fatalf("创建 Agent 失败: %d %s", createAgRR.Code, createAgRR.Body.String())
	}
	if strings.Contains(createAgRR.Body.String(), secretVal) {
		t.Fatalf("Agent 响应绝不能泄露环境变量明文")
	}
	var agResp struct {
		Agent model.AgentProfile `json:"agent"`
	}
	if err := json.Unmarshal(createAgRR.Body.Bytes(), &agResp); err != nil {
		t.Fatalf("解析 Agent 响应失败: %v", err)
	}
	ag := agResp.Agent
	if !strings.HasPrefix(ag.ID, "agt_") || len(ag.SkillIDs) != 1 || ag.SkillIDs[0] != skResp.Skill.ID {
		t.Fatalf("Agent ID 或关联技能包异常: %+v", ag)
	}
	if len(ag.EnvKeys) != 2 || ag.EnvKeys[0] != "A_MODE" || ag.EnvKeys[1] != "Z_TOKEN" {
		t.Fatalf("EnvKeys 应排序为 [A_MODE Z_TOKEN]，实际 %+v", ag.EnvKeys)
	}

	// 核验底层仓库中加密保存的环境变量可正确解密
	storedAg, err := env.repo.GetAgentProfile(context.Background(), aliceID, ag.ID)
	if err != nil {
		t.Fatalf("从仓库读取 Agent 失败: %v", err)
	}
	plainEnvJSON, err := env.vault.DecryptString(storedAg.EncryptedEnvJSON)
	if err != nil || !strings.Contains(plainEnvJSON, secretVal) {
		t.Fatalf("解密 Agent 环境变量失败或内容不符: err=%v json=%q", err, plainEnvJSON)
	}

	// 编辑 Agent 且 preserve_env: true 保留原加密环境变量不变
	updAgRR := env.doJSON(t, http.MethodPut, "/api/agents/"+ag.ID, map[string]any{
		"name":         "数据分析专家 v2",
		"description":  "升级版",
		"model":        "gpt-4.1",
		"instructions": "请输出详细步骤。",
		"skill_ids":    []string{skResp.Skill.ID},
		"preserve_env": true,
	}, aliceCookie, true)
	if updAgRR.Code != http.StatusOK {
		t.Fatalf("编辑 Agent 失败: %d %s", updAgRR.Code, updAgRR.Body.String())
	}
	storedAfterPreserve, _ := env.repo.GetAgentProfile(context.Background(), aliceID, ag.ID)
	if storedAfterPreserve.EncryptedEnvJSON != storedAg.EncryptedEnvJSON || len(storedAfterPreserve.EnvKeys) != 2 {
		t.Fatalf("preserve_env=true 未保留原加密环境变量")
	}

	// Bob 不能将自己的 Key 绑定到 Alice 的 Agent
	bobChRR := env.doJSON(t, http.MethodPost, "/api/channels", map[string]string{
		"name":     "Bob OpenAI",
		"base_url": "https://api.openai.com/v1",
		"api_key":  "sk-bob-secret-0001",
	}, bobCookie, true)
	var bobChResp struct {
		Channel model.UpstreamChannel `json:"channel"`
	}
	_ = json.Unmarshal(bobChRR.Body.Bytes(), &bobChResp)
	crossBindRR := env.doJSON(t, http.MethodPost, "/api/keys", map[string]any{
		"name":       "越权绑定",
		"channel_id": bobChResp.Channel.ID,
		"agent_id":   ag.ID,
	}, bobCookie, true)
	if crossBindRR.Code != http.StatusNotFound {
		t.Fatalf("越权绑定他人 Agent 期望 404，实际 %d", crossBindRR.Code)
	}

	// Alice 生成绑定该 agent_id 的中转 ek_ API Key
	keyRR := env.doJSON(t, http.MethodPost, "/api/keys", map[string]any{
		"name":       "数据分析专用 Key",
		"channel_id": chResp.Channel.ID,
		"agent_id":   ag.ID,
	}, aliceCookie, true)
	if keyRR.Code != http.StatusCreated {
		t.Fatalf("生成绑定 Agent 的 API Key 失败: %d %s", keyRR.Code, keyRR.Body.String())
	}
	var keyResp struct {
		Key      model.GatewayKey `json:"key"`
		PlainKey string           `json:"plain_key"`
	}
	_ = json.Unmarshal(keyRR.Body.Bytes(), &keyResp)
	if !strings.HasPrefix(keyResp.PlainKey, "ek_") || keyResp.Key.AgentID != ag.ID || keyResp.Key.AgentName != "数据分析专家 v2" {
		t.Fatalf("绑定的 Key 字段异常: %+v", keyResp)
	}

	// 删除 Agent 后，原 API Key 自动解绑（AgentID / AgentName 清空）
	delAgRR := env.doJSON(t, http.MethodDelete, "/api/agents/"+ag.ID, nil, aliceCookie, true)
	if delAgRR.Code != http.StatusOK {
		t.Fatalf("删除 Agent 失败: %d %s", delAgRR.Code, delAgRR.Body.String())
	}
	listKeysRR := env.doJSON(t, http.MethodGet, "/api/keys", nil, aliceCookie, false)
	var keysResp struct {
		Keys []model.GatewayKey `json:"keys"`
	}
	_ = json.Unmarshal(listKeysRR.Body.Bytes(), &keysResp)
	if len(keysResp.Keys) != 1 || keysResp.Keys[0].AgentID != "" || keysResp.Keys[0].AgentName != "" {
		t.Fatalf("删除 Agent 后 API Key 未自动解绑: %+v", keysResp.Keys)
	}
}

func TestEmbeddedFilesAgentsAssetAndVersionInjection(t *testing.T) {
	env := newTestEnv(t)

	indexRR := env.doJSON(t, http.MethodGet, "/", nil, nil, false)
	if indexRR.Code != http.StatusOK {
		t.Fatalf("获取控制台首页失败: %d", indexRR.Code)
	}
	html := indexRR.Body.String()
	re := regexp.MustCompile(`/static/files_agents\.js\?v=([0-9a-f]{12})`)
	matches := re.FindStringSubmatch(html)
	if len(matches) != 2 {
		t.Fatalf("首页未正确注入 /static/files_agents.js?v=<hash>")
	}

	assetURL := "/static/files_agents.js?v=" + matches[1]
	jsRR := env.doJSON(t, http.MethodGet, assetURL, nil, nil, false)
	if jsRR.Code != http.StatusOK {
		t.Fatalf("加载嵌入静态文件 %s 失败: %d", assetURL, jsRR.Code)
	}
	if !strings.Contains(jsRR.Body.String(), "ASGFilesAgentsPanel") {
		t.Fatalf("files_agents.js 内容异常")
	}
	if cc := jsRR.Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Fatalf("带正确指纹的静态资源应启用 immutable 缓存，实际 Cache-Control=%q", cc)
	}
}
