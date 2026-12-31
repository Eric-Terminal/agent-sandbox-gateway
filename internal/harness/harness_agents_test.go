package harness

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
)

func uploadTestFileMultipart(t *testing.T, mux *http.ServeMux, apiKey, filename, purpose, content string) openAIFileObject {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatalf("创建表单文件字段失败: %v", err)
	}
	_, _ = io.WriteString(fw, content)
	if purpose != "" {
		_ = mw.WriteField("purpose", purpose)
	}
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/v1/files", &body)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("上传 /v1/files 失败: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var out openAIFileObject
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("解析 /v1/files 响应失败: %v", err)
	}
	return out
}

// TestFilesContainersAndChatAttachments 验证 /v1/files、/v1/containers 文件读写列表，以及聊天内嵌 Base64 附件自动落盘与转写。
func TestFilesContainersAndChatAttachments(t *testing.T) {
	var mu sync.Mutex
	var lastRawPayload map[string]json.RawMessage
	var lastMessages []model.ChatMessage

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var rawMap map[string]json.RawMessage
		_ = json.Unmarshal(raw, &rawMap)
		var parsed struct {
			Messages []model.ChatMessage `json:"messages"`
		}
		_ = json.Unmarshal(raw, &parsed)
		mu.Lock()
		lastRawPayload = rawMap
		lastMessages = parsed.Messages
		mu.Unlock()

		writeJSON(w, http.StatusOK, map[string]any{
			"id": "up-att", "model": "gpt-test", "created": 1700003001,
			"choices": []map[string]any{{
				"index": 0, "finish_reason": "stop",
				"message": map[string]any{"role": "assistant", "content": "已收到沙箱附件路径"},
			}},
		})
	}))
	defer upstream.Close()

	_, mux, repo, sbx, _ := setupTestEnv(t, upstream.URL, "https://gateway.example.com")

	// 1. /v1/files 上传、列表、详情与内容下载
	csvData := "month,sales\nJan,120\nFeb,180\n"
	fObj := uploadTestFileMultipart(t, mux, "ek_active_key", "sales.csv", "assistants", csvData)
	if !strings.HasPrefix(fObj.ID, "file_") || fObj.Filename != "sales.csv" || fObj.Bytes != int64(len(csvData)) {
		t.Fatalf("文件上传返回元数据不符: %+v", fObj)
	}

	reqContent := httptest.NewRequest(http.MethodGet, "/v1/files/"+fObj.ID+"/content", nil)
	reqContent.Header.Set("Authorization", "Bearer ek_active_key")
	recContent := httptest.NewRecorder()
	mux.ServeHTTP(recContent, reqContent)
	if recContent.Code != http.StatusOK || recContent.Body.String() != csvData {
		t.Fatalf("下载 /v1/files/{id}/content 不符: code=%d body=%q", recContent.Code, recContent.Body.String())
	}

	// 2. /v1/containers 创建并自动拷贝 file_ids，支持 multipart 上传、列表、下载与删除
	cReq := httptest.NewRequest(http.MethodPost, "/v1/containers", strings.NewReader(`{"name":"analytics","file_ids":["`+fObj.ID+`"]}`))
	cReq.Header.Set("Authorization", "Bearer ek_active_key")
	cRec := httptest.NewRecorder()
	mux.ServeHTTP(cRec, cReq)
	if cRec.Code != http.StatusOK {
		t.Fatalf("创建容器失败: code=%d body=%s", cRec.Code, cRec.Body.String())
	}
	var cObj openAIContainerObject
	_ = json.Unmarshal(cRec.Body.Bytes(), &cObj)
	if cObj.ID == "" || cObj.Object != "container" {
		t.Fatalf("容器返回对象异常: %+v", cObj)
	}

	// multipart 直接上传到容器指定路径
	var mpBody bytes.Buffer
	mw := multipart.NewWriter(&mpBody)
	fw, _ := mw.CreateFormFile("file", "notes.txt")
	_, _ = io.WriteString(fw, "hello container")
	_ = mw.WriteField("path", "uploads/custom_notes.txt")
	_ = mw.Close()

	upCReq := httptest.NewRequest(http.MethodPost, "/v1/containers/"+cObj.ID+"/files", &mpBody)
	upCReq.Header.Set("Authorization", "Bearer ek_active_key")
	upCReq.Header.Set("Content-Type", mw.FormDataContentType())
	upCRec := httptest.NewRecorder()
	mux.ServeHTTP(upCRec, upCReq)
	if upCRec.Code != http.StatusOK || !strings.Contains(upCRec.Body.String(), "uploads/custom_notes.txt") {
		t.Fatalf("向容器上传文件失败: code=%d body=%s", upCRec.Code, upCRec.Body.String())
	}

	listCReq := httptest.NewRequest(http.MethodGet, "/v1/containers/"+cObj.ID+"/files?path=uploads", nil)
	listCReq.Header.Set("Authorization", "Bearer ek_active_key")
	listCRec := httptest.NewRecorder()
	mux.ServeHTTP(listCRec, listCReq)
	if listCRec.Code != http.StatusOK || !strings.Contains(listCRec.Body.String(), "sales.csv") || !strings.Contains(listCRec.Body.String(), "custom_notes.txt") {
		t.Fatalf("列出容器文件缺少预期项: code=%d body=%s", listCRec.Code, listCRec.Body.String())
	}

	dlCReq := httptest.NewRequest(http.MethodGet, "/v1/containers/"+cObj.ID+"/files/content?path=uploads/sales.csv", nil)
	dlCReq.Header.Set("Authorization", "Bearer ek_active_key")
	dlCRec := httptest.NewRecorder()
	mux.ServeHTTP(dlCRec, dlCReq)
	if dlCRec.Code != http.StatusOK || dlCRec.Body.String() != csvData {
		t.Fatalf("下载容器内文件失败: code=%d body=%q", dlCRec.Code, dlCRec.Body.String())
	}

	delCFReq := httptest.NewRequest(http.MethodDelete, "/v1/containers/"+cObj.ID+"/files?path=uploads/custom_notes.txt", nil)
	delCFReq.Header.Set("Authorization", "Bearer ek_active_key")
	delCFRec := httptest.NewRecorder()
	mux.ServeHTTP(delCFRec, delCFReq)
	if delCFRec.Code != http.StatusOK {
		t.Fatalf("删除容器内文件失败: code=%d body=%s", delCFRec.Code, delCFRec.Body.String())
	}

	// 3. 普通 /v1/chat/completions 携带内嵌 Base64 file 块 + image_url 块 + 顶层 file_ids
	inlineCSV := "id,val\n1,99\n"
	inlineB64 := "data:text/csv;base64," + base64.StdEncoding.EncodeToString([]byte(inlineCSV))
	chatPayload, _ := json.Marshal(map[string]any{
		"model":    "gpt-test",
		"stream":   false,
		"file_ids": []string{fObj.ID},
		"messages": []map[string]any{{
			"role": "user",
			"content": []map[string]any{
				{"type": "text", "text": "请分析我拖进来的表格和图片"},
				{"type": "image_url", "image_url": map[string]string{"url": "https://example.com/chart.png"}},
				{"type": "file", "file": map[string]string{"filename": "inline_data.csv", "file_data": inlineB64}},
			},
		}},
	})
	chatReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(chatPayload))
	chatReq.Header.Set("Authorization", "Bearer ek_active_key")
	chatReq.Header.Set("X-Sandbox-ID", cObj.ID)
	chatRec := httptest.NewRecorder()
	mux.ServeHTTP(chatRec, chatReq)
	if chatRec.Code != http.StatusOK {
		t.Fatalf("带附件聊天请求失败: code=%d body=%s", chatRec.Code, chatRec.Body.String())
	}

	// 验证内嵌附件真实落盘到沙箱 /workspace/uploads/inline_data.csv
	readInline, err := sbx.ReadFile(context.Background(), cObj.ID, "uploads/inline_data.csv", 0, 0)
	if err != nil || !strings.Contains(readInline, "1,99") {
		t.Fatalf("内嵌 Base64 附件未正确落盘到沙箱: err=%v content=%q", err, readInline)
	}

	mu.Lock()
	if _, leaked := lastRawPayload["file_ids"]; leaked {
		mu.Unlock()
		t.Fatalf("发往上游的请求体不应泄露顶层 file_ids 字段")
	}
	var userRaw string
	for _, m := range lastMessages {
		if m.Role == "user" {
			userRaw = string(m.Content)
		}
	}
	mu.Unlock()

	if strings.Contains(userRaw, `"type":"file"`) {
		t.Fatalf("发往上游的用户消息不应残留原始 file 块: %s", userRaw)
	}
	if !strings.Contains(userRaw, "/workspace/uploads/inline_data.csv") || !strings.Contains(userRaw, "/workspace/uploads/sales.csv") {
		t.Fatalf("发往上游的用户消息缺少沙箱上传路径提示: %s", userRaw)
	}
	if !strings.Contains(userRaw, `"type":"image_url"`) || !strings.Contains(userRaw, "https://example.com/chart.png") {
		t.Fatalf("发往上游的用户消息必须原样保留 image_url 视觉块: %s", userRaw)
	}

	// 4. 删除 /v1/files/{id} 应清理磁盘文件，删除 /v1/containers/{id} 应销毁容器
	storedMeta, _ := repo.GetUserFile(context.Background(), 1, fObj.ID)
	delFReq := httptest.NewRequest(http.MethodDelete, "/v1/files/"+fObj.ID, nil)
	delFReq.Header.Set("Authorization", "Bearer ek_active_key")
	delFRec := httptest.NewRecorder()
	mux.ServeHTTP(delFRec, delFReq)
	if delFRec.Code != http.StatusOK {
		t.Fatalf("删除 /v1/files/{id} 失败: code=%d", delFRec.Code)
	}
	if storedMeta != nil {
		if _, statErr := os.Stat(storedMeta.StoragePath); !os.IsNotExist(statErr) {
			t.Fatalf("删除文件后宿主机磁盘文件应被清理: %s", storedMeta.StoragePath)
		}
	}

	delCReq := httptest.NewRequest(http.MethodDelete, "/v1/containers/"+cObj.ID, nil)
	delCReq.Header.Set("Authorization", "Bearer ek_active_key")
	delCRec := httptest.NewRecorder()
	mux.ServeHTTP(delCRec, delCReq)
	if delCRec.Code != http.StatusOK {
		t.Fatalf("删除 /v1/containers/{id} 失败: code=%d", delCRec.Code)
	}
}

// TestSandboxPythonAndCodeInterpreterAutoExport 验证 sandbox_python 产物自动签发下载链接，以及 code_interpreter 兼容提取。
func TestSandboxPythonAndCodeInterpreterAutoExport(t *testing.T) {
	var mu sync.Mutex
	var capturedTools []model.ToolDefinition
	var capturedToolOutput string
	step := 0

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []model.ChatMessage    `json:"messages"`
			Tools    []model.ToolDefinition `json:"tools"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		step++
		cur := step
		capturedTools = body.Tools
		for _, m := range body.Messages {
			if m.Role == "tool" && m.Name == ToolSandboxPython {
				capturedToolOutput = extractJSONStringOrText(m.Content)
			}
		}
		mu.Unlock()

		if cur == 1 {
			writeJSON(w, http.StatusOK, map[string]any{
				"id": "up-py-1", "model": "gpt-test", "created": 1700003101,
				"choices": []map[string]any{{
					"index": 0, "finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id": "call_py_1", "type": "function",
							"function": map[string]any{
								"name":      ToolSandboxPython,
								"arguments": `{"code":"import matplotlib.pyplot as plt; plt.savefig('charts/plot.png')"}`,
							},
						}},
					},
				}},
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id": "up-py-2", "model": "gpt-test", "created": 1700003102,
			"choices": []map[string]any{{
				"index": 0, "finish_reason": "stop",
				"message": map[string]any{"role": "assistant", "content": "图表已生成完毕"},
			}},
		})
	}))
	defer upstream.Close()

	_, mux, _, sbx, _ := setupTestEnv(t, upstream.URL, "https://gateway.example.com")

	sbx.onExecPython = func(ctx context.Context, sandboxID string, req sandbox.PythonExecRequest) (*sandbox.PythonExecResult, error) {
		_ = sbx.WriteFile(ctx, sandboxID, "charts/plot.png", "PNG-BINARY-DATA")
		return &sandbox.PythonExecResult{
			Stdout:       "saved chart",
			ResultRepr:   "None",
			CreatedFiles: []string{"charts/plot.png"},
			DurationMS:   25,
		}, nil
	}

	fObj := uploadTestFileMultipart(t, mux, "ek_active_key", "dataset.csv", "assistants", "x,y\n1,2\n")

	reqBody := `{
		"model": "gpt-test",
		"input": "画一张图",
		"tools": [
			{"type": "code_interpreter", "container": {"type": "auto", "file_ids": ["` + fObj.ID + `"]}}
		]
	}`
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(reqBody))
	req.Header.Set("Authorization", "Bearer ek_active_key")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("code_interpreter + sandbox_python 请求失败: code=%d body=%s", rec.Code, rec.Body.String())
	}

	mu.Lock()
	toolsCopy := append([]model.ToolDefinition(nil), capturedTools...)
	toolOut := capturedToolOutput
	mu.Unlock()

	foundPythonTool := false
	for _, td := range toolsCopy {
		if strings.EqualFold(td.Type, "code_interpreter") {
			t.Fatalf("不应将伪内置工具 code_interpreter 原样透传给上游模型")
		}
		if extractToolName(td) == ToolSandboxPython {
			foundPythonTool = true
		}
	}
	if !foundPythonTool {
		t.Fatalf("发往上游的内置工具集中缺少 sandbox_python")
	}

	var pyToolRes struct {
		ExportedFiles []struct {
			Path        string `json:"path"`
			DownloadURL string `json:"download_url"`
		} `json:"exported_files"`
	}
	if err := json.Unmarshal([]byte(toolOut), &pyToolRes); err != nil {
		t.Fatalf("解析 sandbox_python 工具返回失败: %v, raw=%s", err, toolOut)
	}
	if len(pyToolRes.ExportedFiles) != 1 || pyToolRes.ExportedFiles[0].Path != "charts/plot.png" {
		t.Fatalf("sandbox_python 未自动签发新图表下载链接: %+v", pyToolRes)
	}

	// 验证自动签发的 /artifacts/... 链接可直接下载
	dlPath := strings.TrimPrefix(pyToolRes.ExportedFiles[0].DownloadURL, "https://gateway.example.com")
	dlReq := httptest.NewRequest(http.MethodGet, dlPath, nil)
	dlRec := httptest.NewRecorder()
	mux.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK || dlRec.Body.String() != "PNG-BINARY-DATA" {
		t.Fatalf("通过 sandbox_python 自动签名链接下载图表失败: code=%d body=%q", dlRec.Code, dlRec.Body.String())
	}
}

// TestSkillsAgentsModelsAndProgressiveMount 验证 Skills/Agents CRUD、/v1/models 合并 agt_*、
// Agent 指令/模型/加密 Env 合并优先级，以及渐进式目录提示与按需读取 SKILL.md。
func TestSkillsAgentsModelsAndProgressiveMount(t *testing.T) {
	var mu sync.Mutex
	var capturedModel string
	var capturedSysPrompt string
	var capturedSkillContent string
	step := 0

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			writeJSON(w, http.StatusOK, map[string]any{
				"object": "list",
				"data":   []map[string]any{{"id": "base-model-1", "object": "model"}},
			})
			return
		}
		var body struct {
			Model    string              `json:"model"`
			Messages []model.ChatMessage `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		step++
		cur := step
		capturedModel = body.Model
		for _, m := range body.Messages {
			if m.Role == "system" {
				capturedSysPrompt = extractJSONStringOrText(m.Content)
			}
			if m.Role == "tool" && m.Name == ToolSandboxReadFile {
				capturedSkillContent = extractJSONStringOrText(m.Content)
			}
		}
		mu.Unlock()

		switch cur {
		case 1:
			writeJSON(w, http.StatusOK, map[string]any{
				"id": "ag-1", "model": body.Model, "created": 1700003201,
				"choices": []map[string]any{{
					"index": 0, "finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{
							{
								"id": "call_read_skill", "type": "function",
								"function": map[string]any{"name": ToolSandboxReadFile, "arguments": `{"path":".agents/skills/finance-pro/SKILL.md"}`},
							},
							{
								"id": "call_env_check", "type": "function",
								"function": map[string]any{"name": ToolSandboxBash, "arguments": `{"command":"env"}`},
							},
						},
					},
				}},
			})
		default:
			writeJSON(w, http.StatusOK, map[string]any{
				"id": "ag-2", "model": body.Model, "created": 1700003202,
				"choices": []map[string]any{{
					"index": 0, "finish_reason": "stop",
					"message": map[string]any{"role": "assistant", "content": "已按技能包完成分析"},
				}},
			})
		}
	}))
	defer upstream.Close()

	_, mux, repo, sbx, vault := setupTestEnv(t, upstream.URL, "https://gateway.example.com")
	seedEncryptedSandboxEnv(t, repo, vault, 1, "WEB_ONLY", "web_v")
	seedEncryptedSandboxEnv(t, repo, vault, 1, "SHARED_VAR", "from_web")

	// 1. 创建 Skill
	skillSecretBody := "# Finance Pro\nSECRET_SKILL_BODY_ONLY_IN_FILE_98765"
	skReq := httptest.NewRequest(http.MethodPost, "/v1/skills", strings.NewReader(`{
		"name": "finance-pro",
		"description": "财务报表分析方法论",
		"content": "`+strings.ReplaceAll(skillSecretBody, "\n", `\n`)+`"
	}`))
	skReq.Header.Set("Authorization", "Bearer ek_active_key")
	skRec := httptest.NewRecorder()
	mux.ServeHTTP(skRec, skReq)
	if skRec.Code != http.StatusCreated {
		t.Fatalf("创建 Skill 失败: code=%d body=%s", skRec.Code, skRec.Body.String())
	}
	var skillObj model.Skill
	_ = json.Unmarshal(skRec.Body.Bytes(), &skillObj)

	// 2. 创建 Agent 蓝图（含加密 Env 与 SkillIDs）
	agReq := httptest.NewRequest(http.MethodPost, "/v1/agents", strings.NewReader(`{
		"name": "财务分析师",
		"description": "专注财报透视",
		"model": "deepseek-reasoner",
		"instructions": "你是一名严谨的财务分析专家。",
		"skill_ids": ["`+skillObj.ID+`"],
		"env": {"AGENT_ONLY": "agent_secret_val", "SHARED_VAR": "from_agent"}
	}`))
	agReq.Header.Set("Authorization", "Bearer ek_active_key")
	agRec := httptest.NewRecorder()
	mux.ServeHTTP(agRec, agReq)
	if agRec.Code != http.StatusCreated {
		t.Fatalf("创建 Agent 失败: code=%d body=%s", agRec.Code, agRec.Body.String())
	}
	var agentObj model.AgentProfile
	_ = json.Unmarshal(agRec.Body.Bytes(), &agentObj)
	if !strings.HasPrefix(agentObj.ID, "agt_") {
		t.Fatalf("Agent ID 前缀应为 agt_，实际=%q", agentObj.ID)
	}

	// 3. 验证 /v1/models 合并出现 agt_... 与上游模型
	mReq := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	mReq.Header.Set("Authorization", "Bearer ek_active_key")
	mRec := httptest.NewRecorder()
	mux.ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusOK || !strings.Contains(mRec.Body.String(), agentObj.ID) || !strings.Contains(mRec.Body.String(), "base-model-1") || !strings.Contains(mRec.Body.String(), "agent-profile") {
		t.Fatalf("/v1/models 未正确合并 Agent 蓝图: code=%d body=%s", mRec.Code, mRec.Body.String())
	}

	// 4. 直接把 model 指定为 agt_... 发起对话，并传入请求级 sandbox_env 验证三层优先级
	chatReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{
		"model": "`+agentObj.ID+`",
		"stream": false,
		"sandbox_env": {"REQ_ONLY": "req_v"},
		"messages": [{"role": "user", "content": "帮我分析 Q3 财报"}]
	}`))
	chatReq.Header.Set("Authorization", "Bearer ek_active_key")
	chatRec := httptest.NewRecorder()
	mux.ServeHTTP(chatRec, chatReq)
	if chatRec.Code != http.StatusOK {
		t.Fatalf("使用 Agent 模型对话失败: code=%d body=%s", chatRec.Code, chatRec.Body.String())
	}

	mu.Lock()
	gotModel := capturedModel
	gotSys := capturedSysPrompt
	gotSkillRead := capturedSkillContent
	mu.Unlock()

	if gotModel != "deepseek-reasoner" {
		t.Fatalf("发往上游的 model 应被替换为 Agent 底层模型 deepseek-reasoner，实际=%q", gotModel)
	}
	if !strings.Contains(gotSys, "你是一名严谨的财务分析专家。") {
		t.Fatalf("System Prompt 缺少 Agent Instructions: %q", gotSys)
	}
	if !strings.Contains(gotSys, "- finance-pro (/workspace/.agents/skills/finance-pro/SKILL.md): 财务报表分析方法论") {
		t.Fatalf("System Prompt 缺少渐进式 Skills 目录清单: %q", gotSys)
	}
	if strings.Contains(gotSys, "SECRET_SKILL_BODY_ONLY_IN_FILE_98765") {
		t.Fatalf("禁止将 SKILL.md 全文硬塞进 System Prompt，实际=%q", gotSys)
	}
	if strings.Contains(gotSys, "agent_secret_val") {
		t.Fatalf("禁止将 Agent 加密环境变量明文泄露至 System Prompt")
	}
	if !strings.Contains(gotSkillRead, "SECRET_SKILL_BODY_ONLY_IN_FILE_98765") {
		t.Fatalf("沙箱未自动挂载 SKILL.md 或读取失败，实际=%q", gotSkillRead)
	}

	sbx.mu.Lock()
	defer sbx.mu.Unlock()
	if len(sbx.execRequests) != 1 {
		t.Fatalf("预期 1 次 sandbox_bash Exec，实际=%d", len(sbx.execRequests))
	}
	wantEnv := []string{
		"AGENT_ONLY=agent_secret_val",
		"REQ_ONLY=req_v",
		"SHARED_VAR=from_agent",
		"WEB_ONLY=web_v",
	}
	if !reflect.DeepEqual(sbx.execRequests[0].Env, wantEnv) {
		t.Fatalf("环境变量三层优先级不符\n预期: %v\n实际: %v", wantEnv, sbx.execRequests[0].Env)
	}
}
