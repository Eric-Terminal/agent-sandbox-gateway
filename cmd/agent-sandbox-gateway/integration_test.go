package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/harness"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/netguard"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/web"
)

// testPassthroughRouter 在端到端集成测试中允许连接本地 127.0.0.1 httptest TLS 模拟上游大模型服务，
// 同时依然对非测试端口保留完整的 ValidateUpstreamBaseURL 格式校验。
type testPassthroughRouter struct {
	allowedHost string
	realRouter  *netguard.SafeRouter
	tlsClient   *http.Client
}

func (r *testPassthroughRouter) NewSafeHTTPClient(timeout time.Duration) *http.Client {
	cp := *r.tlsClient
	cp.Timeout = timeout
	return &cp
}

func (r *testPassthroughRouter) ValidateUpstreamBaseURL(rawURL string) error {
	if strings.HasPrefix(rawURL, "https://"+r.allowedHost) {
		return nil
	}
	return r.realRouter.ValidateUpstreamBaseURL(rawURL)
}

// TestFullStackEndToEnd 串联真实的 SQLiteStore、Vault、DockerManager、ConsoleServer 与 HarnessServer，
// 验证「注册 -> 审批激活 -> 配置加密上游渠道 -> 签发 ek_ 密钥 -> 首轮流式沙箱执行与产物签名下载 -> 次轮无状态客户端自动水合还原轨迹并复用同一沙箱」完整闭环。
func TestFullStackEndToEnd(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. 启动模拟 Docker Engine API 服务（在真实宿主机 workspace 目录上落盘并模拟 exec 回显）
	var (
		dockerMu       sync.Mutex
		createdBinds   = make(map[string]string) // containerID -> hostWorkspaceDir
		containerCount int
	)
	dockerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/networks/"):
			_, _ = w.Write([]byte(`{"Id":"net_1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
			var body struct {
				HostConfig struct {
					Runtime string   `json:"Runtime"`
					Binds   []string `json:"Binds"`
				} `json:"HostConfig"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.HostConfig.Runtime != "runsc" {
				t.Errorf("期望容器 Runtime 为 runsc，实际为 %q", body.HostConfig.Runtime)
			}
			dockerMu.Lock()
			containerCount++
			cid := fmt.Sprintf("cntr_e2e_%d", containerCount)
			if len(body.HostConfig.Binds) > 0 {
				parts := strings.Split(body.HostConfig.Binds[0], ":")
				createdBinds[cid] = parts[0]
			}
			dockerMu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"Id":%q}`, cid)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/json") && strings.HasPrefix(r.URL.Path, "/containers/"):
			cid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/json")
			_, _ = fmt.Fprintf(w, `{"Id":%q,"Name":"/asg","State":{"Running":true,"Paused":false,"Pid":1234},"NetworkSettings":{"Networks":{"sandbox_net":{"IPAddress":"172.28.0.10"}}}}`, cid)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/exec"):
			cid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/exec")
			var execBody struct {
				Env []string `json:"Env"`
			}
			_ = json.NewDecoder(r.Body).Decode(&execBody)
			wantEnv := "DEPLOY_STAGE=prod|REQ_TRACE_ID=trace_007|WEB_API_TOKEN=web_secret_999"
			if gotEnv := strings.Join(execBody.Env, "|"); gotEnv != wantEnv {
				t.Errorf("Docker Exec 动态环境变量合并结果不符: got=%q want=%q", gotEnv, wantEnv)
			}
			dockerMu.Lock()
			ws := createdBinds[cid]
			dockerMu.Unlock()
			// 在工作区真实生成一个产物文件，供后续 sandbox_export_file 和 /artifacts 下载校验
			if ws != "" {
				_ = os.WriteFile(filepath.Join(ws, "result.txt"), []byte("sandbox-artifact-ok"), 0o644)
			}
			_, _ = w.Write([]byte(`{"Id":"exec_1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/exec/exec_1/start":
			w.Header().Set("Content-Type", "application/vnd.docker.raw-stream")
			payload := []byte("EXEC_STDOUT_MARKER_42\n")
			hdr := make([]byte, 8)
			hdr[0] = 1 // stdout
			binary.BigEndian.PutUint32(hdr[4:], uint32(len(payload)))
			_, _ = w.Write(hdr)
			_, _ = w.Write(payload)
		case r.Method == http.MethodGet && r.URL.Path == "/exec/exec_1/json":
			_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/containers/"):
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer dockerSrv.Close()

	// 2. 启动模拟上游 HTTPS 大模型服务，记录每轮收到的真实 messages 以验证第二轮水合展开
	var (
		upMu             sync.Mutex
		upstreamCallStep int
		turn2Received    []model.ChatMessage
	)
	upstreamLLM := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-friend-real-secret-key" {
			http.Error(w, "upstream unauthorized", http.StatusUnauthorized)
			return
		}
		rawReqBody, _ := io.ReadAll(r.Body)
		if strings.Contains(string(rawReqBody), `"sandbox_env"`) {
			t.Errorf("严重漏洞：网关私有的 sandbox_env 字段泄漏到了上游大模型请求体中")
		}
		if strings.Contains(string(rawReqBody), "web_secret_999") || strings.Contains(string(rawReqBody), "trace_007") {
			t.Errorf("严重安全漏洞：沙箱环境变量的明文值泄漏到了发往上游大模型的上下文中！")
		}
		if !strings.Contains(string(rawReqBody), "WEB_API_TOKEN") {
			t.Errorf("上游大模型系统提示词未包含控制台预设环境变量名 WEB_API_TOKEN")
		}
		var req struct {
			Messages []model.ChatMessage `json:"messages"`
			Stream   bool                `json:"stream"`
		}
		_ = json.Unmarshal(rawReqBody, &req)

		upMu.Lock()
		upstreamCallStep++
		step := upstreamCallStep
		if step == 4 {
			turn2Received = req.Messages
		}
		upMu.Unlock()

		if step <= 3 && !strings.Contains(string(rawReqBody), "REQ_TRACE_ID") {
			t.Errorf("Turn 1 上游系统提示词未包含请求级环境变量名 REQ_TRACE_ID")
		}
		if step == 4 && strings.Contains(string(rawReqBody), "REQ_TRACE_ID") {
			t.Errorf("Turn 2 未传请求级环境变量 REQ_TRACE_ID，不应跨请求残留")
		}

		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)

		switch step {
		case 1:
			// 第 1 轮第 1 步：模型要求调用 sandbox_bash
			_, _ = io.WriteString(w, `data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_bash_1","type":"function","function":{"name":"sandbox_bash","arguments":"{\"command\":\"echo 42 > result.txt\"}"}}]},"finish_reason":"tool_calls"}]}`+"\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		case 2:
			// 第 1 轮第 2 步：收到 bash 结果后，模型要求调用 sandbox_export_file 导出 result.txt
			_, _ = io.WriteString(w, `data: {"id":"c2","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_exp_1","type":"function","function":{"name":"sandbox_export_file","arguments":"{\"path\":\"result.txt\"}"}}]},"finish_reason":"tool_calls"}]}`+"\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		case 3:
			// 第 1 轮第 3 步：拿到签名链接后，把链接放进最终文本回复给客户端
			lastToolOutput := string(req.Messages[len(req.Messages)-1].Content)
			// 提取导出链接放入回复正文
			reply, _ := json.Marshal("任务已完成，产物信息: " + lastToolOutput)
			_, _ = fmt.Fprintf(w, `data: {"id":"c3","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":%s},"finish_reason":null}]}`+"\n\n", string(reply))
			_, _ = io.WriteString(w, `data: {"id":"c3","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`+"\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		case 4:
			// 第 2 轮：无状态客户端追问，模型直接回复完毕
			_, _ = io.WriteString(w, `data: {"id":"c4","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"第二轮水合校验通过"},"finish_reason":"stop"}]}`+"\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		}
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer upstreamLLM.Close()

	// 3. 装配全真实网关组件
	cfg := config.Default()
	cfg.DataDir = tmpDir
	cfg.MasterKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cfg.Sandbox.UseLoopDisk = false

	vault, err := crypto.NewVault(cfg.MasterKey)
	if err != nil {
		t.Fatalf("NewVault 失败: %v", err)
	}
	repo, err := store.NewSQLiteStore(filepath.Join(tmpDir, "gateway.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore 失败: %v", err)
	}
	defer repo.Close()

	realNetRouter, err := netguard.NewSafeRouter(cfg.Network)
	if err != nil {
		t.Fatalf("NewSafeRouter 失败: %v", err)
	}
	tlsClient := upstreamLLM.Client()
	tlsTr := tlsClient.Transport.(*http.Transport).Clone()
	tlsTr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	testRouter := &testPassthroughRouter{
		allowedHost: strings.TrimPrefix(upstreamLLM.URL, "https://"),
		realRouter:  realNetRouter,
		tlsClient:   &http.Client{Transport: tlsTr},
	}

	dockerCli := sandbox.NewDockerClientWithHTTP(dockerSrv.URL, dockerSrv.Client())
	sbxMgr, err := sandbox.NewDockerManager(cfg.Sandbox, cfg.DataDir, repo, dockerCli)
	if err != nil {
		t.Fatalf("NewDockerManager 失败: %v", err)
	}
	defer sbxMgr.Close()

	mux := http.NewServeMux()
	harness.NewServer(cfg, repo, sbxMgr, vault, testRouter).RegisterRoutes(mux)
	web.NewConsoleServer(cfg, repo, sbxMgr, vault, testRouter).RegisterRoutes(mux)

	gw := httptest.NewServer(mux)
	defer gw.Close()

	jsonReq := func(method, path string, cookie *http.Cookie, payload any) (*http.Response, []byte) {
		t.Helper()
		var body io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			body = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, gw.URL+path, body)
		if err != nil {
			t.Fatalf("构造请求失败: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("请求 %s 失败: %v", path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp, raw
	}

	// Step A: 空库探测 needs_setup=true，首用户无需激活码初始化为管理员
	bootResp1, bootRaw1 := jsonReq(http.MethodGet, "/api/auth/bootstrap", nil, nil)
	if bootResp1.StatusCode != http.StatusOK || !strings.Contains(string(bootRaw1), `"needs_setup":true`) {
		t.Fatalf("期望空库 needs_setup=true，实际: status=%d body=%s", bootResp1.StatusCode, string(bootRaw1))
	}

	adminResp, _ := jsonReq(http.MethodPost, "/api/auth/register", nil, map[string]string{
		"username": "admin_owner",
		"password": "StrongPassword123!",
	})
	if adminResp.StatusCode != http.StatusCreated && adminResp.StatusCode != http.StatusOK {
		t.Fatalf("管理员初始化注册失败: status=%d", adminResp.StatusCode)
	}
	var adminCookie *http.Cookie
	for _, c := range adminResp.Cookies() {
		if c.Name == "asg_session" {
			adminCookie = c
		}
	}

	// Step B: 管理员创建后无码裸注册必须被 403 拦截，绝不写入数据库
	noCodeResp, _ := jsonReq(http.MethodPost, "/api/auth/register", nil, map[string]string{
		"username": "spammer_bot",
		"password": "SpammerPassword123!",
	})
	if noCodeResp.StatusCode != http.StatusForbidden {
		t.Fatalf("期望无激活码注册被 403 拦截，实际返回 %d", noCodeResp.StatusCode)
	}

	// Step C: 管理员签发单次激活码，朋友凭码注册即刻激活（且单次码不可被二次复用）
	invResp, invRaw := jsonReq(http.MethodPost, "/api/admin/invites", adminCookie, map[string]any{
		"note":                     "给 Alice 的专属码",
		"max_uses":                 1,
		"max_concurrent_sandboxes": 3,
		"expires_in_hours":         24,
	})
	if invResp.StatusCode != http.StatusCreated && invResp.StatusCode != http.StatusOK {
		t.Fatalf("管理员签发激活码失败: status=%d body=%s", invResp.StatusCode, string(invRaw))
	}
	var invPayload map[string]any
	_ = json.Unmarshal(invRaw, &invPayload)
	inviteCode, _ := invPayload["code"].(string)
	if inviteCode == "" {
		if nested, ok := invPayload["invite"].(map[string]any); ok {
			inviteCode, _ = nested["code"].(string)
		}
	}
	if !strings.HasPrefix(inviteCode, "ASG-") {
		t.Fatalf("未返回有效的 ASG- 激活码: %s", string(invRaw))
	}

	friendResp, friendRaw := jsonReq(http.MethodPost, "/api/auth/register", nil, map[string]string{
		"username":    "alice_friend",
		"password":    "AlicePassword123!",
		"invite_code": inviteCode,
	})
	if friendResp.StatusCode != http.StatusCreated && friendResp.StatusCode != http.StatusOK {
		t.Fatalf("朋友凭激活码注册失败: status=%d body=%s", friendResp.StatusCode, string(friendRaw))
	}
	var friendCookie *http.Cookie
	for _, c := range friendResp.Cookies() {
		if c.Name == "asg_session" {
			friendCookie = c
		}
	}

	reuseResp, _ := jsonReq(http.MethodPost, "/api/auth/register", nil, map[string]string{
		"username":    "bob_reuse",
		"password":    "BobPassword123!",
		"invite_code": inviteCode,
	})
	if reuseResp.StatusCode != http.StatusForbidden {
		t.Fatalf("期望耗尽的单次激活码二次使用返回 403，实际返回 %d", reuseResp.StatusCode)
	}

	// Step D: 朋友创建上游渠道（同时验证填内网 IP 会被 netguard 拦截）
	ssrfResp, _ := jsonReq(http.MethodPost, "/api/channels", friendCookie, map[string]string{
		"name":     "EvilInternal",
		"base_url": "https://192.168.1.10:3000/v1",
		"api_key":  "sk-evil",
	})
	if ssrfResp.StatusCode == http.StatusOK || ssrfResp.StatusCode == http.StatusCreated {
		t.Fatalf("严重安全漏洞：内网 SSRF 上游地址未被拦截！")
	}

	chResp, chRaw := jsonReq(http.MethodPost, "/api/channels", friendCookie, map[string]string{
		"name":          "MockOpenAI",
		"base_url":      upstreamLLM.URL + "/v1",
		"api_key":       "sk-friend-real-secret-key",
		"default_model": "gpt-5",
	})
	if chResp.StatusCode != http.StatusCreated && chResp.StatusCode != http.StatusOK {
		t.Fatalf("创建合法渠道失败: status=%d body=%s", chResp.StatusCode, string(chRaw))
	}

	// 提取 channel ID（兼容直接对象或嵌套 channel 字段）
	var chObj map[string]any
	_ = json.Unmarshal(chRaw, &chObj)
	channelID := int64(1)
	if idFloat, ok := chObj["id"].(float64); ok {
		channelID = int64(idFloat)
	} else if nested, ok := chObj["channel"].(map[string]any); ok {
		if idFloat, ok := nested["id"].(float64); ok {
			channelID = int64(idFloat)
		}
	}

	// Step E: 朋友签发网关 ek_ 密钥
	keyResp, keyRaw := jsonReq(http.MethodPost, "/api/keys", friendCookie, map[string]any{
		"name":       "CherryStudio",
		"channel_id": channelID,
	})
	if keyResp.StatusCode != http.StatusCreated && keyResp.StatusCode != http.StatusOK {
		t.Fatalf("签发网关密钥失败: status=%d body=%s", keyResp.StatusCode, string(keyRaw))
	}
	var keyObj map[string]any
	_ = json.Unmarshal(keyRaw, &keyObj)
	plainEK, _ := keyObj["plain_key"].(string)
	if plainEK == "" {
		if nested, ok := keyObj["key"].(map[string]any); ok {
			plainEK, _ = nested["plain_key"].(string)
		}
	}
	if !strings.HasPrefix(plainEK, "ek_") {
		t.Fatalf("未拿到一次性明文 ek_ 密钥: %s", string(keyRaw))
	}

	// Step E.2: 朋友在 Web 控制台预设两个持久化沙箱环境变量（验证加密落盘与请求级覆盖）
	envResp1, envRaw1 := jsonReq(http.MethodPost, "/api/sandbox-envs", friendCookie, map[string]string{
		"key":         "WEB_API_TOKEN",
		"value":       "web_secret_999",
		"description": "Web 控制台持久化令牌",
	})
	if envResp1.StatusCode != http.StatusCreated && envResp1.StatusCode != http.StatusOK {
		t.Fatalf("保存 WEB_API_TOKEN 失败: status=%d body=%s", envResp1.StatusCode, string(envRaw1))
	}
	if strings.Contains(string(envRaw1), "web_secret_999") {
		t.Fatalf("控制台 API 响应泄漏了环境变量明文: %s", string(envRaw1))
	}
	envResp2, _ := jsonReq(http.MethodPost, "/api/sandbox-envs", friendCookie, map[string]string{
		"key":   "DEPLOY_STAGE",
		"value": "dev",
	})
	if envResp2.StatusCode != http.StatusCreated && envResp2.StatusCode != http.StatusOK {
		t.Fatalf("保存 DEPLOY_STAGE 失败: status=%d", envResp2.StatusCode)
	}

	// Step F: 第 1 轮流式调用 /v1/chat/completions（同时通过请求参数 sandbox_env 覆盖 DEPLOY_STAGE 并追加 REQ_TRACE_ID）
	turn1Payload, _ := json.Marshal(map[string]any{
		"model":  "gpt-5",
		"stream": true,
		"messages": []map[string]string{
			{"role": "user", "content": "帮我在沙箱跑个命令并把 result.txt 导出给我"},
		},
		"sandbox_env": map[string]string{
			"DEPLOY_STAGE": "prod",
			"REQ_TRACE_ID": "trace_007",
		},
	})
	req1, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, gw.URL+"/v1/chat/completions", bytes.NewReader(turn1Payload))
	req1.Header.Set("Authorization", "Bearer "+plainEK)
	req1.Header.Set("Content-Type", "application/json")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatalf("Turn 1 请求失败: %v", err)
	}
	sseBytes1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("Turn 1 状态码异常 %d: %s", resp1.StatusCode, string(sseBytes1))
	}

	// 解析客户端收到的 Turn 1 聚合正文（确保没有向普通客户端泄漏裸 tool_calls）
	var turn1AssistantText strings.Builder
	for _, line := range strings.Split(string(sseBytes1), "\n") {
		if !strings.HasPrefix(line, "data: ") || line == "data: [DONE]" {
			continue
		}
		if strings.Contains(line, `"tool_calls"`) {
			t.Fatalf("向无状态客户端泄漏了内置 tool_calls: %s", line)
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &chunk) == nil && len(chunk.Choices) > 0 {
			turn1AssistantText.WriteString(chunk.Choices[0].Delta.Content)
		}
	}
	finalTurn1Text := turn1AssistantText.String()
	if !strings.Contains(finalTurn1Text, "/artifacts/") {
		t.Fatalf("Turn 1 回复未包含签名产物下载链接: %s", finalTurn1Text)
	}

	// 验证签名链接真实可下载文件内容
	idx := strings.Index(finalTurn1Text, gw.URL+"/artifacts/")
	if idx >= 0 {
		sub := finalTurn1Text[idx:]
		end := strings.IndexAny(sub, " \n\r\"')\\")
		dlURL := sub
		if end > 0 {
			dlURL = sub[:end]
		}
		artResp, err := http.Get(dlURL)
		if err != nil {
			t.Fatalf("下载签名产物失败: %v", err)
		}
		artBody, _ := io.ReadAll(artResp.Body)
		artResp.Body.Close()
		if artResp.StatusCode != http.StatusOK || string(artBody) != "sandbox-artifact-ok" {
			t.Fatalf("产物下载校验不符: status=%d body=%q url=%s", artResp.StatusCode, string(artBody), dlURL)
		}
	}

	// Step G: 第 2 轮无状态客户端只传纯文本历史 [User_1, Assistant_1, User_2]
	turn2Payload, _ := json.Marshal(map[string]any{
		"model":  "gpt-5",
		"stream": true,
		"messages": []map[string]string{
			{"role": "user", "content": "帮我在沙箱跑个命令并把 result.txt 导出给我"},
			{"role": "assistant", "content": finalTurn1Text},
			{"role": "user", "content": "刚才跑出来的输出是什么？接着处理一下"},
		},
	})
	req2, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, gw.URL+"/v1/chat/completions", bytes.NewReader(turn2Payload))
	req2.Header.Set("Authorization", "Bearer "+plainEK)
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("Turn 2 请求失败: %v", err)
	}
	_, _ = io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("Turn 2 状态码异常: %d", resp2.StatusCode)
	}

	// 核心断言 1：全程只创建了 1 个沙箱容器（Turn 2 通过 AnchorHash 自动找回并复用了 Turn 1 的沙箱！）
	dockerMu.Lock()
	totalContainers := containerCount
	dockerMu.Unlock()
	if totalContainers != 1 {
		t.Fatalf("期望 Turn 2 自动复用 Turn 1 的沙箱容器 (总数=1)，实际创建了 %d 个容器", totalContainers)
	}

	// 核心断言 2：上游大模型在 Turn 2 收到的历史消息已被网关自动水合展开，包含 Turn 1 的 tool_calls 与 EXEC_STDOUT_MARKER_42！
	upMu.Lock()
	gotMsgs := turn2Received
	upMu.Unlock()
	foundHydratedToolCall := false
	foundHydratedToolOutput := false
	for _, m := range gotMsgs {
		if m.Role == "assistant" && len(m.ToolCalls) > 0 && m.ToolCalls[0].Function.Name == "sandbox_bash" {
			foundHydratedToolCall = true
		}
		if m.Role == "tool" && strings.Contains(string(m.Content), "EXEC_STDOUT_MARKER_42") {
			foundHydratedToolOutput = true
		}
	}
	if !foundHydratedToolCall || !foundHydratedToolOutput {
		rawDump, _ := json.MarshalIndent(gotMsgs, "", "  ")
		t.Fatalf("Turn 2 上游未收到水合展开后的 Turn 1 工具操作轨迹！\ngotMsgs=%s", string(rawDump))
	}
}
