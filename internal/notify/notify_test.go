package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/netguard"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

// mockRouter 允许测试环境直连本地 httptest.NewTLSServer，并可注入自定义的 URL 校验逻辑。
type mockRouter struct {
	client      *http.Client
	validateFn  func(rawURL string) error
	validateCnt int
	mu          sync.Mutex
}

func (m *mockRouter) NewSafeHTTPClient(timeout time.Duration) *http.Client {
	if m.client != nil {
		cp := *m.client
		cp.Timeout = timeout
		return &cp
	}
	return &http.Client{Timeout: timeout}
}

func (m *mockRouter) ValidateUpstreamBaseURL(rawURL string) error {
	m.mu.Lock()
	m.validateCnt++
	m.mu.Unlock()
	if m.validateFn != nil {
		return m.validateFn(rawURL)
	}
	return nil
}

// mockRepo 仅实现通知模块依赖的 Repository 查询方法。
type mockRepo struct {
	store.Repository
	mu       sync.RWMutex
	channels []model.NotificationChannel
}

func (m *mockRepo) GetNotificationChannel(_ context.Context, userID, id int64) (*model.NotificationChannel, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, ch := range m.channels {
		if ch.UserID == userID && ch.ID == id {
			cp := ch
			return &cp, nil
		}
	}
	return nil, store.ErrNotFound
}

func (m *mockRepo) ListNotificationChannels(_ context.Context, userID int64) ([]model.NotificationChannel, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []model.NotificationChannel
	for _, ch := range m.channels {
		if ch.UserID == userID {
			out = append(out, ch)
		}
	}
	return out, nil
}

func newTestVault(t *testing.T) *crypto.Vault {
	t.Helper()
	v, err := crypto.NewVault("unit-test-master-secret-32-bytes!!")
	if err != nil {
		t.Fatalf("初始化测试 Vault 失败: %v", err)
	}
	return v
}

func TestValidateAndSealConfig_MaskingAndSSRF(t *testing.T) {
	vault := newTestVault(t)
	allowRouter := &mockRouter{}

	t.Run("Bark 完整地址与拆分地址均可规范化并脱敏", func(t *testing.T) {
		sealed1, masked1, err := ValidateAndSealConfig(
			vault, allowRouter, model.NotifyBark,
			json.RawMessage(`{"url":"https://api.day.app/mySuperSecretKey1234"}`),
		)
		if err != nil {
			t.Fatalf("Bark 完整 URL 校验失败: %v", err)
		}
		if masked1 != "https://api.day.app/****1234" {
			t.Fatalf("Bark 脱敏结果不符合预期: got %q", masked1)
		}
		if strings.Contains(masked1, "mySuperSecret") {
			t.Fatalf("Bark 脱敏泄露了完整 Key: %q", masked1)
		}
		plain1, err := vault.DecryptString(sealed1)
		if err != nil || !strings.Contains(plain1, "https://api.day.app/mySuperSecretKey1234") {
			t.Fatalf("Bark 密文解密内容异常: err=%v plain=%q", err, plain1)
		}

		sealed2, masked2, err := ValidateAndSealConfig(
			vault, allowRouter, model.NotifyBark,
			json.RawMessage(`{"url":"https://bark.example.com/push/","device_key":"devKeyABCD9876"}`),
		)
		if err != nil {
			t.Fatalf("Bark 拆分地址校验失败: %v", err)
		}
		if masked2 != "https://bark.example.com/push/****9876" {
			t.Fatalf("Bark 拆分地址脱敏异常: got %q", masked2)
		}
		plain2, err := vault.DecryptString(sealed2)
		if err != nil || !strings.Contains(plain2, "https://bark.example.com/push/devKeyABCD9876") {
			t.Fatalf("Bark 拆分地址密文解密异常: err=%v plain=%q", err, plain2)
		}
	})

	t.Run("Telegram 默认地址、必填校验与脱敏", func(t *testing.T) {
		sealed, masked, err := ValidateAndSealConfig(
			vault, allowRouter, model.NotifyTelegram,
			json.RawMessage(`{"bot_token":"123456:ABC-DEFGHIJ","chat_id":"-10012345"}`),
		)
		if err != nil {
			t.Fatalf("Telegram 校验失败: %v", err)
		}
		if masked != "TG Chat: -10012345 (Bot ****GHIJ)" {
			t.Fatalf("Telegram 脱敏结果不符合预期: got %q", masked)
		}
		plain, err := vault.DecryptString(sealed)
		if err != nil || !strings.Contains(plain, defaultTelegramAPIBase) {
			t.Fatalf("Telegram 应自动补全默认 APIBase: err=%v plain=%q", err, plain)
		}

		if _, _, err := ValidateAndSealConfig(vault, allowRouter, model.NotifyTelegram, json.RawMessage(`{"bot_token":"123:abc"}`)); err == nil {
			t.Fatal("缺少 chat_id 应当校验失败")
		}
	})

	t.Run("Feishu、WeCom、Discord、Webhook 脱敏不暴露完整密钥", func(t *testing.T) {
		cases := []struct {
			provider model.NotificationProvider
			raw      string
			wantMask string
			forbid   string
		}{
			{
				provider: model.NotifyFeishu,
				raw:      `{"url":"https://open.feishu.cn/open-apis/bot/v2/hook/abcdef1234567890","secret":"sec"}`,
				wantMask: "https://open.feishu.cn/open-apis/bot/v2/hook/****7890",
				forbid:   "abcdef123456",
			},
			{
				provider: model.NotifyWeCom,
				raw:      `{"url":"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=wecomSecretKey4321"}`,
				wantMask: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=****4321",
				forbid:   "wecomSecretKey",
			},
			{
				provider: model.NotifyDiscord,
				raw:      `{"url":"https://discord.com/api/webhooks/111222333/verySecretDiscordTokenWXYZ"}`,
				wantMask: "https://discord.com/api/webhooks/111222333/****WXYZ",
				forbid:   "verySecretDiscord",
			},
			{
				provider: model.NotifyWebhook,
				raw:      `{"url":"https://hooks.example.com/v1/notify/secretHookToken5678","secret":"hmac-key"}`,
				wantMask: "https://hooks.example.com/v1/notify/****5678",
				forbid:   "secretHookToken",
			},
		}

		for _, tc := range cases {
			_, masked, err := ValidateAndSealConfig(vault, allowRouter, tc.provider, json.RawMessage(tc.raw))
			if err != nil {
				t.Fatalf("%s 校验失败: %v", tc.provider, err)
			}
			if masked != tc.wantMask {
				t.Fatalf("%s 脱敏不符合预期: got %q, want %q", tc.provider, masked, tc.wantMask)
			}
			if strings.Contains(masked, tc.forbid) {
				t.Fatalf("%s 脱敏泄露了敏感片段 %q: %q", tc.provider, tc.forbid, masked)
			}
		}
	})

	t.Run("真实 SafeRouter 拒绝内网 SSRF 与非 HTTPS 地址", func(t *testing.T) {
		safeRouter, err := netguard.NewSafeRouter(config.NetworkConfig{})
		if err != nil {
			t.Fatalf("初始化 SafeRouter 失败: %v", err)
		}

		ssrfCases := []struct {
			name     string
			provider model.NotificationProvider
			raw      string
		}{
			{"回环 IPv4 Webhook", model.NotifyWebhook, `{"url":"https://127.0.0.1/hook"}`},
			{"私网 10/8 飞书", model.NotifyFeishu, `{"url":"https://10.0.0.1/open-apis/bot/v2/hook/abc"}`},
			{"云元数据 Bark", model.NotifyBark, `{"url":"https://169.254.169.254/latest/meta-data"}`},
			{"私网 Telegram APIBase", model.NotifyTelegram, `{"url":"https://192.168.1.10","bot_token":"123:abc","chat_id":"1"}`},
			{"localhost 企微", model.NotifyWeCom, `{"url":"https://localhost/cgi-bin/webhook/send?key=abc"}`},
			{"明文 HTTP Discord", model.NotifyDiscord, `{"url":"http://discord.com/api/webhooks/1/abc"}`},
			{"不支持的渠道类型", model.NotificationProvider("sms"), `{"url":"https://example.com/hook"}`},
		}

		for _, tc := range ssrfCases {
			_, _, err := ValidateAndSealConfig(vault, safeRouter, tc.provider, json.RawMessage(tc.raw))
			if err == nil {
				t.Fatalf("用例 %q 应当被安全策略拦截，但实际通过了校验", tc.name)
			}
		}
	})
}

func TestDispatcher_SendOne_AllSixProviders(t *testing.T) {
	vault := newTestVault(t)
	fixedTime := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)

	type capturedRequest struct {
		Method      string
		Path        string
		RawQuery    string
		ContentType string
		Signature   string
		Body        []byte
	}

	var (
		mu       sync.Mutex
		lastReq  capturedRequest
		respCode = http.StatusOK
		respBody = `{"ok":true,"code":0,"errcode":0}`
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		lastReq = capturedRequest{
			Method:      r.Method,
			Path:        r.URL.Path,
			RawQuery:    r.URL.RawQuery,
			ContentType: r.Header.Get("Content-Type"),
			Signature:   r.Header.Get("X-ASG-Signature"),
			Body:        body,
		}
		code := respCode
		rb := respBody
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(rb))
	}))
	defer srv.Close()

	router := &mockRouter{client: srv.Client()}
	dispatcher := NewDispatcher(&mockRepo{}, vault, router)

	mustSealChannel := func(provider model.NotificationProvider, rawCfg string) model.NotificationChannel {
		t.Helper()
		sealed, masked, err := dispatcher.ValidateAndSeal(provider, json.RawMessage(rawCfg))
		if err != nil {
			t.Fatalf("ValidateAndSeal(%s) 失败: %v", provider, err)
		}
		return model.NotificationChannel{
			ID:                  1,
			UserID:              10,
			Name:                string(provider),
			Provider:            provider,
			EncryptedConfigJSON: sealed,
			MaskedTarget:        masked,
			Enabled:             true,
			OnSuccess:           true,
			OnFailure:           true,
		}
	}

	t.Run("Bark 协议校验", func(t *testing.T) {
		ch := mustSealChannel(model.NotifyBark, `{"url":"`+srv.URL+`","device_key":"barkKey9999"}`)
		msg := Message{Title: "[定时任务完成] 每日早报", Body: "今日无异常", Status: "completed", Timestamp: fixedTime}
		if err := dispatcher.SendOne(context.Background(), ch, msg); err != nil {
			t.Fatalf("Bark 发送失败: %v", err)
		}
		mu.Lock()
		req := lastReq
		mu.Unlock()
		if req.Method != http.MethodPost || req.Path != "/barkKey9999" {
			t.Fatalf("Bark 请求路径异常: %s %s", req.Method, req.Path)
		}
		if !strings.Contains(req.ContentType, "application/json") {
			t.Fatalf("Bark Content-Type 异常: %q", req.ContentType)
		}
		var body map[string]string
		if err := json.Unmarshal(req.Body, &body); err != nil {
			t.Fatalf("解析 Bark JSON 失败: %v", err)
		}
		if body["title"] != msg.Title || body["body"] != msg.Body || body["group"] != "SandboxGateway" {
			t.Fatalf("Bark 报文不符合规范: %+v", body)
		}
	})

	t.Run("Telegram 协议与业务错误检测", func(t *testing.T) {
		ch := mustSealChannel(model.NotifyTelegram, `{"url":"`+srv.URL+`","bot_token":"123456:TOKEN_XYZ","chat_id":"-100998877"}`)
		msg := Message{Title: "[定时任务完成] 巡检", Body: "全部通过", Status: "completed", Timestamp: fixedTime}
		if err := dispatcher.SendOne(context.Background(), ch, msg); err != nil {
			t.Fatalf("Telegram 发送失败: %v", err)
		}
		mu.Lock()
		req := lastReq
		mu.Unlock()
		if req.Path != "/bot123456:TOKEN_XYZ/sendMessage" {
			t.Fatalf("Telegram 路径异常: got %q", req.Path)
		}
		var body map[string]string
		if err := json.Unmarshal(req.Body, &body); err != nil {
			t.Fatalf("解析 Telegram JSON 失败: %v", err)
		}
		if body["chat_id"] != "-100998877" || body["text"] != "[定时任务完成] 巡检\n\n全部通过" {
			t.Fatalf("Telegram 报文异常: %+v", body)
		}

		// HTTP 200 但 ok=false 应返回错误
		mu.Lock()
		respBody = `{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`
		mu.Unlock()
		err := dispatcher.SendOne(context.Background(), ch, msg)
		mu.Lock()
		respBody = `{"ok":true,"code":0,"errcode":0}`
		mu.Unlock()
		if err == nil || !strings.Contains(err.Error(), "chat not found") {
			t.Fatalf("Telegram 业务错误未按预期报错: %v", err)
		}
	})

	t.Run("Feishu 协议、签名算法与业务错误检测", func(t *testing.T) {
		secret := "feishu-signing-secret"
		ch := mustSealChannel(model.NotifyFeishu, `{"url":"`+srv.URL+`/open-apis/bot/v2/hook/abc123","secret":"`+secret+`"}`)
		msg := Message{Title: "[定时任务失败] 数据巡检", Body: "磁盘告警", Status: "failed", Timestamp: fixedTime}
		if err := dispatcher.SendOne(context.Background(), ch, msg); err != nil {
			t.Fatalf("Feishu 发送失败: %v", err)
		}
		mu.Lock()
		req := lastReq
		mu.Unlock()

		var body struct {
			MsgType   string            `json:"msg_type"`
			Content   map[string]string `json:"content"`
			Timestamp string            `json:"timestamp"`
			Sign      string            `json:"sign"`
		}
		if err := json.Unmarshal(req.Body, &body); err != nil {
			t.Fatalf("解析飞书 JSON 失败: %v", err)
		}
		if body.MsgType != "text" || body.Content["text"] != "[定时任务失败] 数据巡检\n\n磁盘告警" {
			t.Fatalf("飞书正文不符合规范: %+v", body)
		}
		// 独立复算飞书官方签名: base64(hmac_sha256(key=timestamp+"\n"+secret, msg=""))
		mac := hmac.New(sha256.New, []byte(body.Timestamp+"\n"+secret))
		wantSign := base64.StdEncoding.EncodeToString(mac.Sum(nil))
		if body.Timestamp == "" || body.Sign != wantSign {
			t.Fatalf("飞书签名不匹配: got ts=%q sign=%q, want %q", body.Timestamp, body.Sign, wantSign)
		}

		// HTTP 200 但 code != 0
		mu.Lock()
		respBody = `{"code":19021,"msg":"sign match fail"}`
		mu.Unlock()
		err := dispatcher.SendOne(context.Background(), ch, msg)
		mu.Lock()
		respBody = `{"ok":true,"code":0,"errcode":0}`
		mu.Unlock()
		if err == nil || !strings.Contains(err.Error(), "sign match fail") {
			t.Fatalf("飞书业务错误未按预期报错: %v", err)
		}
	})

	t.Run("WeCom 协议与业务错误检测", func(t *testing.T) {
		ch := mustSealChannel(model.NotifyWeCom, `{"url":"`+srv.URL+`/cgi-bin/webhook/send?key=wecomKey1234"}`)
		msg := Message{Title: "标题", Body: "内容", Status: "completed", Timestamp: fixedTime}
		if err := dispatcher.SendOne(context.Background(), ch, msg); err != nil {
			t.Fatalf("WeCom 发送失败: %v", err)
		}
		mu.Lock()
		req := lastReq
		mu.Unlock()
		if req.RawQuery != "key=wecomKey1234" {
			t.Fatalf("WeCom 查询参数丢失: %q", req.RawQuery)
		}
		var body struct {
			MsgType string            `json:"msgtype"`
			Text    map[string]string `json:"text"`
		}
		if err := json.Unmarshal(req.Body, &body); err != nil {
			t.Fatalf("解析企微 JSON 失败: %v", err)
		}
		if body.MsgType != "text" || body.Text["content"] != "标题\n\n内容" {
			t.Fatalf("企微报文异常: %+v", body)
		}

		// HTTP 200 但 errcode != 0
		mu.Lock()
		respBody = `{"errcode":93000,"errmsg":"invalid webhook url"}`
		mu.Unlock()
		err := dispatcher.SendOne(context.Background(), ch, msg)
		mu.Lock()
		respBody = `{"ok":true,"code":0,"errcode":0}`
		mu.Unlock()
		if err == nil || !strings.Contains(err.Error(), "invalid webhook url") {
			t.Fatalf("企微业务错误未按预期报错: %v", err)
		}
	})

	t.Run("Discord 协议与超长中文安全截断", func(t *testing.T) {
		ch := mustSealChannel(model.NotifyDiscord, `{"url":"`+srv.URL+`/api/webhooks/1/tok"}`)
		longBody := strings.Repeat("晚晖测", 900) // 2700 runes
		msg := Message{Title: "[定时任务完成] 长报告", Body: longBody, Status: "completed", Timestamp: fixedTime}
		if err := dispatcher.SendOne(context.Background(), ch, msg); err != nil {
			t.Fatalf("Discord 发送失败: %v", err)
		}
		mu.Lock()
		req := lastReq
		mu.Unlock()
		var body map[string]string
		if err := json.Unmarshal(req.Body, &body); err != nil {
			t.Fatalf("解析 Discord JSON 失败: %v", err)
		}
		if body["username"] != "Sandbox Gateway" {
			t.Fatalf("Discord username 异常: %q", body["username"])
		}
		content := body["content"]
		if !strings.HasPrefix(content, "**[定时任务完成] 长报告**\n") {
			t.Fatalf("Discord content 前缀不符合预期: %q", content[:min(len(content), 64)])
		}
		if !utf8.ValidString(content) {
			t.Fatal("Discord 截断后出现非法 UTF-8 字节")
		}
		if utf8.RuneCountInString(content) > 2000 {
			t.Fatalf("Discord content 超出 2000 字符限制: %d", utf8.RuneCountInString(content))
		}
		if !strings.HasSuffix(content, "...") {
			t.Fatal("超长正文截断应保留省略号标识")
		}
	})

	t.Run("Webhook 协议与 X-ASG-Signature HMAC 验签", func(t *testing.T) {
		secret := "webhook-hmac-secret-key"
		ch := mustSealChannel(model.NotifyWebhook, `{"url":"`+srv.URL+`/hooks/automation","secret":"`+secret+`"}`)
		msg := Message{
			Title:        "[定时任务完成] 每日早报",
			Body:         "早报已生成",
			AutomationID: "auto_123",
			SessionID:    "sess_456",
			SandboxID:    "sbx_789",
			Status:       "completed",
			Timestamp:    fixedTime,
		}
		if err := dispatcher.SendOne(context.Background(), ch, msg); err != nil {
			t.Fatalf("Webhook 发送失败: %v", err)
		}
		mu.Lock()
		req := lastReq
		mu.Unlock()

		var payload webhookPayload
		if err := json.Unmarshal(req.Body, &payload); err != nil {
			t.Fatalf("解析 Webhook JSON 失败: %v", err)
		}
		if payload.Event != "automation.completed" ||
			payload.Title != msg.Title ||
			payload.Body != msg.Body ||
			payload.AutomationID != "auto_123" ||
			payload.SessionID != "sess_456" ||
			payload.SandboxID != "sbx_789" ||
			payload.Timestamp != "2027-01-02T03:04:05Z" {
			t.Fatalf("Webhook 报文不符合预期: %+v", payload)
		}

		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(req.Body)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if req.Signature != wantSig {
			t.Fatalf("Webhook X-ASG-Signature 不匹配: got %q, want %q", req.Signature, wantSig)
		}
	})

	t.Run("SendOne 阶段二次防 SSRF 拦截", func(t *testing.T) {
		rawCfg, _ := json.Marshal(ChannelConfig{URL: "https://127.0.0.1/internal-secret"})
		sealed, err := vault.EncryptString(string(rawCfg))
		if err != nil {
			t.Fatalf("加密配置失败: %v", err)
		}
		safeRouter, err := netguard.NewSafeRouter(config.NetworkConfig{})
		if err != nil {
			t.Fatalf("创建 SafeRouter 失败: %v", err)
		}
		strictDisp := NewDispatcher(&mockRepo{}, vault, safeRouter)
		err = strictDisp.SendOne(context.Background(), model.NotificationChannel{
			Provider:            model.NotifyWebhook,
			EncryptedConfigJSON: sealed,
		}, Message{Title: "t", Body: "b", Status: "test"})
		if err == nil {
			t.Fatal("SendOne 应当二次拦截指向内网地址的已存储配置")
		}
	})

	t.Run("HTTP 非 2xx 状态码报错且不泄露 URL 凭据", func(t *testing.T) {
		ch := mustSealChannel(model.NotifyTelegram, `{"url":"`+srv.URL+`","bot_token":"999999:SUPER_SECRET_BOT_TOKEN","chat_id":"100"}`)
		mu.Lock()
		respCode = http.StatusBadGateway
		respBody = `upstream unavailable`
		mu.Unlock()
		err := dispatcher.SendOne(context.Background(), ch, Message{Title: "t", Body: "b", Status: "test"})
		mu.Lock()
		respCode = http.StatusOK
		respBody = `{"ok":true,"code":0,"errcode":0}`
		mu.Unlock()
		if err == nil {
			t.Fatal("HTTP 502 应返回错误")
		}
		if strings.Contains(err.Error(), "SUPER_SECRET_BOT_TOKEN") {
			t.Fatalf("错误信息泄露了 BotToken: %v", err)
		}
	})
}

func TestDispatcher_SendTest(t *testing.T) {
	vault := newTestVault(t)
	var received webhookPayload
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &received)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	router := &mockRouter{client: srv.Client()}
	sealed, masked, err := ValidateAndSealConfig(vault, router, model.NotifyWebhook, json.RawMessage(`{"url":"`+srv.URL+`/test"}`))
	if err != nil {
		t.Fatalf("ValidateAndSealConfig 失败: %v", err)
	}

	repo := &mockRepo{
		channels: []model.NotificationChannel{
			{
				ID:                  42,
				UserID:              7,
				Name:                "我的测试 Webhook",
				Provider:            model.NotifyWebhook,
				EncryptedConfigJSON: sealed,
				MaskedTarget:        masked,
				Enabled:             true,
			},
		},
	}
	disp := NewDispatcher(repo, vault, router)

	if err := disp.SendTest(context.Background(), 7, 42); err != nil {
		t.Fatalf("SendTest 失败: %v", err)
	}
	if received.Event != "automation.test" ||
		received.Title != "[Sandbox Gateway] 消息推送测试" ||
		received.Body != "如果你收到这条消息，说明定时任务主动通知渠道已配置成功。" {
		t.Fatalf("SendTest 发送内容不符合预期: %+v", received)
	}

	if err := disp.SendTest(context.Background(), 7, 999); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("不存在的渠道应返回 store.ErrNotFound，实际: %v", err)
	}
}

func TestDispatcher_NotifyAutomationResult_PolicyAndChannelFilter(t *testing.T) {
	vault := newTestVault(t)

	var (
		mu   sync.Mutex
		hits = map[string]webhookPayload{}
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail-endpoint" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("boom"))
			return
		}
		body, _ := io.ReadAll(r.Body)
		var p webhookPayload
		_ = json.Unmarshal(body, &p)
		mu.Lock()
		hits[r.URL.Path] = p
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	router := &mockRouter{client: srv.Client()}
	sealURL := func(path string) string {
		t.Helper()
		sealed, _, err := ValidateAndSealConfig(vault, router, model.NotifyWebhook, json.RawMessage(`{"url":"`+srv.URL+path+`"}`))
		if err != nil {
			t.Fatalf("加密测试渠道失败: %v", err)
		}
		return sealed
	}

	repo := &mockRepo{
		channels: []model.NotificationChannel{
			{ID: 1, UserID: 1, Name: "仅成功", Provider: model.NotifyWebhook, EncryptedConfigJSON: sealURL("/ch-success"), Enabled: true, OnSuccess: true, OnFailure: false},
			{ID: 2, UserID: 1, Name: "仅失败", Provider: model.NotifyWebhook, EncryptedConfigJSON: sealURL("/ch-failure"), Enabled: true, OnSuccess: false, OnFailure: true},
			{ID: 3, UserID: 1, Name: "全量", Provider: model.NotifyWebhook, EncryptedConfigJSON: sealURL("/ch-both"), Enabled: true, OnSuccess: true, OnFailure: true},
			{ID: 4, UserID: 1, Name: "已禁用", Provider: model.NotifyWebhook, EncryptedConfigJSON: sealURL("/ch-disabled"), Enabled: false, OnSuccess: true, OnFailure: true},
			{ID: 5, UserID: 1, Name: "故障渠道", Provider: model.NotifyWebhook, EncryptedConfigJSON: sealURL("/fail-endpoint"), Enabled: true, OnSuccess: true, OnFailure: true},
		},
	}
	disp := NewDispatcher(repo, vault, router)

	resetHits := func() {
		mu.Lock()
		hits = map[string]webhookPayload{}
		mu.Unlock()
	}
	snapshotHits := func() map[string]webhookPayload {
		mu.Lock()
		defer mu.Unlock()
		cp := make(map[string]webhookPayload, len(hits))
		for k, v := range hits {
			cp[k] = v
		}
		return cp
	}

	finished := time.Date(2027, 1, 2, 8, 30, 0, 0, time.UTC)

	t.Run("always(含空值默认) + completed 仅推送 Enabled&&OnSuccess", func(t *testing.T) {
		resetHits()
		disp.NotifyAutomationResult(context.Background(),
			model.AgentAutomation{ID: "auto_1", UserID: 1, Name: "每日早报", NotifyPolicy: ""},
			model.AutomationInvocation{ID: "inv_1", SessionID: "s1", SandboxID: "sb1", Status: "completed", OutputPreview: "今日天气晴", FinishedAt: &finished},
		)
		got := snapshotHits()
		if len(got) != 2 {
			t.Fatalf("应精确命中 2 个可用成功渠道，实际命中 %d: %+v", len(got), got)
		}
		if _, ok := got["/ch-success"]; !ok {
			t.Fatal("缺少 /ch-success 推送")
		}
		if p, ok := got["/ch-both"]; !ok || p.Title != "[定时任务完成] 每日早报" || p.Body != "今日天气晴" {
			t.Fatalf("/ch-both 推送内容异常: %+v", p)
		}
	})

	t.Run("on_failure + completed 跳过全部推送", func(t *testing.T) {
		resetHits()
		disp.NotifyAutomationResult(context.Background(),
			model.AgentAutomation{ID: "auto_2", UserID: 1, Name: "数据巡检", NotifyPolicy: "on_failure"},
			model.AutomationInvocation{ID: "inv_2", Status: "completed", OutputPreview: "正常"},
		)
		if got := snapshotHits(); len(got) != 0 {
			t.Fatalf("on_failure 下成功任务不应推送，实际命中: %+v", got)
		}
	})

	t.Run("on_failure + failed 仅推送 Enabled&&OnFailure 且容忍单渠道报错", func(t *testing.T) {
		resetHits()
		disp.NotifyAutomationResult(context.Background(),
			model.AgentAutomation{ID: "auto_2", UserID: 1, Name: "数据巡检", NotifyPolicy: "on_failure"},
			model.AutomationInvocation{ID: "inv_3", SessionID: "s2", SandboxID: "sb2", Status: "failed", ErrorText: "数据库连接超时", FinishedAt: &finished},
		)
		got := snapshotHits()
		if len(got) != 2 {
			t.Fatalf("应精确命中 2 个可用失败渠道，实际命中 %d: %+v", len(got), got)
		}
		if _, ok := got["/ch-failure"]; !ok {
			t.Fatal("缺少 /ch-failure 推送")
		}
		if p, ok := got["/ch-both"]; !ok || p.Title != "[定时任务失败] 数据巡检" || p.Body != "数据库连接超时" || p.Event != "automation.failed" {
			t.Fatalf("/ch-both 失败推送内容异常: %+v", p)
		}
	})

	t.Run("never 策略或 skipped 状态均不推送", func(t *testing.T) {
		resetHits()
		disp.NotifyAutomationResult(context.Background(),
			model.AgentAutomation{ID: "auto_3", UserID: 1, Name: "静默任务", NotifyPolicy: "never"},
			model.AutomationInvocation{ID: "inv_4", Status: "failed", ErrorText: "错误"},
		)
		disp.NotifyAutomationResult(context.Background(),
			model.AgentAutomation{ID: "auto_4", UserID: 1, Name: "跳过任务", NotifyPolicy: "always"},
			model.AutomationInvocation{ID: "inv_5", Status: "skipped"},
		)
		if got := snapshotHits(); len(got) != 0 {
			t.Fatalf("never 或 skipped 均不应触发任何推送，实际命中: %+v", got)
		}
	})
}
