package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/netguard"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

const (
	defaultSendTimeout    = 15 * time.Second
	maxResponseBodyBytes  = 64 * 1024
	discordMaxBodyRunes   = 1800
	discordMaxTitleRunes  = 180
	errorPreviewMaxRunes  = 240
	notifyUserAgentHeader = "AgentSandboxGateway-Notify/1.0"
)

// Dispatcher 负责统一管理通知渠道配置加密、单渠道真实协议发送与定时任务结果并发推送。
type Dispatcher struct {
	repo   store.Repository
	vault  *crypto.Vault
	router netguard.Router
}

// NewDispatcher 创建主动消息推送分发器。
func NewDispatcher(repo store.Repository, vault *crypto.Vault, router netguard.Router) *Dispatcher {
	return &Dispatcher{
		repo:   repo,
		vault:  vault,
		router: router,
	}
}

// ValidateAndSeal 校验、防 SSRF 检测并加密指定渠道的配置 JSON，返回密文与脱敏目标展示文本。
func (d *Dispatcher) ValidateAndSeal(
	provider model.NotificationProvider,
	rawConfig json.RawMessage,
) (encryptedJSON string, maskedTarget string, err error) {
	if d == nil {
		return "", "", errors.New("消息推送分发器未初始化")
	}
	return ValidateAndSealConfig(d.vault, d.router, provider, rawConfig)
}

// SendOne 解密单个通知渠道配置，通过安全出站客户端向目标推送服务发送标准格式消息并校验业务回执。
func (d *Dispatcher) SendOne(ctx context.Context, ch model.NotificationChannel, msg Message) error {
	if d == nil || d.vault == nil || d.router == nil {
		return errors.New("消息推送分发器缺少必需依赖")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if msg.Timestamp.IsZero() {
		msg.Timestamp = time.Now().UTC()
	}

	plainJSON, err := d.vault.DecryptString(ch.EncryptedConfigJSON)
	if err != nil {
		return fmt.Errorf("解密通知渠道配置失败: %w", err)
	}
	var cfg ChannelConfig
	if err := json.Unmarshal([]byte(plainJSON), &cfg); err != nil {
		return fmt.Errorf("解析已保存的通知渠道配置失败: %w", err)
	}

	provider := model.NotificationProvider(strings.ToLower(strings.TrimSpace(string(ch.Provider))))
	targetURL, bodyBytes, extraHeaders, err := d.buildProviderRequest(provider, cfg, msg)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("构造推送 HTTP 请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", notifyUserAgentHeader)
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	client := d.router.NewSafeHTTPClient(defaultSendTimeout)
	resp, err := client.Do(req)
	if err != nil {
		// 剥离 *url.Error 中携带的完整 URL，避免日志泄露 BotToken、Bark Key 或 Webhook 密钥。
		var urlErr *url.Error
		if errors.As(err, &urlErr) && urlErr.Err != nil {
			return fmt.Errorf("发送 %s 推送请求失败: %w", provider, urlErr.Err)
		}
		return fmt.Errorf("发送 %s 推送请求失败: %w", provider, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return fmt.Errorf("读取 %s 推送响应失败: %w", provider, err)
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		preview := truncateRunes(strings.TrimSpace(string(respBody)), errorPreviewMaxRunes)
		if preview == "" {
			return fmt.Errorf("%s 推送返回非成功状态码: HTTP %d", provider, resp.StatusCode)
		}
		return fmt.Errorf("%s 推送返回非成功状态码: HTTP %d (%s)", provider, resp.StatusCode, preview)
	}

	return checkProviderBusinessError(provider, respBody)
}

// SendTest 向用户指定的单个已保存通知渠道发送连通性测试消息。
func (d *Dispatcher) SendTest(ctx context.Context, userID, channelID int64) error {
	if d == nil || d.repo == nil {
		return errors.New("消息推送分发器存储层未初始化")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	ch, err := d.repo.GetNotificationChannel(ctx, userID, channelID)
	if err != nil {
		return fmt.Errorf("查询通知渠道失败: %w", err)
	}

	testMsg := Message{
		Title:     "[Sandbox Gateway] 消息推送测试",
		Body:      "如果你收到这条消息，说明定时任务主动通知渠道已配置成功。",
		Status:    "test",
		Timestamp: time.Now().UTC(),
	}
	return d.SendOne(ctx, *ch, testMsg)
}

// NotifyAutomationResult 按任务级策略与渠道级开关并发推送定时任务执行结果，单渠道失败仅记警告日志不阻塞主流程。
func (d *Dispatcher) NotifyAutomationResult(ctx context.Context, auto model.AgentAutomation, inv model.AutomationInvocation) {
	if d == nil || d.repo == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}

	status := strings.ToLower(strings.TrimSpace(inv.Status))
	if status == "skipped" || (status != "completed" && status != "failed") {
		return
	}

	policy := strings.ToLower(strings.TrimSpace(auto.NotifyPolicy))
	if policy == "" {
		policy = "always"
	}
	if policy == "never" {
		return
	}
	if policy == "on_failure" && status == "completed" {
		return
	}

	channels, err := d.repo.ListNotificationChannels(ctx, auto.UserID)
	if err != nil {
		slog.Warn("查询用户主动通知渠道失败，跳过定时任务结果推送",
			"user_id", auto.UserID,
			"automation_id", auto.ID,
			"error", err,
		)
		return
	}

	targets := make([]model.NotificationChannel, 0, len(channels))
	for _, nc := range channels {
		if !nc.Enabled {
			continue
		}
		if status == "completed" && !nc.OnSuccess {
			continue
		}
		if status == "failed" && !nc.OnFailure {
			continue
		}
		targets = append(targets, nc)
	}
	if len(targets) == 0 {
		return
	}

	msg := buildAutomationMessage(auto, inv, status)

	var wg sync.WaitGroup
	for _, ch := range targets {
		ch := ch
		wg.Add(1)
		go func() {
			defer wg.Done()
			sendCtx, cancel := context.WithTimeout(ctx, defaultSendTimeout)
			defer cancel()
			if err := d.SendOne(sendCtx, ch, msg); err != nil {
				slog.Warn("定时任务主动消息推送失败",
					"user_id", auto.UserID,
					"automation_id", auto.ID,
					"invocation_id", inv.ID,
					"channel_id", ch.ID,
					"channel_name", ch.Name,
					"provider", ch.Provider,
					"error", err,
				)
			}
		}()
	}
	wg.Wait()
}

type webhookPayload struct {
	Event        string `json:"event"`
	Title        string `json:"title"`
	Body         string `json:"body"`
	AutomationID string `json:"automation_id"`
	SessionID    string `json:"session_id"`
	SandboxID    string `json:"sandbox_id"`
	Timestamp    string `json:"timestamp"`
}

// buildProviderRequest 校验目标地址防 SSRF 并按各推送渠道协议生成请求 URL、JSON 报文与签名头。
func (d *Dispatcher) buildProviderRequest(
	provider model.NotificationProvider,
	cfg ChannelConfig,
	msg Message,
) (targetURL string, bodyBytes []byte, headers map[string]string, err error) {
	switch provider {
	case model.NotifyBark:
		endpoint, _, err := resolveBarkEndpoint(cfg)
		if err != nil {
			return "", nil, nil, err
		}
		if err := d.router.ValidateUpstreamBaseURL(endpoint); err != nil {
			return "", nil, nil, fmt.Errorf("Bark 推送地址未通过安全校验: %w", err)
		}
		payload := map[string]string{
			"title": msg.Title,
			"body":  msg.Body,
			"group": "SandboxGateway",
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return "", nil, nil, fmt.Errorf("序列化 Bark 报文失败: %w", err)
		}
		return endpoint, b, nil, nil

	case model.NotifyTelegram:
		apiBase, endpoint, _, err := resolveTelegramEndpoint(cfg)
		if err != nil {
			return "", nil, nil, err
		}
		if err := d.router.ValidateUpstreamBaseURL(apiBase); err != nil {
			return "", nil, nil, fmt.Errorf("Telegram API 地址未通过安全校验: %w", err)
		}
		payload := map[string]string{
			"chat_id": strings.TrimSpace(cfg.ChatID),
			"text":    joinTitleAndBody(msg.Title, msg.Body),
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return "", nil, nil, fmt.Errorf("序列化 Telegram 报文失败: %w", err)
		}
		return endpoint, b, nil, nil

	case model.NotifyFeishu:
		targetURL = strings.TrimSpace(cfg.URL)
		if targetURL == "" {
			return "", nil, nil, errors.New("飞书推送地址为空")
		}
		if err := d.router.ValidateUpstreamBaseURL(targetURL); err != nil {
			return "", nil, nil, fmt.Errorf("飞书推送地址未通过安全校验: %w", err)
		}
		payload := map[string]any{
			"msg_type": "text",
			"content": map[string]string{
				"text": joinTitleAndBody(msg.Title, msg.Body),
			},
		}
		if secret := strings.TrimSpace(cfg.Secret); secret != "" {
			ts := strconv.FormatInt(msg.Timestamp.Unix(), 10)
			payload["timestamp"] = ts
			payload["sign"] = computeFeishuSign(ts, secret)
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return "", nil, nil, fmt.Errorf("序列化飞书报文失败: %w", err)
		}
		return targetURL, b, nil, nil

	case model.NotifyWeCom:
		targetURL = strings.TrimSpace(cfg.URL)
		if targetURL == "" {
			return "", nil, nil, errors.New("企业微信推送地址为空")
		}
		if err := d.router.ValidateUpstreamBaseURL(targetURL); err != nil {
			return "", nil, nil, fmt.Errorf("企业微信推送地址未通过安全校验: %w", err)
		}
		payload := map[string]any{
			"msgtype": "text",
			"text": map[string]string{
				"content": joinTitleAndBody(msg.Title, msg.Body),
			},
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return "", nil, nil, fmt.Errorf("序列化企业微信报文失败: %w", err)
		}
		return targetURL, b, nil, nil

	case model.NotifyDiscord:
		targetURL = strings.TrimSpace(cfg.URL)
		if targetURL == "" {
			return "", nil, nil, errors.New("Discord 推送地址为空")
		}
		if err := d.router.ValidateUpstreamBaseURL(targetURL); err != nil {
			return "", nil, nil, fmt.Errorf("Discord 推送地址未通过安全校验: %w", err)
		}
		title := truncateRunes(msg.Title, discordMaxTitleRunes)
		body := truncateRunes(msg.Body, discordMaxBodyRunes)
		payload := map[string]string{
			"username": "Sandbox Gateway",
			"content":  "**" + title + "**\n" + body,
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return "", nil, nil, fmt.Errorf("序列化 Discord 报文失败: %w", err)
		}
		return targetURL, b, nil, nil

	case model.NotifyWebhook:
		targetURL = strings.TrimSpace(cfg.URL)
		if targetURL == "" {
			return "", nil, nil, errors.New("Webhook 推送地址为空")
		}
		if err := d.router.ValidateUpstreamBaseURL(targetURL); err != nil {
			return "", nil, nil, fmt.Errorf("Webhook 推送地址未通过安全校验: %w", err)
		}
		payload := webhookPayload{
			Event:        "automation." + msg.Status,
			Title:        msg.Title,
			Body:         msg.Body,
			AutomationID: msg.AutomationID,
			SessionID:    msg.SessionID,
			SandboxID:    msg.SandboxID,
			Timestamp:    msg.Timestamp.UTC().Format(time.RFC3339),
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return "", nil, nil, fmt.Errorf("序列化 Webhook 报文失败: %w", err)
		}
		if secret := strings.TrimSpace(cfg.Secret); secret != "" {
			headers = map[string]string{
				"X-ASG-Signature": "sha256=" + computeWebhookHMAC(b, secret),
			}
		}
		return targetURL, b, headers, nil

	default:
		return "", nil, nil, fmt.Errorf("不支持的通知渠道类型: %q", provider)
	}
}

// checkProviderBusinessError 识别部分即时通讯接口在 HTTP 200 下通过 JSON 业务码返回失败的场景。
func checkProviderBusinessError(provider model.NotificationProvider, respBody []byte) error {
	trimmed := bytes.TrimSpace(respBody)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}

	switch provider {
	case model.NotifyTelegram:
		var res struct {
			OK          *bool  `json:"ok"`
			ErrorCode   int    `json:"error_code"`
			Description string `json:"description"`
		}
		if err := json.Unmarshal(trimmed, &res); err == nil && res.OK != nil && !*res.OK {
			return fmt.Errorf("Telegram 推送返回业务错误 (error_code=%d): %s", res.ErrorCode, strings.TrimSpace(res.Description))
		}

	case model.NotifyFeishu:
		var res struct {
			Code          int    `json:"code"`
			Msg           string `json:"msg"`
			StatusCode    int    `json:"StatusCode"`
			StatusMessage string `json:"StatusMessage"`
		}
		if err := json.Unmarshal(trimmed, &res); err == nil {
			if res.Code != 0 {
				return fmt.Errorf("飞书推送返回业务错误 (code=%d): %s", res.Code, strings.TrimSpace(res.Msg))
			}
			if res.StatusCode != 0 {
				return fmt.Errorf("飞书推送返回业务错误 (StatusCode=%d): %s", res.StatusCode, strings.TrimSpace(res.StatusMessage))
			}
		}

	case model.NotifyWeCom:
		var res struct {
			ErrCode int    `json:"errcode"`
			ErrMsg  string `json:"errmsg"`
		}
		if err := json.Unmarshal(trimmed, &res); err == nil && res.ErrCode != 0 {
			return fmt.Errorf("企业微信推送返回业务错误 (errcode=%d): %s", res.ErrCode, strings.TrimSpace(res.ErrMsg))
		}

	case model.NotifyBark:
		var res struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(trimmed, &res); err == nil && res.Code != 0 && res.Code != http.StatusOK {
			return fmt.Errorf("Bark 推送返回业务错误 (code=%d): %s", res.Code, strings.TrimSpace(res.Message))
		}
	}

	return nil
}

// computeFeishuSign 按飞书自定义机器人规范计算签名：以 "timestamp\nsecret" 作为 HMAC-SHA256 密钥对空消息求 MAC 后 Base64 编码。
func computeFeishuSign(timestamp, secret string) string {
	key := timestamp + "\n" + secret
	mac := hmac.New(sha256.New, []byte(key))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// computeWebhookHMAC 计算通用 Webhook 原始请求体字节的 HMAC-SHA256 十六进制摘要。
func computeWebhookHMAC(body []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func buildAutomationMessage(auto model.AgentAutomation, inv model.AutomationInvocation, status string) Message {
	taskName := strings.TrimSpace(auto.Name)
	if taskName == "" {
		taskName = auto.ID
	}

	ts := time.Now().UTC()
	if inv.FinishedAt != nil && !inv.FinishedAt.IsZero() {
		ts = inv.FinishedAt.UTC()
	}

	var title, body string
	if status == "completed" {
		title = "[定时任务完成] " + taskName
		body = strings.TrimSpace(inv.OutputPreview)
		if body == "" {
			body = "任务已执行完成，无文本输出摘要。"
		}
	} else {
		title = "[定时任务失败] " + taskName
		body = strings.TrimSpace(inv.ErrorText)
		if body == "" {
			body = strings.TrimSpace(inv.OutputPreview)
		}
		if body == "" {
			body = "任务执行失败，未返回具体错误详情。"
		}
	}

	return Message{
		Title:        title,
		Body:         body,
		AutomationID: auto.ID,
		SessionID:    inv.SessionID,
		SandboxID:    inv.SandboxID,
		Status:       status,
		Timestamp:    ts,
	}
}

func joinTitleAndBody(title, body string) string {
	if title == "" {
		return body
	}
	if body == "" {
		return title
	}
	return title + "\n\n" + body
}

// truncateRunes 按 Unicode 字符数安全截断长文本，保证不破坏多字节 UTF-8 字符边界。
func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}
