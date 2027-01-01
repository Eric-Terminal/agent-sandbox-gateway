// Package notify 提供 Agent 定时任务与告警的主动消息推送引擎，支持 Bark、Telegram、飞书、企业微信、Discord 与通用 Webhook。
package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/netguard"
)

const (
	defaultBarkServerBase  = "https://api.day.app"
	defaultTelegramAPIBase = "https://api.telegram.org"
)

// Message 表示一次主动消息推送的统一内容载体。
type Message struct {
	Title        string // 例如 "[定时任务完成] 每日早报" 或 "[定时任务失败] 数据巡检"
	Body         string // AI 输出结果摘要或错误信息
	AutomationID string
	SessionID    string
	SandboxID    string
	Status       string // "completed" | "failed" | "test"
	Timestamp    time.Time
}

// ChannelConfig 统一承载 6 类推送渠道的敏感配置（序列化为 JSON 后由 Vault AES-256-GCM 加密存储）。
type ChannelConfig struct {
	// Bark: URL 可填完整地址如 "https://api.day.app/<device_key>" 或自建 Bark 服务器根地址 + DeviceKey
	URL       string `json:"url,omitempty"`
	DeviceKey string `json:"device_key,omitempty"`
	// Telegram: BotToken (如 "123456:ABC-DEF...") + ChatID (如 "-10012345" 或 "987654")，可选 URL 作为 APIBase (默认 "https://api.telegram.org")
	BotToken string `json:"bot_token,omitempty"`
	ChatID   string `json:"chat_id,omitempty"`
	// Webhook / Feishu: 可选签名密钥 Secret（Feishu 用于 timestamp+secret HmacSHA256 sign；通用 Webhook 用于 X-ASG-Signature: sha256=<hex>）
	Secret string `json:"secret,omitempty"`
}

// ValidateAndSealConfig 校验并规范化渠道配置、执行防 SSRF 地址检测、生成脱敏目标摘要，最后用 Vault 加密配置 JSON。
func ValidateAndSealConfig(
	vault *crypto.Vault,
	router netguard.Router,
	provider model.NotificationProvider,
	rawConfig json.RawMessage,
) (encryptedJSON string, maskedTarget string, err error) {
	if vault == nil {
		return "", "", errors.New("加密密钥库未初始化")
	}
	if router == nil {
		return "", "", errors.New("安全网络路由器未初始化")
	}
	if len(bytes.TrimSpace(rawConfig)) == 0 {
		return "", "", errors.New("渠道配置不能为空")
	}

	var cfg ChannelConfig
	if err := json.Unmarshal(rawConfig, &cfg); err != nil {
		return "", "", fmt.Errorf("解析渠道配置 JSON 失败: %w", err)
	}
	cfg.URL = strings.TrimSpace(cfg.URL)
	cfg.DeviceKey = strings.TrimSpace(cfg.DeviceKey)
	cfg.BotToken = strings.TrimSpace(cfg.BotToken)
	cfg.ChatID = strings.TrimSpace(cfg.ChatID)
	cfg.Secret = strings.TrimSpace(cfg.Secret)

	normalizedProvider := model.NotificationProvider(strings.ToLower(strings.TrimSpace(string(provider))))
	var normalizedCfg ChannelConfig

	switch normalizedProvider {
	case model.NotifyBark:
		endpoint, masked, err := resolveBarkEndpoint(cfg)
		if err != nil {
			return "", "", err
		}
		if err := router.ValidateUpstreamBaseURL(endpoint); err != nil {
			return "", "", fmt.Errorf("Bark 推送地址校验失败: %w", err)
		}
		normalizedCfg = ChannelConfig{URL: endpoint}
		maskedTarget = masked

	case model.NotifyTelegram:
		apiBase, _, masked, err := resolveTelegramEndpoint(cfg)
		if err != nil {
			return "", "", err
		}
		if err := router.ValidateUpstreamBaseURL(apiBase); err != nil {
			return "", "", fmt.Errorf("Telegram API 地址校验失败: %w", err)
		}
		normalizedCfg = ChannelConfig{
			URL:      apiBase,
			BotToken: cfg.BotToken,
			ChatID:   cfg.ChatID,
		}
		maskedTarget = masked

	case model.NotifyFeishu, model.NotifyWebhook:
		if cfg.URL == "" {
			return "", "", fmt.Errorf("%s 渠道必须填写推送 Webhook URL", normalizedProvider)
		}
		if err := router.ValidateUpstreamBaseURL(cfg.URL); err != nil {
			return "", "", fmt.Errorf("%s 推送地址校验失败: %w", normalizedProvider, err)
		}
		normalizedCfg = ChannelConfig{
			URL:    cfg.URL,
			Secret: cfg.Secret,
		}
		maskedTarget = maskWebhookURL(cfg.URL)

	case model.NotifyWeCom, model.NotifyDiscord:
		if cfg.URL == "" {
			return "", "", fmt.Errorf("%s 渠道必须填写推送 Webhook URL", normalizedProvider)
		}
		if err := router.ValidateUpstreamBaseURL(cfg.URL); err != nil {
			return "", "", fmt.Errorf("%s 推送地址校验失败: %w", normalizedProvider, err)
		}
		normalizedCfg = ChannelConfig{
			URL: cfg.URL,
		}
		maskedTarget = maskWebhookURL(cfg.URL)

	default:
		return "", "", fmt.Errorf("不支持的通知渠道类型: %q", provider)
	}

	plainBytes, err := json.Marshal(normalizedCfg)
	if err != nil {
		return "", "", fmt.Errorf("序列化通知渠道配置失败: %w", err)
	}
	sealed, err := vault.EncryptString(string(plainBytes))
	if err != nil {
		return "", "", fmt.Errorf("加密通知渠道配置失败: %w", err)
	}
	return sealed, maskedTarget, nil
}

// resolveBarkEndpoint 规范化 Bark 推送端点，兼容「完整 URL 含 Key」及「服务器 URL + DeviceKey」两种填写方式。
func resolveBarkEndpoint(cfg ChannelConfig) (endpoint string, masked string, err error) {
	rawURL := strings.TrimSpace(cfg.URL)
	deviceKey := strings.Trim(strings.TrimSpace(cfg.DeviceKey), "/")

	if rawURL == "" && deviceKey == "" {
		return "", "", errors.New("Bark 渠道必须填写完整推送 URL 或服务器地址与 DeviceKey")
	}
	if rawURL == "" {
		rawURL = defaultBarkServerBase
	}

	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", "", errors.New("Bark 推送地址格式无效，请填写有效的 HTTPS 地址")
	}

	if deviceKey != "" {
		if strings.ContainsAny(deviceKey, "/?# \t\r\n") {
			return "", "", errors.New("Bark DeviceKey 包含非法路径字符")
		}
		cleanPath := strings.TrimRight(u.Path, "/")
		// 若用户同时在 URL 末尾与 DeviceKey 字段填了相同密钥，避免重复拼接。
		if !strings.HasSuffix(cleanPath, "/"+deviceKey) {
			u.Path = cleanPath + "/" + deviceKey
		} else {
			u.Path = cleanPath
		}
	} else {
		cleanPath := strings.TrimRight(u.Path, "/")
		if strings.Trim(cleanPath, "/") == "" {
			return "", "", errors.New("Bark 渠道缺少设备 Key，请在 URL 路径中附带或单独填写 device_key")
		}
		u.Path = cleanPath
	}

	endpoint = u.String()
	return endpoint, maskWebhookURL(endpoint), nil
}

// resolveTelegramEndpoint 校验并拼装 Telegram Bot API 基础地址、sendMessage 端点与脱敏展示文本。
func resolveTelegramEndpoint(cfg ChannelConfig) (apiBase, endpoint, masked string, err error) {
	token := strings.TrimSpace(cfg.BotToken)
	chatID := strings.TrimSpace(cfg.ChatID)
	if token == "" {
		return "", "", "", errors.New("Telegram 渠道必须填写 bot_token")
	}
	if strings.ContainsAny(token, "/?# \t\r\n") {
		return "", "", "", errors.New("Telegram bot_token 包含非法字符")
	}
	if chatID == "" {
		return "", "", "", errors.New("Telegram 渠道必须填写 chat_id")
	}

	apiBase = strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	if apiBase == "" {
		apiBase = defaultTelegramAPIBase
	}
	u, err := url.Parse(apiBase)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", "", "", errors.New("Telegram API 地址格式无效")
	}

	endpoint = apiBase + "/bot" + token + "/sendMessage"
	masked = fmt.Sprintf("TG Chat: %s (Bot %s)", chatID, maskTail(token, 4))
	return apiBase, endpoint, masked, nil
}

// maskWebhookURL 保留协议、域名与路径前缀，对末尾密钥路径段及查询参数值执行脱敏，避免控制面板泄露完整密钥。
func maskWebhookURL(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return "****"
	}

	base := u.Scheme + "://" + u.Host
	rawPath := strings.TrimRight(u.Path, "/")
	maskedPath := ""
	if rawPath != "" {
		parts := strings.Split(strings.TrimPrefix(rawPath, "/"), "/")
		if len(parts) > 0 {
			// 若 URL 带敏感 query 参数（如企微 ?key=xxx），仅在无 query 时脱敏路径末段；
			// 无 query 时末尾路径段即为 webhook token（如飞书 /hook/<token>、Discord /webhooks/<id>/<token>、Bark /<key>）。
			if u.RawQuery == "" {
				parts[len(parts)-1] = maskTail(parts[len(parts)-1], 4)
			}
			maskedPath = "/" + strings.Join(parts, "/")
		}
	}

	maskedQuery := ""
	if u.RawQuery != "" {
		qParts := strings.Split(u.RawQuery, "&")
		out := make([]string, 0, len(qParts))
		for _, pair := range qParts {
			if pair == "" {
				continue
			}
			if k, v, ok := strings.Cut(pair, "="); ok {
				out = append(out, k+"="+maskTail(v, 4))
			} else {
				out = append(out, maskTail(pair, 4))
			}
		}
		if len(out) > 0 {
			maskedQuery = "?" + strings.Join(out, "&")
		}
	}

	return base + maskedPath + maskedQuery
}

// maskTail 仅保留末尾 keep 个字符并在前缀补 ****，避免暴露完整凭证或短密钥。
func maskTail(secret string, keep int) string {
	runes := []rune(strings.TrimSpace(secret))
	if len(runes) <= keep+2 || keep <= 0 {
		return "****"
	}
	return "****" + string(runes[len(runes)-keep:])
}
