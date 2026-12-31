// Package netguard 提供防 DNS 重绑定、防 SSRF 的安全拨号器、双通道智能出站路由与沙箱七层出站过滤网关。
package netguard

import (
	"net/http"
	"time"
)

// Router 抽象供上游大模型请求复用的安全出站 HTTP 客户端与 URL 静态/解析校验能力。
type Router interface {
	// NewSafeHTTPClient 返回具备连接前最后一微秒私网黑洞拦截与国内外智能分流能力的 HTTP 客户端。
	NewSafeHTTPClient(timeout time.Duration) *http.Client

	// ValidateUpstreamBaseURL 校验用户在控制面板填写的上游大模型 Base URL（强制 HTTPS、合法域名/公网 IP、拒绝保留网段）。
	ValidateUpstreamBaseURL(rawURL string) error
}
