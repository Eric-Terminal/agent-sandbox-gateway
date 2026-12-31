package netguard

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
)

// 编译期确保 SafeRouter 实现 Router 接口契约。
var _ Router = (*SafeRouter)(nil)

// SafeRouter 提供防 DNS 重绑定直连拨号与可选上游代理隧道的智能双通道出站能力。
// 当 TunnelProxyURL 为空时，所有公网流量平滑回退为经过底层 Control 校验的安全直连。
type SafeRouter struct {
	cfg           config.NetworkConfig
	tunnelURL     *url.URL
	directDomains []string

	mu           sync.RWMutex
	extraBlocked []*net.IPNet

	// 以下字段仅供同包单元测试注入模拟解析器或测试本地 HTTP 服务，生产环境保持默认零值。
	allowInsecureHTTP bool
	resolver          func(ctx context.Context, host string) ([]net.IP, error)
}

// NewSafeRouter 根据网络配置初始化双通道安全路由器。
func NewSafeRouter(cfg config.NetworkConfig) (*SafeRouter, error) {
	r := &SafeRouter{
		cfg: cfg,
	}

	if raw := strings.TrimSpace(cfg.TunnelProxyURL); raw != "" {
		u, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("解析出站隧道代理地址失败: %w", err)
		}
		scheme := strings.ToLower(u.Scheme)
		switch scheme {
		case "http", "https", "socks5", "socks5h":
		default:
			return nil, fmt.Errorf("不支持的出站隧道代理协议 %q（仅支持 http/https/socks5/socks5h）", u.Scheme)
		}
		if u.Host == "" {
			return nil, errors.New("出站隧道代理地址缺少主机与端口")
		}
		r.tunnelURL = u
	}

	domains := make([]string, 0, len(cfg.DirectDomains))
	for _, d := range cfg.DirectDomains {
		clean := strings.TrimPrefix(NormalizeHost(d), ".")
		if clean != "" {
			domains = append(domains, clean)
		}
	}
	r.directDomains = domains
	return r, nil
}

// SetExtraBlockedCIDRs 追加部署环境自定义的额外封禁网段（线程安全）。
func (r *SafeRouter) SetExtraBlockedCIDRs(cidrs []string) error {
	parsed, err := ParseCIDRs(cidrs)
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.extraBlocked = parsed
	r.mu.Unlock()
	return nil
}

func (r *SafeRouter) snapshotExtraBlocked() []*net.IPNet {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.extraBlocked) == 0 {
		return nil
	}
	cp := make([]*net.IPNet, len(r.extraBlocked))
	copy(cp, r.extraBlocked)
	return cp
}

// IsBlockedIP 结合内置 IANA 标准保留段与额外自定义封禁段检查给定 IP。
func (r *SafeRouter) IsBlockedIP(ip net.IP) bool {
	return isBlockedIPWithExtra(ip, r.snapshotExtraBlocked())
}

// ValidateTargetHost 对目标主机执行静态安全预检（供 EgressProxy 与路由层复用）。
func (r *SafeRouter) ValidateTargetHost(host string) error {
	return ValidateTargetHost(host, r.snapshotExtraBlocked())
}

// ShouldDirect 判断给定主机是否应走服务器直连通道。
// 未配置 TunnelProxyURL 时全部走安全直连；配置后命中 cfg.DirectDomains 精确或后缀匹配时走直连，其余走隧道代理。
func (r *SafeRouter) ShouldDirect(host string) bool {
	if r.tunnelURL == nil {
		return true
	}
	h := NormalizeHost(host)
	if h == "" {
		return true
	}
	for _, d := range r.directDomains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

// ValidateUpstreamBaseURL 校验用户配置的上游模型 API Base URL，防止配置期 SSRF。
func (r *SafeRouter) ValidateUpstreamBaseURL(rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return fmt.Errorf("%w: 上游 Base URL 不能为空", ErrBlockedTarget)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("上游 Base URL 格式非法: %w", err)
	}
	return r.validateURL(u, true)
}

func (r *SafeRouter) validateURL(u *url.URL, checkDNS bool) error {
	if u == nil {
		return fmt.Errorf("%w: URL 不能为空", ErrBlockedTarget)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(r.allowInsecureHTTP && scheme == "http") {
		return fmt.Errorf("%w: 上游地址仅允许使用 https 协议", ErrBlockedTarget)
	}
	if u.User != nil {
		return fmt.Errorf("%w: 上游地址禁止包含账号密码信息", ErrBlockedTarget)
	}

	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("%w: 上游地址缺少主机名", ErrBlockedTarget)
	}

	if portStr := u.Port(); portStr != "" {
		portNum, err := strconv.Atoi(portStr)
		if err != nil || portNum < 1 || portNum > 65535 {
			return fmt.Errorf("%w: 无效的端口号 %q", ErrBlockedTarget, portStr)
		}
		if _, blocked := blockedInfraPorts[portNum]; blocked {
			return fmt.Errorf("%w: 禁止连接高危基础设施端口 %d", ErrBlockedTarget, portNum)
		}
	}

	extra := r.snapshotExtraBlocked()
	if err := ValidateTargetHost(host, extra); err != nil {
		return err
	}

	// 字面量 IP 已在 ValidateTargetHost 中完成校验，无需再做 DNS 解析。
	if net.ParseIP(NormalizeHost(host)) != nil {
		return nil
	}
	if !checkDNS {
		return nil
	}

	if r.ShouldDirect(host) {
		// 直连通道：强制本地 DNS 解析并确保所有返回 IP 均为合法公网 IP。
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ips, err := r.lookupIPs(ctx, host)
		if err != nil {
			return fmt.Errorf("解析上游域名 %s 失败: %w", host, err)
		}
		if len(ips) == 0 {
			return fmt.Errorf("上游域名 %s 未返回任何可用 IP 地址", host)
		}
		for _, ip := range ips {
			if isBlockedIPWithExtra(ip, extra) {
				return fmt.Errorf("%w: 上游域名 %s 解析到保留或私网地址 %s", ErrBlockedTarget, host, ip.String())
			}
		}
		return nil
	}

	// 隧道通道：做本地轻量辅助复查，拦截明确指向私有内网段的记录；
	// 不因本地网络 DNS 污染返回 0.0.0.0/127.0.0.1 或超时而误杀正常海外域名，实际解析交由远端出口完成。
	return r.checkTunnelHostLocalDNS(context.Background(), host, extra)
}

func (r *SafeRouter) checkTunnelHostLocalDNS(parentCtx context.Context, host string, extra []*net.IPNet) error {
	ctx, cancel := context.WithTimeout(parentCtx, 3*time.Second)
	defer cancel()
	ips, err := r.lookupIPs(ctx, host)
	if err != nil {
		// 受限网络下本地 DNS 可能对海外域名丢包或超时，放行交由远端代理隧道解析。
		return nil
	}
	for _, ip := range ips {
		if isStrictPrivateIP(ip, extra) {
			return fmt.Errorf("%w: 域名 %s 在本地解析到私网地址 %s，已阻断隧道转发", ErrBlockedTarget, host, ip.String())
		}
	}
	return nil
}

func (r *SafeRouter) lookupIPs(ctx context.Context, host string) ([]net.IP, error) {
	if r.resolver != nil {
		return r.resolver(ctx, host)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// NewSafeHTTPClient 构造带防 DNS 重绑定拨号、双通道智能分流及 301/302 重定向二次校验的安全 HTTP 客户端。
func (r *SafeRouter) NewSafeHTTPClient(timeout time.Duration) *http.Client {
	transport := &http.Transport{
		// 显式清空默认 Proxy，防止被宿主环境变量 HTTP_PROXY 劫持绕过 SafeRouter 分流与私网拦截。
		Proxy:                 nil,
		DialContext:           r.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("HTTP 重定向次数超过上限 (10)")
			}
			// 禁止从 HTTPS 降级重定向至明文 HTTP。
			if len(via) > 0 && strings.EqualFold(via[len(via)-1].URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("%w: 禁止从 HTTPS 重定向降级到 %s", ErrBlockedTarget, req.URL.Scheme)
			}
			if err := r.validateURL(req.URL, false); err != nil {
				return fmt.Errorf("重定向目标被安全策略拒绝: %w", err)
			}
			return nil
		},
	}
}

// DialContext 提供双通道安全 TCP 拨号：
// - 入口统一拦截私网字面量 IP、变形 IP、内网后缀及泛解析 DNS 重绑定域名；
// - 直连通道通过 net.Dialer.Control 在内核 connect() 前最后一微秒校验真实 IP，根治 TTL=0 DNS Rebinding；
// - 隧道通道对非 IP 域名先做本地私网辅助复查，再通过 HTTP CONNECT 或 SOCKS5 交由远端代理出口解析与连接。
func (r *SafeRouter) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("目标地址格式非法 %q: %w", addr, err)
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("%w: 目标端口非法 %q", ErrBlockedTarget, port)
	}

	extra := r.snapshotExtraBlocked()
	if err := ValidateTargetHost(host, extra); err != nil {
		return nil, err
	}

	if r.ShouldDirect(host) {
		return r.dialDirect(ctx, network, host, port, extra)
	}

	if net.ParseIP(NormalizeHost(host)) == nil {
		if err := r.checkTunnelHostLocalDNS(ctx, host, extra); err != nil {
			return nil, err
		}
	}
	return r.dialViaTunnel(ctx, host, port)
}

func (r *SafeRouter) dialDirect(ctx context.Context, network, host, port string, extra []*net.IPNet) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
		// Control 在底层 socket 执行 connect() 系统调用前触发，此时 address 已是最终解析后的真实 IP:port，
		// 彻底消除校验与连接之间的 TOCTOU (TTL=0 DNS Rebinding) 窗口。
		Control: func(netName, address string, _ syscall.RawConn) error {
			ipStr, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: 无法解析底层连接地址 %s", ErrBlockedTarget, address)
			}
			if idx := strings.IndexByte(ipStr, '%'); idx >= 0 {
				ipStr = ipStr[:idx]
			}
			ip := net.ParseIP(ipStr)
			if isBlockedIPWithExtra(ip, extra) {
				return fmt.Errorf("%w: 底层拨号拦截到保留或私网目标 %s", ErrBlockedTarget, ipStr)
			}
			return nil
		},
	}

	// 若测试注入了自定义解析器，则先解析出 IP 再直连（仍经过上面的 Control 最终兜底）。
	if r.resolver != nil && net.ParseIP(NormalizeHost(host)) == nil {
		ips, err := r.resolver(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("解析目标主机 %s 失败: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("目标主机 %s 未解析到任何 IP", host)
		}
		var lastErr error
		for _, ip := range ips {
			if isBlockedIPWithExtra(ip, extra) {
				return nil, fmt.Errorf("%w: 目标主机 %s 解析到保留或私网地址 %s", ErrBlockedTarget, host, ip.String())
			}
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}

	return dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
}

func (r *SafeRouter) dialViaTunnel(ctx context.Context, targetHost, targetPort string) (net.Conn, error) {
	if r.tunnelURL == nil {
		return nil, errors.New("未配置出站隧道代理地址")
	}

	proxyAddr := r.tunnelURL.Host
	scheme := strings.ToLower(r.tunnelURL.Scheme)
	if _, _, err := net.SplitHostPort(proxyAddr); err != nil {
		switch scheme {
		case "https":
			proxyAddr = net.JoinHostPort(proxyAddr, "443")
		case "socks5", "socks5h":
			proxyAddr = net.JoinHostPort(proxyAddr, "1080")
		default:
			proxyAddr = net.JoinHostPort(proxyAddr, "80")
		}
	}

	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("连接上游出站代理隧道失败: %w", err)
	}

	if scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: r.tunnelURL.Hostname(),
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("与 HTTPS 出站代理隧道 TLS 握手失败: %w", err)
		}
		conn = tlsConn
	}

	// 将调用方 ctx 截止时间应用到隧道握手阶段，防止僵死代理卡死连接。
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	}

	var tunConn net.Conn
	switch scheme {
	case "http", "https":
		tunConn, err = handshakeHTTPConnect(conn, r.tunnelURL.User, targetHost, targetPort)
	case "socks5", "socks5h":
		tunConn, err = handshakeSOCKS5(conn, r.tunnelURL.User, targetHost, targetPort)
	default:
		err = fmt.Errorf("不支持的隧道协议: %s", scheme)
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	// 握手完成后清除握手期超时限制，交由上层请求/读写自行控制生命周期。
	_ = tunConn.SetDeadline(time.Time{})
	return tunConn, nil
}

func handshakeHTTPConnect(conn net.Conn, user *url.Userinfo, targetHost, targetPort string) (net.Conn, error) {
	authority := net.JoinHostPort(targetHost, targetPort)
	var sb strings.Builder
	sb.WriteString("CONNECT ")
	sb.WriteString(authority)
	sb.WriteString(" HTTP/1.1\r\nHost: ")
	sb.WriteString(authority)
	sb.WriteString("\r\n")
	if user != nil {
		pass, _ := user.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(user.Username() + ":" + pass))
		sb.WriteString("Proxy-Authorization: Basic ")
		sb.WriteString(cred)
		sb.WriteString("\r\n")
	}
	sb.WriteString("\r\n")

	if _, err := io.WriteString(conn, sb.String()); err != nil {
		return nil, fmt.Errorf("发送代理 CONNECT 请求失败: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, fmt.Errorf("读取代理 CONNECT 响应失败: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("出站代理拒绝建立隧道: HTTP %s", resp.Status)
	}

	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// handshakeSOCKS5 实现标准 RFC 1928 / RFC 1929 客户端握手，对域名使用 ATYP=0x03 由远端解析。
func handshakeSOCKS5(conn net.Conn, user *url.Userinfo, targetHost, targetPort string) (net.Conn, error) {
	methods := []byte{0x00}
	if user != nil {
		methods = []byte{0x00, 0x02}
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return nil, fmt.Errorf("发送 SOCKS5 握手包失败: %w", err)
	}

	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return nil, fmt.Errorf("读取 SOCKS5 认证协商响应失败: %w", err)
	}
	if methodResp[0] != 0x05 {
		return nil, fmt.Errorf("非法的 SOCKS5 协议版本: 0x%02x", methodResp[0])
	}

	switch methodResp[1] {
	case 0x00:
		// 无需认证
	case 0x02:
		if user == nil {
			return nil, errors.New("SOCKS5 代理要求用户名密码认证，但未提供凭据")
		}
		uname := user.Username()
		pass, _ := user.Password()
		if len(uname) > 255 || len(pass) > 255 {
			return nil, errors.New("SOCKS5 认证用户名或密码长度超出协议限制")
		}
		authReq := make([]byte, 0, 3+len(uname)+len(pass))
		authReq = append(authReq, 0x01, byte(len(uname)))
		authReq = append(authReq, uname...)
		authReq = append(authReq, byte(len(pass)))
		authReq = append(authReq, pass...)
		if _, err := conn.Write(authReq); err != nil {
			return nil, fmt.Errorf("发送 SOCKS5 认证请求失败: %w", err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return nil, fmt.Errorf("读取 SOCKS5 认证结果失败: %w", err)
		}
		if authResp[1] != 0x00 {
			return nil, errors.New("SOCKS5 代理认证失败")
		}
	default:
		return nil, fmt.Errorf("SOCKS5 代理无可用认证方式 (0x%02x)", methodResp[1])
	}

	portNum, err := strconv.Atoi(targetPort)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("无效的目标端口 %q", targetPort)
	}

	req := make([]byte, 0, 7+len(targetHost))
	req = append(req, 0x05, 0x01, 0x00) // VER=5, CMD=CONNECT, RSV=0
	if ip := net.ParseIP(NormalizeHost(targetHost)); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(targetHost) > 255 {
			return nil, errors.New("SOCKS5 目标域名长度超过 255 字节")
		}
		req = append(req, 0x03, byte(len(targetHost)))
		req = append(req, targetHost...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(portNum))
	req = append(req, portBuf[:]...)

	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("发送 SOCKS5 CONNECT 请求失败: %w", err)
	}

	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return nil, fmt.Errorf("读取 SOCKS5 CONNECT 响应头失败: %w", err)
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		return nil, fmt.Errorf("SOCKS5 代理建连失败，错误码: 0x%02x", head[1])
	}

	// 按 ATYP 消费绑定地址与端口字节，保持流偏移干净。
	var discardLen int
	switch head[3] {
	case 0x01:
		discardLen = 4 + 2
	case 0x04:
		discardLen = 16 + 2
	case 0x03:
		var domainLen [1]byte
		if _, err := io.ReadFull(conn, domainLen[:]); err != nil {
			return nil, fmt.Errorf("读取 SOCKS5 响应域名长度失败: %w", err)
		}
		discardLen = int(domainLen[0]) + 2
	default:
		return nil, fmt.Errorf("SOCKS5 响应包含未知地址类型: 0x%02x", head[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(discardLen)); err != nil {
		return nil, fmt.Errorf("读取 SOCKS5 绑定地址失败: %w", err)
	}

	return conn, nil
}

// bufferedConn 包装 bufio.Reader，确保代理响应解析后预读的后续应用层数据不会丢失。
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}
