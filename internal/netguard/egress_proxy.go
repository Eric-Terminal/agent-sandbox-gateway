package netguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/telemetry"
)

// IPLookupFunc 根据沙箱容器源 IP 反查所属沙箱 ID 与用户 ID，用于访问审计关联。
type IPLookupFunc func(ip string) (sandboxID string, userID int64, ok bool)

type clientLimiter struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// EgressProxy 为隔离沙箱提供七层出站代理：
// 1. 仅放行 HTTP(80) 与 HTTPS CONNECT(443)，阻断所有其他端口；
// 2. 按沙箱源 IP 实施连接速率限制与双向流量带宽限速；
// 3. 复用 SafeRouter 的私网/防重绑定拦截与智能分流能力；
// 4. 输出结构化访问审计日志。
type EgressProxy struct {
	cfg       config.NetworkConfig
	router    *SafeRouter
	ipLookup  IPLookupFunc
	transport *http.Transport

	limMu    sync.Mutex
	limiters map[string]*clientLimiter

	srvMu     sync.Mutex
	server    *http.Server
	listener  net.Listener
	telemetry atomic.Pointer[telemetry.Collector]
}

// SetTelemetry 注入运行态遥测采集器，用于记录脱敏后的沙箱七层出站访问与拦截动态。
func (p *EgressProxy) SetTelemetry(col *telemetry.Collector) {
	p.telemetry.Store(col)
}

// NewEgressProxy 创建沙箱七层出站过滤代理实例。
func NewEgressProxy(cfg config.NetworkConfig, router *SafeRouter, ipLookup func(ip string) (sandboxID string, userID int64, ok bool)) *EgressProxy {
	if cfg.EgressRatePerSec <= 0 {
		cfg.EgressRatePerSec = 25
	}
	if cfg.EgressBurst <= 0 {
		cfg.EgressBurst = 50
	}

	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           router.DialContext,
		MaxIdleConns:          100,
		IdleConnTimeout:       60 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &EgressProxy{
		cfg:       cfg,
		router:    router,
		ipLookup:  ipLookup,
		transport: transport,
		limiters:  make(map[string]*clientLimiter),
	}
}

// Start 在配置的监听地址启动出站代理服务（监听就绪后在后台协程中提供服务）。
func (p *EgressProxy) Start() error {
	addr := strings.TrimSpace(p.cfg.EgressListenAddr)
	if addr == "" {
		addr = "127.0.0.1:3128"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("监听沙箱出站代理地址 %s 失败: %w", addr, err)
	}

	srv := &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 15 * time.Second,
	}

	p.srvMu.Lock()
	p.listener = ln
	p.server = srv
	p.srvMu.Unlock()

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("沙箱出站代理服务异常退出", "addr", ln.Addr().String(), "err", err)
		}
	}()
	return nil
}

// Addr 返回当前实际监听地址（未启动时返回空字符串）。
func (p *EgressProxy) Addr() string {
	p.srvMu.Lock()
	defer p.srvMu.Unlock()
	if p.listener == nil {
		return ""
	}
	return p.listener.Addr().String()
}

// Shutdown 优雅关闭出站代理服务并释放空闲连接。
func (p *EgressProxy) Shutdown(ctx context.Context) error {
	p.srvMu.Lock()
	srv := p.server
	p.srvMu.Unlock()

	p.transport.CloseIdleConnections()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

// ServeHTTP 处理来自沙箱容器的 HTTP(80) 与 HTTPS CONNECT(443) 代理请求。
func (p *EgressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	clientIP := extractClientIP(r.RemoteAddr)
	sandboxID, userID := p.lookupSandbox(clientIP)

	if !p.allowRate(clientIP) {
		p.audit(clientIP, sandboxID, userID, r.Method, r.Host, "blocked", "rate_limited")
		http.Error(w, "请求速率超过出站代理配额限制", http.StatusTooManyRequests)
		return
	}

	if r.Method == http.MethodConnect {
		p.handleConnect(w, r, clientIP, sandboxID, userID)
		return
	}
	p.handleHTTP(w, r, clientIP, sandboxID, userID)
}

func (p *EgressProxy) handleConnect(w http.ResponseWriter, r *http.Request, clientIP, sandboxID string, userID int64) {
	target := r.Host
	if target == "" {
		target = r.URL.Host
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		p.audit(clientIP, sandboxID, userID, r.Method, target, "blocked", "invalid_target")
		http.Error(w, "无效的 CONNECT 目标地址", http.StatusBadRequest)
		return
	}
	if port != "443" {
		p.audit(clientIP, sandboxID, userID, r.Method, target, "blocked", "port_not_allowed")
		http.Error(w, "安全策略拒绝: CONNECT 隧道仅允许访问 443 端口", http.StatusForbidden)
		return
	}

	if err := p.router.ValidateTargetHost(host); err != nil {
		p.audit(clientIP, sandboxID, userID, r.Method, target, "blocked", err.Error())
		http.Error(w, "安全策略拒绝: "+err.Error(), http.StatusForbidden)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		p.audit(clientIP, sandboxID, userID, r.Method, target, "error", "hijack_unsupported")
		http.Error(w, "当前连接不支持隧道劫持", http.StatusInternalServerError)
		return
	}
	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		p.audit(clientIP, sandboxID, userID, r.Method, target, "error", err.Error())
		return
	}
	defer clientConn.Close()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	// 合并客户端在收到 200 前可能已预缓冲的字节，先在本地强制校验首包必须为合法 TLS ClientHello 且 SNI 与目标主机一致，
	// 检验通过后才真正拨号连接上游——彻底封杀借 443 端口偷跑 SSH/明文反弹 Shell/裸 TCP 协议及 Domain Fronting 域前置伪装。
	var initialReader io.Reader = clientConn
	if clientRW != nil && clientRW.Reader.Buffered() > 0 {
		initialReader = io.MultiReader(io.LimitReader(clientRW.Reader, int64(clientRW.Reader.Buffered())), clientConn)
	}

	sni, clientHelloBytes, err := SniffTLSClientHello(clientConn, initialReader, 5*time.Second)
	if err != nil {
		p.audit(clientIP, sandboxID, userID, r.Method, target, "blocked", "non_tls_payload_on_443")
		return
	}

	normHost := NormalizeHost(host)
	normSNI := NormalizeHost(sni)
	if net.ParseIP(normHost) == nil {
		if normSNI == "" || normSNI != normHost {
			p.audit(clientIP, sandboxID, userID, r.Method, target, "blocked", fmt.Sprintf("tls_sni_mismatch(%s)", normSNI))
			return
		}
	} else if normSNI != "" {
		if err := p.router.ValidateTargetHost(normSNI); err != nil {
			p.audit(clientIP, sandboxID, userID, r.Method, target, "blocked", "tls_sni_blocked")
			return
		}
	}

	upstreamConn, err := p.router.DialContext(r.Context(), "tcp", net.JoinHostPort(host, port))
	if err != nil {
		p.audit(clientIP, sandboxID, userID, r.Method, target, "blocked", err.Error())
		return
	}
	defer upstreamConn.Close()

	if _, err := upstreamConn.Write(clientHelloBytes); err != nil {
		return
	}

	p.audit(clientIP, sandboxID, userID, r.Method, target, "allowed", "tls_connect_established")

	bwLimiter := p.newBandwidthLimiter()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = copyWithRateLimit(ctx, upstreamConn, clientConn, bwLimiter)
		closeWrite(upstreamConn)
	}()

	go func() {
		defer wg.Done()
		_, _ = copyWithRateLimit(ctx, clientConn, upstreamConn, bwLimiter)
		closeWrite(clientConn)
	}()

	wg.Wait()
}

func (p *EgressProxy) handleHTTP(w http.ResponseWriter, r *http.Request, clientIP, sandboxID string, userID int64) {
	if r.URL.Scheme != "" && !strings.EqualFold(r.URL.Scheme, "http") {
		p.audit(clientIP, sandboxID, userID, r.Method, r.URL.String(), "blocked", "scheme_not_allowed")
		http.Error(w, "安全策略拒绝: 普通代理请求仅允许 http 协议", http.StatusForbidden)
		return
	}

	hostPort := r.URL.Host
	if hostPort == "" {
		hostPort = r.Host
	}
	if hostPort == "" {
		p.audit(clientIP, sandboxID, userID, r.Method, "", "blocked", "missing_host")
		http.Error(w, "代理请求缺少目标主机", http.StatusBadRequest)
		return
	}

	host, port, err := splitHostPortDefault(hostPort, "80")
	if err != nil {
		p.audit(clientIP, sandboxID, userID, r.Method, hostPort, "blocked", "invalid_host")
		http.Error(w, "无效的目标主机格式", http.StatusBadRequest)
		return
	}
	if port != "80" {
		p.audit(clientIP, sandboxID, userID, r.Method, hostPort, "blocked", "port_not_allowed")
		http.Error(w, "安全策略拒绝: HTTP 出站代理仅允许访问 80 端口", http.StatusForbidden)
		return
	}

	if err := p.router.ValidateTargetHost(host); err != nil {
		p.audit(clientIP, sandboxID, userID, r.Method, hostPort, "blocked", err.Error())
		http.Error(w, "安全策略拒绝: "+err.Error(), http.StatusForbidden)
		return
	}

	outURL := *r.URL
	outURL.Scheme = "http"
	outURL.Host = net.JoinHostPort(host, port)

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), r.Body)
	if err != nil {
		http.Error(w, "构造转发请求失败: "+err.Error(), http.StatusBadRequest)
		return
	}
	outReq.Host = r.Host
	copyHeaders(outReq.Header, r.Header)
	removeHopByHopHeaders(outReq.Header)

	// 直接使用 RoundTrip 而不使用 http.Client，确保不自动跟随 301/302 重定向，
	// 强迫沙箱对跳转目标重新发起请求并再次接受端口与私网校验。
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrBlockedTarget) {
			status = http.StatusForbidden
		}
		p.audit(clientIP, sandboxID, userID, r.Method, hostPort, "blocked", err.Error())
		http.Error(w, "出站代理请求失败: "+err.Error(), status)
		return
	}
	defer resp.Body.Close()

	p.audit(clientIP, sandboxID, userID, r.Method, hostPort, "allowed", fmt.Sprintf("http_%d", resp.StatusCode))

	removeHopByHopHeaders(resp.Header)
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)

	bwLimiter := p.newBandwidthLimiter()
	_, _ = copyWithRateLimit(r.Context(), w, resp.Body, bwLimiter)
}

func (p *EgressProxy) allowRate(clientIP string) bool {
	now := time.Now()

	p.limMu.Lock()
	entry, ok := p.limiters[clientIP]
	if !ok {
		entry = &clientLimiter{
			limiter: rate.NewLimiter(rate.Limit(p.cfg.EgressRatePerSec), p.cfg.EgressBurst),
		}
		p.limiters[clientIP] = entry
	}
	entry.lastSeen = now

	// 超过 256 个源 IP 时惰性清理 10 分钟未活跃的限流器，防止长期运行内存膨胀。
	if len(p.limiters) > 256 {
		cutoff := now.Add(-10 * time.Minute)
		for k, v := range p.limiters {
			if v.lastSeen.Before(cutoff) {
				delete(p.limiters, k)
			}
		}
	}
	lim := entry.limiter
	p.limMu.Unlock()

	return lim.Allow()
}

func (p *EgressProxy) newBandwidthLimiter() *rate.Limiter {
	bps := p.cfg.EgressBandwidthBPS
	if bps <= 0 {
		return nil
	}
	burst := int(bps / 4)
	if burst < 32*1024 {
		burst = 32 * 1024
	}
	if int64(burst) > bps {
		burst = int(bps)
	}
	if burst < 1024 {
		burst = 1024
	}
	return rate.NewLimiter(rate.Limit(bps), burst)
}

func copyWithRateLimit(ctx context.Context, dst io.Writer, src io.Reader, limiter *rate.Limiter) (int64, error) {
	chunkSize := 32 * 1024
	if limiter != nil && limiter.Burst() < chunkSize {
		chunkSize = limiter.Burst()
	}
	buf := make([]byte, chunkSize)

	var written int64
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			if limiter != nil {
				if err := limiter.WaitN(ctx, n); err != nil {
					return written, err
				}
			}
			nw, writeErr := dst.Write(buf[:n])
			written += int64(nw)
			if writeErr != nil {
				return written, writeErr
			}
			if nw != n {
				return written, io.ErrShortWrite
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return written, nil
			}
			return written, readErr
		}
	}
}

func (p *EgressProxy) lookupSandbox(clientIP string) (string, int64) {
	if p.ipLookup == nil {
		return "", 0
	}
	id, uid, ok := p.ipLookup(clientIP)
	if !ok {
		return "", 0
	}
	return id, uid
}

func (p *EgressProxy) audit(clientIP, sandboxID string, userID int64, method, target, decision, reason string) {
	slog.Info("沙箱出站代理审计",
		"client_ip", clientIP,
		"sandbox_id", sandboxID,
		"user_id", userID,
		"method", method,
		"target", target,
		"decision", decision,
		"reason", reason,
	)
	if col := p.telemetry.Load(); col != nil {
		col.RecordEgress(telemetry.EgressEvent{
			UserID:     userID,
			SandboxID:  sandboxID,
			ClientIP:   clientIP,
			Method:     method,
			TargetHost: target,
			Decision:   decision,
			Reason:     reason,
		})
	}
}

func extractClientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

func splitHostPortDefault(hostPort, defaultPort string) (string, string, error) {
	if strings.HasPrefix(hostPort, "[") {
		if strings.HasSuffix(hostPort, "]") {
			return hostPort[1 : len(hostPort)-1], defaultPort, nil
		}
		return net.SplitHostPort(hostPort)
	}
	if !strings.Contains(hostPort, ":") {
		return hostPort, defaultPort, nil
	}
	return net.SplitHostPort(hostPort)
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"TE",
	"Trailer",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

func removeHopByHopHeaders(h http.Header) {
	// 先按 Connection 头中声明的逐跳字段移除，再移除标准逐跳头。
	for _, connVal := range h.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if f := strings.TrimSpace(field); f != "" {
				h.Del(f)
			}
		}
	}
	for _, k := range hopByHopHeaders {
		h.Del(k)
	}
}

func closeWrite(c net.Conn) {
	type halfCloser interface {
		CloseWrite() error
	}
	if hc, ok := c.(halfCloser); ok {
		_ = hc.CloseWrite()
	}
}
