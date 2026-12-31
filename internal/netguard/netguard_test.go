package netguard

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
)

func TestIsBlockedIP(t *testing.T) {
	blockedCases := []string{
		// IPv4 保留与私网段
		"0.0.0.0",
		"0.10.20.30",
		"10.0.0.1",
		"10.255.255.254",
		"100.64.0.1",
		"100.127.255.254",
		"127.0.0.1",
		"127.255.255.254",
		"169.254.169.254",
		"172.16.0.1",
		"172.31.255.254",
		"192.0.0.1",
		"192.0.2.1",
		"192.168.0.1",
		"192.168.1.100",
		"198.18.0.1",      // RFC 2544 / Fake-IP 段
		"198.19.255.254",  // RFC 2544 / Fake-IP 段
		"198.51.100.1",
		"203.0.113.5",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",

		// IPv6 保留与私网段
		"::",
		"::1",
		"100::1",
		"2001:db8::1",
		"64:ff9b::192.168.1.1",
		"fc00::1",
		"fd12:3456:789a::1",
		"fe80::1",
		"ff02::1",

		// IPv4-mapped IPv6 与旧式 IPv4-compatible IPv6
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"::ffff:172.16.0.5",
		"::ffff:192.168.1.1",
		"::ffff:169.254.169.254",
		"::ffff:100.64.0.1",
		"::ffff:198.18.0.1",
		"::127.0.0.1",
		"::192.168.1.1",
	}
	for _, s := range blockedCases {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("测试 IP 解析失败: %q", s)
		}
		if !IsBlockedIP(ip) {
			t.Errorf("期望拦截保留/私网 IP %s，但被放行", s)
		}
	}

	if !IsBlockedIP(nil) {
		t.Errorf("期望 nil IP 被安全拒绝")
	}

	// 公网 IP（包含 44.0.0.0/8 合法公网段，确保开源版不误伤公网云服务）必须放行
	allowedCases := []string{
		"1.1.1.1",
		"8.8.8.8",
		"44.192.0.1",
		"93.184.216.34",
		"100.63.255.255",
		"100.128.0.1",
		"172.15.255.255",
		"172.32.0.1",
		"198.17.255.255",
		"198.20.0.1",
		"2606:4700:4700::1111",
		"::ffff:8.8.8.8",
	}
	for _, s := range allowedCases {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("测试公网 IP 解析失败: %q", s)
		}
		if IsBlockedIP(ip) {
			t.Errorf("期望放行合法公网 IP %s，但被误杀", s)
		}
	}
}

func TestExtraBlockedCIDRs(t *testing.T) {
	router, err := NewSafeRouter(config.NetworkConfig{})
	if err != nil {
		t.Fatalf("创建 SafeRouter 失败: %v", err)
	}
	target := net.ParseIP("44.10.20.30")
	if router.IsBlockedIP(target) {
		t.Fatalf("默认配置下不应误封公网段 %s", target)
	}
	if err := router.SetExtraBlockedCIDRs([]string{"44.0.0.0/8"}); err != nil {
		t.Fatalf("设置额外封禁网段失败: %v", err)
	}
	if !router.IsBlockedIP(target) {
		t.Fatalf("配置额外封禁段后应拦截 %s", target)
	}
}

func TestValidateTargetHostObfuscatedAndRebinding(t *testing.T) {
	blockedHosts := []string{
		"",
		"localhost",
		"sub.localhost",
		"router.lan",
		"printer.local",
		"service.internal",
		"host.ts.net",
		"metadata.google.internal",
		"127.0.0.1.nip.io",
		"192-168-1-1.sslip.io",
		"10.0.0.1.xip.io",
		"sub.localtest.me",
		// 变形 IP 表示法（十进制整数 / 八进制 / 十六进制 / 省略段）
		"2130706433",     // 127.0.0.1
		"3232235777",     // 192.168.1.1
		"0x7f000001",     // 127.0.0.1
		"0x7f.0.0.1",     // 127.0.0.1
		"0177.0.0.1",     // 127.0.0.1
		"0300.0250.01.1", // 192.168.1.1
		"127.1",          // 127.0.0.1
		"192.168.1",      // 192.168.0.1
		"10.1",           // 10.0.0.1
		// 私网与保留字面量 IP
		"127.0.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"198.18.0.1",
		"[::1]",
		"[fe80::1%eth0]",
	}
	for _, h := range blockedHosts {
		err := ValidateTargetHost(h, nil)
		if !errors.Is(err, ErrBlockedTarget) {
			t.Errorf("期望拦截危险主机 %q，但返回 err=%v", h, err)
		}
	}

	allowedHosts := []string{
		"api.example.com",
		"mirrors.example.cn",
		"8.8.8.8",
		"[2606:4700:4700::1111]",
	}
	for _, h := range allowedHosts {
		if err := ValidateTargetHost(h, nil); err != nil {
			t.Errorf("期望放行合法主机 %q，但报错: %v", h, err)
		}
	}
}

func TestValidateUpstreamBaseURL(t *testing.T) {
	router, err := NewSafeRouter(config.NetworkConfig{
		DirectDomains: []string{"cn", "direct.example.com"},
	})
	if err != nil {
		t.Fatalf("创建 SafeRouter 失败: %v", err)
	}
	router.resolver = func(_ context.Context, host string) ([]net.IP, error) {
		switch host {
		case "api.example.com", "api.direct.example.com":
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		case "rebind.example.com":
			return []net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("192.168.1.10")}, nil
		case "loopback.example.com":
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	}

	// 合法 HTTPS 公网域名通过
	if err := router.ValidateUpstreamBaseURL("https://api.example.com/v1"); err != nil {
		t.Fatalf("期望合法 HTTPS 上游通过，实际报错: %v", err)
	}

	badURLs := []string{
		"",
		"http://api.example.com/v1",             // 默认强制 HTTPS
		"https://user:pass@api.example.com/v1",  // 禁止携带 userinfo
		"https://127.0.0.1/v1",                  // 私网 IP
		"https://192.168.1.1/v1",                // 私网 IP
		"https://127.0.0.1.nip.io/v1",           // 重绑定泛解析域名
		"https://api.example.com:22/v1",         // 高危管理端口
		"https://api.example.com:6379/v1",       // 数据库端口
		"https://rebind.example.com/v1",         // DNS 解析含私网 IP
		"https://loopback.example.com/v1",       // 无隧道时直连 DNS 解析到回环 IP
		"https://router.lan/v1",                 // 内网后缀
	}
	for _, u := range badURLs {
		if err := router.ValidateUpstreamBaseURL(u); err == nil {
			t.Errorf("期望拒绝非法上游 URL %q，但返回 nil", u)
		}
	}

	// 启用出站隧道代理时：海外域名若在本地 DNS 被污染返回 0.0.0.0 不应误杀，但解析出 192.168.x.x 仍必须拦截
	tunRouter, err := NewSafeRouter(config.NetworkConfig{
		TunnelProxyURL: "http://127.0.0.1:17890",
		DirectDomains:  []string{"cn"},
	})
	if err != nil {
		t.Fatalf("创建带隧道 SafeRouter 失败: %v", err)
	}
	tunRouter.resolver = func(_ context.Context, host string) ([]net.IP, error) {
		switch host {
		case "overseas.example.com":
			return []net.IP{net.ParseIP("0.0.0.0")}, nil
		case "lan-dns.example.com":
			return []net.IP{net.ParseIP("192.168.10.2")}, nil
		default:
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		}
	}

	if err := tunRouter.ValidateUpstreamBaseURL("https://overseas.example.com/v1"); err != nil {
		t.Fatalf("启用隧道时不应因本地 DNS 返回 0.0.0.0 误杀正常海外域名，实际报错: %v", err)
	}
	if err := tunRouter.ValidateUpstreamBaseURL("https://lan-dns.example.com/v1"); !errors.Is(err, ErrBlockedTarget) {
		t.Fatalf("启用隧道时本地解析出 RFC1918 私网地址必须拦截，实际 err=%v", err)
	}
	if err := tunRouter.ValidateUpstreamBaseURL("https://192.168.10.2/v1"); !errors.Is(err, ErrBlockedTarget) {
		t.Fatalf("启用隧道时字面量私网 IP 必须拦截，实际 err=%v", err)
	}
}

func TestSafeDialerBlocksDNSRebindingAtConnect(t *testing.T) {
	// 启动一个真实监听在 127.0.0.1 的目标服务，验证即使域名解析到 127.0.0.1，
	// SafeRouter 直连拨号的 Control 回调也会在内核 connect() 前阻断连接。
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	router, err := NewSafeRouter(config.NetworkConfig{})
	if err != nil {
		t.Fatalf("创建 SafeRouter 失败: %v", err)
	}
	router.allowInsecureHTTP = true
	router.resolver = func(_ context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}

	client := router.NewSafeHTTPClient(5 * time.Second)
	_, err = client.Get("http://rebind-victim.example.com:" + u.Port() + "/secret")
	if !errors.Is(err, ErrBlockedTarget) {
		t.Fatalf("期望底层拨号拦截解析到 127.0.0.1 的请求，实际 err=%v", err)
	}
}

func TestSafeHTTPClientBlocksRedirectToPrivateIP(t *testing.T) {
	// 搭建本地目标 HTTP 服务，通过 mock HTTP 隧道代理模拟外部公网服务，
	// 当外部服务返回 302 指向 http://127.0.0.1 或 https://192.168.1.1 时，CheckRedirect 必须阻断。
	var privateHit atomic.Int32
	privateServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		privateHit.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer privateServer.Close()

	publicBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, privateServer.URL+"/internal", http.StatusFound)
	}))
	defer publicBackend.Close()

	tunnelAddr, tunnelClose, _ := startMockHTTPConnectTunnel(t, publicBackend.Listener.Addr().String())
	defer tunnelClose()

	router, err := NewSafeRouter(config.NetworkConfig{
		TunnelProxyURL: "http://" + tunnelAddr,
	})
	if err != nil {
		t.Fatalf("创建 SafeRouter 失败: %v", err)
	}
	router.allowInsecureHTTP = true
	router.resolver = func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}

	client := router.NewSafeHTTPClient(5 * time.Second)
	_, err = client.Get("http://public.example.com/start")
	if !errors.Is(err, ErrBlockedTarget) {
		t.Fatalf("期望 302 跳转私网 IP 被拦截并返回 ErrBlockedTarget，实际 err=%v", err)
	}
	if privateHit.Load() != 0 {
		t.Fatalf("私网目标不应收到任何请求，实际收到 %d 次", privateHit.Load())
	}
}

func TestSOCKS5TunnelDial(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "socks5-ok")
	}))
	defer backend.Close()

	socksAddr, closeSocks := startMockSOCKS5Tunnel(t, backend.Listener.Addr().String())
	defer closeSocks()

	router, err := NewSafeRouter(config.NetworkConfig{
		TunnelProxyURL: "socks5h://" + socksAddr,
		DirectDomains:  []string{"cn"},
	})
	if err != nil {
		t.Fatalf("创建 SOCKS5 SafeRouter 失败: %v", err)
	}
	router.allowInsecureHTTP = true
	router.resolver = func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}

	client := router.NewSafeHTTPClient(5 * time.Second)
	resp, err := client.Get("http://api.example.com/ping")
	if err != nil {
		t.Fatalf("经由 SOCKS5 隧道请求失败: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "socks5-ok" {
		t.Fatalf("期望响应 socks5-ok，实际 %q", string(body))
	}
}

func TestEgressProxyPortsSecurityRateAndTunnel(t *testing.T) {
	// 搭建后端 HTTP 与 TCP 回显服务，由 mock HTTP CONNECT 隧道承接出站流量，
	// 以在纯离线单测中完整验证 80/443 放行、非 80/443 拦截、私网拦截、限流与限速。
	httpBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "egress-http-ok")
	}))
	defer httpBackend.Close()

	tunnelAddr, closeTunnel, tunnelCount := startMockHTTPConnectTunnel(t, httpBackend.Listener.Addr().String())
	defer closeTunnel()

	cfg := config.NetworkConfig{
		TunnelProxyURL:     "http://" + tunnelAddr,
		EgressListenAddr:   "127.0.0.1:0",
		EgressRatePerSec:   100,
		EgressBurst:        100,
		EgressBandwidthBPS: 4 * 1024 * 1024,
	}
	router, err := NewSafeRouter(cfg)
	if err != nil {
		t.Fatalf("创建 SafeRouter 失败: %v", err)
	}
	router.resolver = func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}

	var lookupHits atomic.Int32
	proxy := NewEgressProxy(cfg, router, func(ip string) (string, int64, bool) {
		lookupHits.Add(1)
		return "sbx-test", 42, true
	})
	if err := proxy.Start(); err != nil {
		t.Fatalf("启动 EgressProxy 失败: %v", err)
	}
	defer func() {
		_ = proxy.Shutdown(context.Background())
	}()

	proxyURL, _ := url.Parse("http://" + proxy.Addr())
	httpClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
		Timeout: 5 * time.Second,
	}

	// 1. 合法 80 端口 HTTP 请求放行
	resp, err := httpClient.Get("http://api.example.com/hello")
	if err != nil {
		t.Fatalf("合法 80 端口代理请求失败: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "egress-http-ok" {
		t.Fatalf("期望 200 egress-http-ok，实际 status=%d body=%q", resp.StatusCode, string(body))
	}

	// 2. 非 80 端口 HTTP 请求（8080/22/6379）全部返回 403
	for _, targetURL := range []string{
		"http://api.example.com:8080/test",
		"http://api.example.com:22/",
		"http://api.example.com:6379/",
		"http://127.0.0.1/secret",
		"http://192.168.1.1/admin",
		"http://169.254.169.254/latest/meta-data/",
		"http://198.18.0.1/",
		"http://127.0.0.1.nip.io/",
		"http://router.lan/",
		"http://2130706433/",
	} {
		r, err := httpClient.Get(targetURL)
		if err != nil {
			t.Fatalf("请求 %s 意外失败: %v", targetURL, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("期望 %s 返回 403 Forbidden，实际 %d", targetURL, r.StatusCode)
		}
	}

	// 3. CONNECT 非 443 端口及私网目标全部返回 403
	for _, connectTarget := range []string{
		"api.example.com:22",
		"api.example.com:80",
		"api.example.com:8080",
		"127.0.0.1:443",
		"192.168.1.1:443",
		"100.64.0.1:443",
		"198.18.0.1:443",
		"127.0.0.1.nip.io:443",
		"printer.local:443",
	} {
		status := sendRawConnect(t, proxy.Addr(), connectTarget)
		if status != http.StatusForbidden {
			t.Errorf("期望 CONNECT %s 返回 403，实际 %d", connectTarget, status)
		}
	}

	// 4. 合法 CONNECT 443 隧道建立成功并可双向传输
	conn, err := net.DialTimeout("tcp", proxy.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("连接代理失败: %v", err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n")
	br := bufio.NewReader(conn)
	cResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("读取 CONNECT 响应失败: %v", err)
	}
	if cResp.StatusCode != http.StatusOK {
		t.Fatalf("期望合法 CONNECT 443 返回 200，实际 %d", cResp.StatusCode)
	}
	// 通过已建立的隧道发一条明文 HTTP 请求给 mock 后端，验证双向转发通畅
	_, _ = io.WriteString(conn, "GET /tunnel HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n")
	tunnelResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("通过 CONNECT 隧道读取后端响应失败: %v", err)
	}
	tb, _ := io.ReadAll(tunnelResp.Body)
	_ = tunnelResp.Body.Close()
	if string(tb) != "egress-http-ok" {
		t.Fatalf("期望通过 CONNECT 隧道收到 egress-http-ok，实际 %q", string(tb))
	}

	if lookupHits.Load() == 0 {
		t.Errorf("期望 ipLookup 审计回调被调用")
	}
	// 私网/违规请求绝不能发往上游隧道，只有那 2 次合法请求可以到达隧道
	if got := tunnelCount.Load(); got != 2 {
		t.Errorf("期望仅 2 次合法请求进入上游隧道，实际 %d 次", got)
	}
}

func TestEgressProxyRateLimit(t *testing.T) {
	cfg := config.NetworkConfig{
		EgressRatePerSec: 1,
		EgressBurst:      2,
	}
	router, err := NewSafeRouter(cfg)
	if err != nil {
		t.Fatalf("创建 SafeRouter 失败: %v", err)
	}
	proxy := NewEgressProxy(cfg, router, nil)

	// 连续发 4 次请求（前 2 次消耗 Burst 得到 403，第 3/4 次必须触发 429 限流）
	statuses := make([]int, 0, 4)
	for i := 0; i < 4; i++ {
		req := httptest.NewRequest(http.MethodConnect, "http://api.example.com:22", nil)
		req.Host = "api.example.com:22"
		req.RemoteAddr = "172.28.0.55:41234"
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)
		statuses = append(statuses, rec.Code)
	}

	if statuses[0] != http.StatusForbidden || statuses[1] != http.StatusForbidden {
		t.Fatalf("期望前 2 次请求在 Burst 内返回 403，实际 %v", statuses)
	}
	if statuses[2] != http.StatusTooManyRequests || statuses[3] != http.StatusTooManyRequests {
		t.Fatalf("期望超出速率限制后返回 429，实际 %v", statuses)
	}
}

func TestEgressProxyBandwidthLimit(t *testing.T) {
	payload := strings.Repeat("X", 64*1024) // 64KB
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, payload)
	}))
	defer backend.Close()

	tunnelAddr, closeTunnel, _ := startMockHTTPConnectTunnel(t, backend.Listener.Addr().String())
	defer closeTunnel()

	// 设置限速 64KB/s，初始 burst 为 16KB，传输 64KB 理论至少需要 (64-16)/64 = 0.75s（取宽容下界 450ms 防抖动）
	cfg := config.NetworkConfig{
		TunnelProxyURL:     "http://" + tunnelAddr,
		EgressListenAddr:   "127.0.0.1:0",
		EgressRatePerSec:   50,
		EgressBurst:        50,
		EgressBandwidthBPS: 64 * 1024,
	}
	router, _ := NewSafeRouter(cfg)
	router.resolver = func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}
	proxy := NewEgressProxy(cfg, router, nil)
	if err := proxy.Start(); err != nil {
		t.Fatalf("启动限速代理失败: %v", err)
	}
	defer func() { _ = proxy.Shutdown(context.Background()) }()

	proxyURL, _ := url.Parse("http://" + proxy.Addr())
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	start := time.Now()
	resp, err := client.Get("http://api.example.com/large")
	if err != nil {
		t.Fatalf("限速下载失败: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	elapsed := time.Since(start)
	if err != nil || len(got) != len(payload) {
		t.Fatalf("下载内容不完整: len=%d, err=%v", len(got), err)
	}
	if elapsed < 450*time.Millisecond {
		t.Fatalf("带宽限速未生效：64KB 仅耗时 %v", elapsed)
	}
}

func sendRawConnect(t *testing.T, proxyAddr, target string) int {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("连接代理失败: %v", err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("读取 CONNECT 响应失败: %v", err)
	}
	return resp.StatusCode
}

// startMockHTTPConnectTunnel 启动本地模拟 HTTP CONNECT 隧道，将合法建连请求桥接到指定测试后端。
func startMockHTTPConnectTunnel(t *testing.T, fixedBackendAddr string) (string, func(), *atomic.Int32) {
	t.Helper()
	var count atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动模拟 HTTP 隧道失败: %v", err)
	}

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				http.Error(w, "only connect", http.StatusMethodNotAllowed)
				return
			}
			count.Add(1)
			up, err := net.DialTimeout("tcp", fixedBackendAddr, 3*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer up.Close()

			hj, _ := w.(http.Hijacker)
			clientConn, _, err := hj.Hijack()
			if err != nil {
				return
			}
			defer clientConn.Close()
			_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")

			done := make(chan struct{}, 2)
			go func() {
				_, _ = io.Copy(up, clientConn)
				done <- struct{}{}
			}()
			go func() {
				_, _ = io.Copy(clientConn, up)
				done <- struct{}{}
			}()
			<-done
		}),
	}
	go func() { _ = srv.Serve(ln) }()

	return ln.Addr().String(), func() {
		_ = srv.Close()
	}, &count
}

// startMockSOCKS5Tunnel 启动轻量 RFC 1928 SOCKS5 模拟服务器用于测试域名型隧道拨号。
func startMockSOCKS5Tunnel(t *testing.T, fixedBackendAddr string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动模拟 SOCKS5 隧道失败: %v", err)
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var greet [2]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil {
					return
				}
				methods := make([]byte, greet[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})

				var reqHead [4]byte
				if _, err := io.ReadFull(conn, reqHead[:]); err != nil {
					return
				}
				switch reqHead[3] {
				case 0x01:
					_, _ = io.CopyN(io.Discard, conn, 6)
				case 0x03:
					var dl [1]byte
					_, _ = io.ReadFull(conn, dl[:])
					_, _ = io.CopyN(io.Discard, conn, int64(dl[0])+2)
				case 0x04:
					_, _ = io.CopyN(io.Discard, conn, 18)
				}

				up, err := net.DialTimeout("tcp", fixedBackendAddr, 3*time.Second)
				if err != nil {
					return
				}
				defer up.Close()

				reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
				binary.BigEndian.PutUint16(reply[8:10], 1080)
				_, _ = conn.Write(reply)

				done := make(chan struct{}, 2)
				go func() {
					_, _ = io.Copy(up, conn)
					done <- struct{}{}
				}()
				go func() {
					_, _ = io.Copy(conn, up)
					done <- struct{}{}
				}()
				<-done
			}(c)
		}
	}()

	return ln.Addr().String(), func() {
		_ = ln.Close()
	}
}
