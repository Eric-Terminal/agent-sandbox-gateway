package netguard

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
)

func TestEgressProxyConnectEnforcesRealTLSAndMatchingSNI(t *testing.T) {
	tlsBackend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "strict-tls-sni-ok")
	}))
	defer tlsBackend.Close()

	tunnelAddr, closeTunnel, tunnelCount := startMockHTTPConnectTunnel(t, tlsBackend.Listener.Addr().String())
	defer closeTunnel()

	cfg := config.NetworkConfig{
		TunnelProxyURL:   "http://" + tunnelAddr,
		EgressListenAddr: "127.0.0.1:0",
		EgressRatePerSec: 50,
		EgressBurst:      50,
	}
	router, err := NewSafeRouter(cfg)
	if err != nil {
		t.Fatalf("NewSafeRouter 失败: %v", err)
	}
	router.resolver = func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}

	proxy := NewEgressProxy(cfg, router, nil)
	if err := proxy.Start(); err != nil {
		t.Fatalf("启动 EgressProxy 失败: %v", err)
	}
	defer func() { _ = proxy.Shutdown(context.Background()) }()

	// 1. 合法 HTTPS (TLS 1.3 ClientHello 且 SNI == CONNECT Host) 正常通行并无损回放握手
	proxyURL, _ := url.Parse("http://" + proxy.Addr())
	httpsClient := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 5 * time.Second,
	}
	resp, err := httpsClient.Get("https://api.example.com/v1/ping")
	if err != nil {
		t.Fatalf("合法 HTTPS 443 请求失败: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "strict-tls-sni-ok" {
		t.Fatalf("HTTPS 响应不符: status=%d body=%q", resp.StatusCode, string(body))
	}
	if tunnelCount.Load() != 1 {
		t.Fatalf("期望合法 HTTPS 触达上游 1 次，实际 %d", tunnelCount.Load())
	}

	// 2. Domain Fronting 域前置伪装（CONNECT api.example.com:443，但 TLS SNI 填 evil-fronting.org）必须被掐断且不连上游
	rawConn, err := net.DialTimeout("tcp", proxy.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("连接代理失败: %v", err)
	}
	defer rawConn.Close()
	_, _ = io.WriteString(rawConn, "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n")
	br := bufio.NewReader(rawConn)
	cResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || cResp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT 预握手异常: err=%v resp=%v", err, cResp)
	}

	spoofTLS := tls.Client(rawConn, &tls.Config{
		ServerName:         "evil-fronting.org",
		InsecureSkipVerify: true,
	})
	if err := spoofTLS.Handshake(); err == nil {
		t.Fatalf("严重漏洞：SNI 与 CONNECT Host 不一致的域前置连接未被阻断！")
	}
	if tunnelCount.Load() != 1 {
		t.Fatalf("SNI 伪装请求不应拨号触达上游隧道，当前上游计数=%d", tunnelCount.Load())
	}
}
