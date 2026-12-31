package netguard

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

var errSniffAbort = errors.New("tls clienthello captured")

// sniffReadOnlyConn 包装客户端连接用于在不向客户端回写任何 TLS Alert 字节的前提下，
// 借助标准库 crypto/tls 解析首包 ClientHello 并完整录制原始握手字节流以便透明回放至上游。
type sniffReadOnlyConn struct {
	net.Conn
	reader   io.Reader
	recorded bytes.Buffer
}

func (c *sniffReadOnlyConn) Read(p []byte) (int, error) {
	if c.recorded.Len() > 32*1024 {
		return 0, errors.New("TLS ClientHello 握手头体积异常超限")
	}
	n, err := c.reader.Read(p)
	if n > 0 {
		_, _ = c.recorded.Write(p[:n])
	}
	return n, err
}

// Write 丢弃 tls.Server 在中止握手时尝试发送的 Alert 记录，避免污染已被代理接管的客户端原始连接。
func (c *sniffReadOnlyConn) Write(p []byte) (int, error) {
	return len(p), nil
}

// SniffTLSClientHello 在 5 秒读超时内校验 CONNECT:443 隧道首包必须为合法的 TLS ClientHello，
// 提取其 SNI 主机名并返回已读取的原始握手字节与剩余流读取器。
func SniffTLSClientHello(conn net.Conn, initialReader io.Reader, timeout time.Duration) (sni string, replayBytes []byte, err error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() {
		_ = conn.SetReadDeadline(time.Time{})
	}()

	wrapper := &sniffReadOnlyConn{
		Conn:   conn,
		reader: initialReader,
	}

	var captured *tls.ClientHelloInfo
	tlsSrv := tls.Server(wrapper, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			cp := *hello
			captured = &cp
			return nil, errSniffAbort
		},
	})

	hsErr := tlsSrv.Handshake()
	if captured == nil {
		if hsErr != nil {
			return "", nil, fmt.Errorf("非合法的 TLS ClientHello 流量: %w", hsErr)
		}
		return "", nil, errors.New("未能识别有效的 TLS ClientHello 握手")
	}

	return captured.ServerName, wrapper.recorded.Bytes(), nil
}
