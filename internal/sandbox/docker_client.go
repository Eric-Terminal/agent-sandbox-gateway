// Package sandbox 实现零重型依赖的纯标准库 Docker Engine HTTP/Unix Socket 客户端。
package sandbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/envutil"
)

// DockerClient 封装基于 Unix Domain Socket 或自定义 HTTP 端点的 Docker Engine REST API 调用。
type DockerClient struct {
	baseURL    string
	httpClient *http.Client
}

// ContainerSpec 描述创建一个强隔离沙箱容器所需的运行时与资源配额参数。
type ContainerSpec struct {
	Name             string
	Image            string
	Runtime          string
	NetworkName      string
	HostWorkspaceDir string
	CPUCores         float64
	MemoryMB         int64
	PidsLimit        int64
	TmpfsSizeMB      int64
	SandboxProxyURL  string
	Labels           map[string]string
}

// ContainerInspectResult 包含容器关键运行态与网络分配信息。
type ContainerInspectResult struct {
	ID      string
	Name    string
	Running bool
	Paused  bool
	Pid     int
	IP      string
}

// NewDockerClient 创建通过本地 Unix Domain Socket 通信的 Docker 客户端。
func NewDockerClient(socketPath string) *DockerClient {
	if strings.TrimSpace(socketPath) == "" {
		socketPath = "/var/run/docker.sock"
	}
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	return &DockerClient{
		baseURL:    "http://docker",
		httpClient: &http.Client{Transport: transport},
	}
}

// NewDockerClientWithHTTP 创建使用自定义 HTTP 端点的 Docker 客户端，便于单元测试对接 httptest.Server。
func NewDockerClientWithHTTP(baseURL string, httpClient *http.Client) *DockerClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &DockerClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: httpClient,
	}
}

// EnsureIsolatedNetwork 确保沙箱专用隔离网桥存在；不存在时创建禁止外网直连且关闭容器互通的网桥。
func (c *DockerClient) EnsureIsolatedNetwork(ctx context.Context, name, subnet string) (string, error) {
	if strings.TrimSpace(name) == "" {
		return "", errors.New("隔离网络名称不能为空")
	}

	var existing struct {
		ID string `json:"Id"`
	}
	status, body, err := c.doJSON(ctx, http.MethodGet, "/networks/"+url.PathEscape(name), nil, &existing)
	if err != nil {
		return "", fmt.Errorf("查询隔离网络 %s 失败: %w", name, err)
	}
	if status == http.StatusOK {
		return existing.ID, nil
	}
	if status != http.StatusNotFound {
		return "", fmt.Errorf("查询隔离网络 %s 返回异常状态 %d: %s", name, status, strings.TrimSpace(string(body)))
	}

	bridgeIfName := "br_asg_sbx"
	if name != "sandbox_net" {
		// Linux 网卡名上限 IFNAMSIZ 为 15 字节，对自定义网络名做安全截断派生
		clean := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
				return r
			}
			return '_'
		}, strings.ToLower(name))
		if len(clean) > 10 {
			clean = clean[:10]
		}
		bridgeIfName = "br_" + clean
	}

	reqBody := map[string]any{
		"Name":           name,
		"CheckDuplicate": true,
		"Driver":         "bridge",
		"Internal":       true, // 切断容器默认外网 NAT，强制所有外访经七层代理
		"Options": map[string]string{
			"com.docker.network.bridge.enable_icc": "false",      // 禁止同网桥内不同沙箱间互相访问
			"com.docker.network.bridge.name":       bridgeIfName, // 固定网桥接口名以便宿主机 INPUT 防火墙精确锁死
		},
	}
	if strings.TrimSpace(subnet) != "" {
		ipamEntry := map[string]string{"Subnet": subnet}
		if gw, ok := deriveGatewayFromSubnet(subnet); ok {
			ipamEntry["Gateway"] = gw
		}
		reqBody["IPAM"] = map[string]any{
			"Driver": "default",
			"Config": []map[string]string{ipamEntry},
		}
	}

	var created struct {
		ID string `json:"Id"`
	}
	status, body, err = c.doJSON(ctx, http.MethodPost, "/networks/create", reqBody, &created)
	if err != nil {
		return "", fmt.Errorf("创建隔离网络 %s 失败: %w", name, err)
	}
	if status != http.StatusCreated && status != http.StatusOK {
		// 并发创建场景下若网络刚被其他协程创建，再次查回即可
		if status == http.StatusConflict {
			st2, _, err2 := c.doJSON(ctx, http.MethodGet, "/networks/"+url.PathEscape(name), nil, &existing)
			if err2 == nil && st2 == http.StatusOK {
				return existing.ID, nil
			}
		}
		return "", fmt.Errorf("创建隔离网络 %s 返回状态 %d: %s", name, status, strings.TrimSpace(string(body)))
	}
	return created.ID, nil
}

// CreateAndStartContainer 按安全加固参数创建并启动沙箱容器，随后回查容器在隔离网桥上的内网 IPv4。
func (c *DockerClient) CreateAndStartContainer(ctx context.Context, spec ContainerSpec) (string, string, error) {
	if spec.Image == "" {
		return "", "", errors.New("容器镜像不能为空")
	}
	if spec.HostWorkspaceDir == "" {
		return "", "", errors.New("宿主机工作区路径不能为空")
	}

	tmpfsMB := spec.TmpfsSizeMB
	if tmpfsMB <= 0 {
		tmpfsMB = 256
	}
	memBytes := spec.MemoryMB * 1024 * 1024
	if memBytes <= 0 {
		memBytes = 1024 * 1024 * 1024
	}
	nanoCPUs := int64(spec.CPUCores * 1e9)
	if nanoCPUs <= 0 {
		nanoCPUs = 1_000_000_000
	}
	pidsLimit := spec.PidsLimit
	if pidsLimit <= 0 {
		pidsLimit = 256
	}

	// 仅注入白名单基础环境变量与可选沙箱代理地址，严禁注入任何用户 API Key 或宿主机凭据。
	env := []string{
		"HOME=/workspace",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
	}
	if proxyURL := strings.TrimSpace(spec.SandboxProxyURL); proxyURL != "" {
		env = append(env,
			"HTTP_PROXY="+proxyURL,
			"HTTPS_PROXY="+proxyURL,
			"http_proxy="+proxyURL,
			"https_proxy="+proxyURL,
			"NO_PROXY=localhost,127.0.0.1",
			"no_proxy=localhost,127.0.0.1",
		)
	}

	labels := map[string]string{
		"managed-by": "agent-sandbox-gateway",
	}
	for k, v := range spec.Labels {
		labels[k] = v
	}

	hostConfig := map[string]any{
		"ReadonlyRootfs": true,
		"Tmpfs": map[string]string{
			"/tmp": fmt.Sprintf("rw,nosuid,nodev,size=%dm", tmpfsMB),
			"/run": "rw,nosuid,nodev,size=32m",
		},
		"Binds":       []string{spec.HostWorkspaceDir + ":/workspace:rw"},
		"NanoCPUs":    nanoCPUs,
		"Memory":      memBytes,
		"MemorySwap":  memBytes, // 与 Memory 相等以彻底关闭额外 swap，避免内存抖动
		"PidsLimit":   pidsLimit,
		"CapDrop":     []string{"ALL"},
		"SecurityOpt": []string{"no-new-privileges:true"},
	}
	if strings.TrimSpace(spec.Runtime) != "" {
		hostConfig["Runtime"] = spec.Runtime
	}
	if strings.TrimSpace(spec.NetworkName) != "" {
		hostConfig["NetworkMode"] = spec.NetworkName
	}

	payload := map[string]any{
		"Image":      spec.Image,
		"Cmd":        []string{"/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"},
		"WorkingDir": "/workspace",
		"User":       "1000:1000",
		"Tty":        false,
		"OpenStdin":  false,
		"Env":        env,
		"Labels":     labels,
		"HostConfig": hostConfig,
	}
	if strings.TrimSpace(spec.NetworkName) != "" {
		payload["NetworkingConfig"] = map[string]any{
			"EndpointsConfig": map[string]any{
				spec.NetworkName: map[string]any{},
			},
		}
	}

	createPath := "/containers/create"
	if spec.Name != "" {
		createPath += "?name=" + url.QueryEscape(spec.Name)
	}

	var createResp struct {
		ID string `json:"Id"`
	}
	status, body, err := c.doJSON(ctx, http.MethodPost, createPath, payload, &createResp)
	if err != nil {
		return "", "", fmt.Errorf("创建沙箱容器失败: %w", err)
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return "", "", fmt.Errorf("创建沙箱容器返回状态 %d: %s", status, strings.TrimSpace(string(body)))
	}

	startStatus, startBody, err := c.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(createResp.ID)+"/start", nil, nil)
	if err != nil {
		_ = c.RemoveContainerForce(context.Background(), createResp.ID)
		return "", "", fmt.Errorf("启动沙箱容器失败: %w", err)
	}
	if startStatus != http.StatusNoContent && startStatus != http.StatusNotModified && startStatus != http.StatusOK {
		_ = c.RemoveContainerForce(context.Background(), createResp.ID)
		return "", "", fmt.Errorf("启动沙箱容器返回状态 %d: %s", startStatus, strings.TrimSpace(string(startBody)))
	}

	info, err := c.InspectContainer(ctx, createResp.ID, spec.NetworkName)
	if err != nil {
		_ = c.RemoveContainerForce(context.Background(), createResp.ID)
		return "", "", fmt.Errorf("查询已启动容器网络信息失败: %w", err)
	}
	return createResp.ID, info.IP, nil
}

// InspectContainer 查询容器运行状态、主进程 PID 及在指定网络下的内网 IP 地址。
func (c *DockerClient) InspectContainer(ctx context.Context, containerID, networkName string) (*ContainerInspectResult, error) {
	var raw struct {
		ID    string `json:"Id"`
		Name  string `json:"Name"`
		State struct {
			Running bool `json:"Running"`
			Paused  bool `json:"Paused"`
			Pid     int  `json:"Pid"`
		} `json:"State"`
		NetworkSettings struct {
			IPAddress string `json:"IPAddress"`
			Networks  map[string]struct {
				IPAddress string `json:"IPAddress"`
			} `json:"Networks"`
		} `json:"NetworkSettings"`
	}

	status, body, err := c.doJSON(ctx, http.MethodGet, "/containers/"+url.PathEscape(containerID)+"/json", nil, &raw)
	if err != nil {
		return nil, fmt.Errorf("查询容器 %s 状态失败: %w", containerID, err)
	}
	if status == http.StatusNotFound {
		return nil, ErrSandboxNotFound
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("查询容器 %s 返回状态 %d: %s", containerID, status, strings.TrimSpace(string(body)))
	}

	ip := ""
	if networkName != "" {
		if ep, ok := raw.NetworkSettings.Networks[networkName]; ok && ep.IPAddress != "" {
			ip = ep.IPAddress
		}
	}
	if ip == "" {
		for _, ep := range raw.NetworkSettings.Networks {
			if ep.IPAddress != "" {
				ip = ep.IPAddress
				break
			}
		}
	}
	if ip == "" {
		ip = raw.NetworkSettings.IPAddress
	}

	return &ContainerInspectResult{
		ID:      raw.ID,
		Name:    strings.TrimPrefix(raw.Name, "/"),
		Running: raw.State.Running,
		Paused:  raw.State.Paused,
		Pid:     raw.State.Pid,
		IP:      ip,
	}, nil
}

// ExecCommand 在目标容器内执行命令，按 Docker Multiplexed Stream 协议分离 stdout/stderr，并执行超时强杀与头尾截断保护。
func (c *DockerClient) ExecCommand(ctx context.Context, containerID, cmd, workDir string, env []string, timeout time.Duration, maxOutputBytes int) (*ExecResult, error) {
	if workDir == "" {
		workDir = "/workspace"
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if maxOutputBytes <= 0 {
		maxOutputBytes = 32 * 1024
	}
	safeEnv := sanitizeExecEnv(env)

	res, bashMissing, err := c.runExecOnce(ctx, containerID, []string{"/bin/bash", "-lc", cmd}, workDir, safeEnv, timeout, maxOutputBytes)
	if err == nil && bashMissing {
		// 极简镜像不含 /bin/bash 时自动降级使用 /bin/sh -lc
		res, _, err = c.runExecOnce(ctx, containerID, []string{"/bin/sh", "-lc", cmd}, workDir, safeEnv, timeout, maxOutputBytes)
	}
	return res, err
}

// sanitizeExecEnv 在 Docker Exec 边界执行纵深防御二次过滤，彻底阻断非法键名、NUL 值及代理/动态链接器等受保护系统变量。
func sanitizeExecEnv(env []string) []string {
	if len(env) == 0 {
		return nil
	}
	safe := make([]string, 0, len(env))
	for _, entry := range env {
		key, val, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if envutil.ValidateKey(key) != nil || envutil.ValidateValue(val) != nil {
			continue
		}
		safe = append(safe, key+"="+val)
	}
	if len(safe) == 0 {
		return nil
	}
	return safe
}

func (c *DockerClient) runExecOnce(ctx context.Context, containerID string, argv []string, workDir string, safeEnv []string, timeout time.Duration, maxOutputBytes int) (*ExecResult, bool, error) {
	startTime := time.Now()

	createReq := map[string]any{
		"AttachStdin":  false,
		"AttachStdout": true,
		"AttachStderr": true,
		"Tty":          false,
		"WorkingDir":   workDir,
		"User":         "1000:1000",
		"Cmd":          argv,
	}
	if len(safeEnv) > 0 {
		createReq["Env"] = safeEnv
	}
	var execCreateResp struct {
		ID string `json:"Id"`
	}
	status, body, err := c.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(containerID)+"/exec", createReq, &execCreateResp)
	if err != nil {
		return nil, false, fmt.Errorf("创建容器执行会话失败: %w", err)
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return nil, false, fmt.Errorf("创建容器执行会话返回状态 %d: %s", status, strings.TrimSpace(string(body)))
	}

	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	startPayload, _ := json.Marshal(map[string]any{
		"Detach": false,
		"Tty":    false,
	})
	req, err := http.NewRequestWithContext(execCtx, http.MethodPost, c.baseURL+"/exec/"+url.PathEscape(execCreateResp.ID)+"/start", bytes.NewReader(startPayload))
	if err != nil {
		return nil, false, fmt.Errorf("构造 exec start 请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	// Exec 调用可能长达 300 秒，需使用不受默认 Transport 短超时限制的客户端发起请求。
	execHTTPClient := c.execHTTPClient()
	resp, err := execHTTPClient.Do(req)
	timedOut := false
	var stdoutText, stderrText string
	var truncated bool

	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || execCtx.Err() == context.DeadlineExceeded {
			timedOut = true
		} else {
			return nil, false, fmt.Errorf("启动容器命令执行失败: %w", err)
		}
	} else {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusSwitchingProtocols {
			errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return nil, false, fmt.Errorf("执行容器命令返回状态 %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
		}
		var streamErr error
		stdoutText, stderrText, truncated, streamErr = DecodeDockerMuxStream(resp.Body, maxOutputBytes)
		if streamErr != nil {
			if errors.Is(streamErr, context.DeadlineExceeded) || execCtx.Err() == context.DeadlineExceeded {
				timedOut = true
			} else if !errors.Is(streamErr, io.EOF) && !errors.Is(streamErr, io.ErrUnexpectedEOF) {
				return nil, false, fmt.Errorf("读取命令输出流失败: %w", streamErr)
			}
		}
	}

	durationMS := time.Since(startTime).Milliseconds()
	if timedOut {
		// 异步尝试清理超时残留进程，避免阻塞当前返回并防止误杀容器 PID 1
		go c.cleanupTimedOutExec(containerID, execCreateResp.ID)
		return &ExecResult{
			ExitCode:   124,
			Stdout:     stdoutText,
			Stderr:     stderrText,
			TimedOut:   true,
			Truncated:  truncated,
			DurationMS: durationMS,
		}, false, nil
	}

	inspectCtx, inspectCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer inspectCancel()
	exitCode, _, err := c.inspectExec(inspectCtx, execCreateResp.ID)
	if err != nil {
		return nil, false, fmt.Errorf("查询命令退出码失败: %w", err)
	}

	// 检测是否为镜像缺少 /bin/bash 导致的 126/127 启动失败
	if len(argv) > 0 && argv[0] == "/bin/bash" && (exitCode == 126 || exitCode == 127) {
		lowErr := strings.ToLower(stderrText)
		if strings.Contains(lowErr, "no such file or directory") || strings.Contains(lowErr, "executable file not found") {
			return nil, true, nil
		}
	}

	return &ExecResult{
		ExitCode:   exitCode,
		Stdout:     stdoutText,
		Stderr:     stderrText,
		TimedOut:   false,
		Truncated:  truncated,
		DurationMS: durationMS,
	}, false, nil
}

func (c *DockerClient) inspectExec(ctx context.Context, execID string) (exitCode int, pid int, err error) {
	var raw struct {
		ExitCode int `json:"ExitCode"`
		Pid      int `json:"Pid"`
	}
	status, body, err := c.doJSON(ctx, http.MethodGet, "/exec/"+url.PathEscape(execID)+"/json", nil, &raw)
	if err != nil {
		return 0, 0, err
	}
	if status != http.StatusOK {
		return 0, 0, fmt.Errorf("查询 exec 状态返回 %d: %s", status, strings.TrimSpace(string(body)))
	}
	return raw.ExitCode, raw.Pid, nil
}

func (c *DockerClient) cleanupTimedOutExec(containerID, execID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, pid, err := c.inspectExec(ctx, execID)
	if err != nil || pid <= 1 {
		return
	}
	// 仅清理超时 exec 对应的进程及其子进程，绝不向 PID 1 发送信号
	killCmd := fmt.Sprintf("kill -TERM %d 2>/dev/null || true; sleep 0.2; kill -KILL %d 2>/dev/null || true", pid, pid)
	_, _, _ = c.runExecOnce(ctx, containerID, []string{"/bin/sh", "-c", killCmd}, "/workspace", nil, 3*time.Second, 1024)
}

// PauseContainer 调用 Docker 原生暂停接口，作为无 cgroups v2 路径时的冻结兜底。
func (c *DockerClient) PauseContainer(ctx context.Context, containerID string) error {
	status, body, err := c.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(containerID)+"/pause", nil, nil)
	if err != nil {
		return fmt.Errorf("暂停容器 %s 失败: %w", containerID, err)
	}
	if status != http.StatusNoContent && status != http.StatusOK {
		return fmt.Errorf("暂停容器 %s 返回状态 %d: %s", containerID, status, strings.TrimSpace(string(body)))
	}
	return nil
}

// UnpauseContainer 调用 Docker 原生恢复接口，作为无 cgroups v2 路径时的解冻兜底。
func (c *DockerClient) UnpauseContainer(ctx context.Context, containerID string) error {
	status, body, err := c.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(containerID)+"/unpause", nil, nil)
	if err != nil {
		return fmt.Errorf("恢复容器 %s 失败: %w", containerID, err)
	}
	if status != http.StatusNoContent && status != http.StatusOK {
		return fmt.Errorf("恢复容器 %s 返回状态 %d: %s", containerID, status, strings.TrimSpace(string(body)))
	}
	return nil
}

// RemoveContainerForce 强制停止并销毁容器及其匿名卷；若容器已不存在则视为成功。
func (c *DockerClient) RemoveContainerForce(ctx context.Context, containerID string) error {
	if strings.TrimSpace(containerID) == "" {
		return nil
	}
	status, body, err := c.doJSON(ctx, http.MethodDelete, "/containers/"+url.PathEscape(containerID)+"?force=true&v=true", nil, nil)
	if err != nil {
		return fmt.Errorf("删除容器 %s 失败: %w", containerID, err)
	}
	if status == http.StatusNoContent || status == http.StatusOK || status == http.StatusNotFound {
		return nil
	}
	return fmt.Errorf("删除容器 %s 返回状态 %d: %s", containerID, status, strings.TrimSpace(string(body)))
}

func (c *DockerClient) execHTTPClient() *http.Client {
	// 复用连接拨号器，但不设置整请求 Timeout，完全交由上层 execCtx 控制超时。
	if baseTransport, ok := c.httpClient.Transport.(*http.Transport); ok && baseTransport != nil {
		cloned := baseTransport.Clone()
		cloned.ResponseHeaderTimeout = 0
		return &http.Client{Transport: cloned}
	}
	return &http.Client{Transport: c.httpClient.Transport}
}

func (c *DockerClient) doJSON(ctx context.Context, method, path string, reqBody any, out any) (int, []byte, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return 0, nil, fmt.Errorf("序列化请求体失败: %w", err)
		}
		bodyReader = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if out != nil && len(respBytes) > 0 && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return resp.StatusCode, respBytes, fmt.Errorf("解析 Docker 响应 JSON 失败: %w", err)
		}
	}
	return resp.StatusCode, respBytes, nil
}

// DecodeDockerMuxStream 解析 Docker Multiplexed Stream 8 字节帧头并流式收集 stdout 与 stderr。
// 当单流或总输出超过 maxBytes 时，自动保留头尾各约 45% 内容并在中间插入截断字节提示。
func DecodeDockerMuxStream(r io.Reader, maxBytes int) (stdout string, stderr string, truncated bool, err error) {
	if maxBytes <= 0 {
		maxBytes = 32 * 1024
	}
	stdoutBuf := newHeadTailBuffer(maxBytes)
	stderrBuf := newHeadTailBuffer(maxBytes)

	var header [8]byte
	for {
		_, readErr := io.ReadFull(r, header[:])
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			// 返回已收集到的部分输出与底层错误（例如超时中断）
			err = readErr
			break
		}

		streamType := header[0]
		frameLen := int64(binary.BigEndian.Uint32(header[4:8]))
		if frameLen == 0 {
			continue
		}

		var target io.Writer
		switch streamType {
		case 1:
			target = stdoutBuf
		case 2:
			target = stderrBuf
		default:
			target = io.Discard
		}

		if _, copyErr := io.CopyN(target, r, frameLen); copyErr != nil {
			err = copyErr
			break
		}
	}

	stdout, outTrunc := stdoutBuf.String()
	stderr, errTrunc := stderrBuf.String()
	truncated = outTrunc || errTrunc

	// 若 stdout 与 stderr 均存在大量内容且合并后仍超过上限，再按比例做一次收口截断。
	if len(stdout)+len(stderr) > maxBytes && len(stdout) > 0 && len(stderr) > 0 {
		half := maxBytes / 2
		if half < 64 {
			half = 64
		}
		if len(stdout) > half {
			stdout = truncateHeadTailString(stdout, half)
			truncated = true
		}
		if len(stderr) > half {
			stderr = truncateHeadTailString(stderr, half)
			truncated = true
		}
	}
	return stdout, stderr, truncated, err
}

// headTailBuffer 以 O(maxBytes) 固定内存流式记录输出，超限时保留头尾各约 45% 内容。
type headTailBuffer struct {
	maxBytes  int
	headLimit int
	tailLimit int

	raw       []byte // 未超限时直接顺序存储
	head      []byte // 超限后定格的头部
	tailRing  []byte // 超限后循环覆盖的尾部环形缓冲
	tailPos   int
	tailCount int
	total     int64
	overflow  bool
}

func newHeadTailBuffer(maxBytes int) *headTailBuffer {
	if maxBytes < 64 {
		maxBytes = 64
	}
	headLimit := (maxBytes * 45) / 100
	tailLimit := (maxBytes * 45) / 100
	if headLimit < 1 {
		headLimit = 1
	}
	if tailLimit < 1 {
		tailLimit = 1
	}
	return &headTailBuffer{
		maxBytes:  maxBytes,
		headLimit: headLimit,
		tailLimit: tailLimit,
	}
}

func (b *headTailBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if n == 0 {
		return 0, nil
	}
	b.total += int64(n)

	if !b.overflow {
		if len(b.raw)+n <= b.maxBytes {
			b.raw = append(b.raw, p...)
			return n, nil
		}
		// 首次越界：切换为头尾双区模式
		b.overflow = true
		b.head = make([]byte, 0, b.headLimit)
		b.tailRing = make([]byte, b.tailLimit)

		// 先把已缓存 raw 和当前 p 顺序喂入头部和尾部
		combinedHeadNeed := b.headLimit
		if len(b.raw) >= combinedHeadNeed {
			b.head = append(b.head, b.raw[:combinedHeadNeed]...)
			b.writeTail(b.raw[combinedHeadNeed:])
			b.writeTail(p)
		} else {
			b.head = append(b.head, b.raw...)
			rem := combinedHeadNeed - len(b.head)
			if len(p) <= rem {
				b.head = append(b.head, p...)
			} else {
				b.head = append(b.head, p[:rem]...)
				b.writeTail(p[rem:])
			}
		}
		b.raw = nil
		return n, nil
	}

	b.writeTail(p)
	return n, nil
}

func (b *headTailBuffer) writeTail(p []byte) {
	if len(p) == 0 || b.tailLimit == 0 {
		return
	}
	if len(p) >= b.tailLimit {
		copy(b.tailRing, p[len(p)-b.tailLimit:])
		b.tailPos = 0
		b.tailCount = b.tailLimit
		return
	}
	for _, c := range p {
		b.tailRing[b.tailPos] = c
		b.tailPos = (b.tailPos + 1) % b.tailLimit
		if b.tailCount < b.tailLimit {
			b.tailCount++
		}
	}
}

func (b *headTailBuffer) String() (string, bool) {
	if !b.overflow {
		return string(b.raw), false
	}

	tail := make([]byte, b.tailCount)
	if b.tailCount < b.tailLimit {
		copy(tail, b.tailRing[:b.tailCount])
	} else {
		firstPart := b.tailLimit - b.tailPos
		copy(tail, b.tailRing[b.tailPos:])
		copy(tail[firstPart:], b.tailRing[:b.tailPos])
	}

	dropped := b.total - int64(len(b.head)) - int64(len(tail))
	if dropped < 0 {
		dropped = 0
	}
	marker := fmt.Sprintf("\n[... 输出超过上限已截断 %d 字节 ...]\n", dropped)
	return string(b.head) + marker + string(tail), true
}

func truncateHeadTailString(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	buf := newHeadTailBuffer(maxBytes)
	_, _ = buf.Write([]byte(s))
	out, _ := buf.String()
	return out
}

func deriveGatewayFromSubnet(subnet string) (string, bool) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(subnet))
	if err != nil || !prefix.Addr().Is4() {
		return "", false
	}
	base := prefix.Masked().Addr().As4()
	base[3]++
	gw := netip.AddrFrom4(base)
	if !prefix.Contains(gw) {
		return "", false
	}
	return gw.String(), true
}
