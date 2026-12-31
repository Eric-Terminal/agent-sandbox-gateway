package telemetry

import (
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// HostStats 描述网关宿主机及当前进程的实时计算、内存与数据盘容量状态。
type HostStats struct {
	OS                 string  `json:"os"`
	Arch               string  `json:"arch"`
	CPUCores           int     `json:"cpu_cores"`
	Goroutines         int     `json:"goroutines"`
	LoadAvg1           float64 `json:"load_avg_1,omitempty"`
	LoadAvg5           float64 `json:"load_avg_5,omitempty"`
	LoadAvg15          float64 `json:"load_avg_15,omitempty"`
	MemTotalBytes      uint64  `json:"mem_total_bytes"`
	MemUsedBytes       uint64  `json:"mem_used_bytes"`
	MemAvailableBytes  uint64  `json:"mem_available_bytes"`
	ProcessAllocBytes  uint64  `json:"process_alloc_bytes"`
	ProcessSysBytes    uint64  `json:"process_sys_bytes"`
	DiskTotalBytes     uint64  `json:"disk_total_bytes"`
	DiskUsedBytes      uint64  `json:"disk_used_bytes"`
	DiskAvailableBytes uint64  `json:"disk_available_bytes"`
}

// TunnelProbeResult 描述可选上游代理隧道（如 SSH 反向端口转发）的实时连通性与脱敏端点。
type TunnelProbeResult struct {
	Mode      string `json:"mode"`               // direct | tunnel
	Endpoint  string `json:"endpoint,omitempty"` // 脱敏后的 scheme://host:port
	Reachable bool   `json:"reachable"`
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

// CollectHostStats 采集当前进程与宿主机 CPU、内存及 dataDir 所在磁盘分区的剩余空间。
func CollectHostStats(dataDir string) HostStats {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	st := HostStats{
		OS:                runtime.GOOS,
		Arch:              runtime.GOARCH,
		CPUCores:          runtime.NumCPU(),
		Goroutines:        runtime.NumGoroutine(),
		ProcessAllocBytes: ms.Alloc,
		ProcessSysBytes:   ms.Sys,
	}

	fillOSMemoryAndLoad(&st)

	targetDir := strings.TrimSpace(dataDir)
	if targetDir == "" {
		targetDir = "."
	}
	fillDiskUsage(targetDir, &st)
	return st
}

// ProbeTunnelProxy 对配置的 tunnel_proxy_url 执行短超时 TCP 握手探测，并剥离任何潜在认证凭据。
func ProbeTunnelProxy(rawProxyURL string, timeout time.Duration) TunnelProbeResult {
	trimmed := strings.TrimSpace(rawProxyURL)
	if trimmed == "" {
		return TunnelProbeResult{
			Mode:      "direct",
			Reachable: true,
		}
	}

	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" {
		return TunnelProbeResult{
			Mode:      "tunnel",
			Endpoint:  "invalid-proxy-url",
			Reachable: false,
			Error:     "代理地址格式无效",
		}
	}

	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	hostPort := net.JoinHostPort(u.Hostname(), port)
	maskedEndpoint := strings.ToLower(u.Scheme) + "://" + hostPort

	if timeout <= 0 {
		timeout = 800 * time.Millisecond
	}
	start := time.Now()
	conn, dialErr := net.DialTimeout("tcp", hostPort, timeout)
	latency := time.Since(start).Milliseconds()
	if dialErr != nil {
		return TunnelProbeResult{
			Mode:      "tunnel",
			Endpoint:  maskedEndpoint,
			Reachable: false,
			LatencyMS: latency,
			Error:     "隧道端口不可达",
		}
	}
	_ = conn.Close()
	return TunnelProbeResult{
		Mode:      "tunnel",
		Endpoint:  maskedEndpoint,
		Reachable: true,
		LatencyMS: latency,
	}
}

// MeasureSandboxDiskBytes 计算单个沙箱在宿主机上实际消耗的物理磁盘字节数（兼容 ext4 稀疏镜像、压缩归档与普通目录模式，不打开或读取用户文件内容）。
func MeasureSandboxDiskBytes(dataDir, sandboxID string) int64 {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" || strings.Contains(sandboxID, "/") || strings.Contains(sandboxID, "\\") || sandboxID == "." || sandboxID == ".." {
		return 0
	}
	baseDir := filepath.Join(dataDir, "workspaces", sandboxID)
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return 0
	}

	// 若存在稀疏镜像 disk.img，直接取 disk.img 与归档包的真实已分配磁盘块之和，跳过挂载点 fs/ 避免重复计算。
	imgPath := filepath.Join(baseDir, "disk.img")
	if imgInfo, statErr := os.Lstat(imgPath); statErr == nil && imgInfo.Mode().IsRegular() {
		total := allocatedFileBytes(imgInfo)
		for _, entry := range entries {
			name := entry.Name()
			if name == "disk.img" || name == "fs" {
				continue
			}
			if fi, e := entry.Info(); e == nil && fi.Mode().IsRegular() {
				total += allocatedFileBytes(fi)
			}
		}
		return total
	}

	// 普通目录或已压缩归档模式：仅统计常规文件元数据块大小，忽略任何软链接。
	var total int64
	_ = filepath.WalkDir(baseDir, func(_ string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || d.IsDir() {
			return nil
		}
		if fi, infoErr := d.Info(); infoErr == nil && fi.Mode().IsRegular() {
			total += allocatedFileBytes(fi)
		}
		return nil
	})
	return total
}
