// Package config 负责加载、校验并提供网关全局运行配置。
package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config 定义网关控制面、存储后端、网络守卫、沙箱引擎与 Agent 循环的完整配置。
type Config struct {
	ListenAddr    string         `json:"listen_addr"`
	PublicBaseURL string         `json:"public_base_url"`
	DataDir       string         `json:"data_dir"`
	MasterKey     string         `json:"master_key"`
	AdminUsername string         `json:"admin_username"`
	Database      DatabaseConfig `json:"database"`
	Network       NetworkConfig  `json:"network"`
	Sandbox       SandboxConfig  `json:"sandbox"`
	Harness       HarnessConfig  `json:"harness"`
}

// DatabaseConfig 定义持久化数据库后端参数（默认使用内置纯 Go SQLite，可选切换至外部 MySQL 8.0+ / MariaDB）。
type DatabaseConfig struct {
	Driver                  string `json:"driver"`
	DSN                     string `json:"dsn"`
	MaxOpenConns            int    `json:"max_open_conns"`
	MaxIdleConns            int    `json:"max_idle_conns"`
	ConnMaxLifetimeSeconds  int    `json:"conn_max_lifetime_seconds"`
}

// NetworkConfig 定义双通道智能出站（国内直连 + 海外走家庭 SSH 反向隧道）与沙箱七层出站代理参数。
type NetworkConfig struct {
	// TunnelProxyURL 为家庭内网 101 经 SSH -R 映射至本机的 HTTP/SOCKS5 代理地址（如 http://127.0.0.1:17890）；为空时全部走安全直连。
	TunnelProxyURL     string   `json:"tunnel_proxy_url"`
	EgressListenAddr   string   `json:"egress_listen_addr"`
	EgressRatePerSec   float64  `json:"egress_rate_per_sec"`
	EgressBurst        int      `json:"egress_burst"`
	EgressBandwidthBPS int64    `json:"egress_bandwidth_bps"`
	ExtraBlockedCIDRs  []string `json:"extra_blocked_cidrs"`
	DirectDomains      []string `json:"direct_domains"`
}

// SandboxConfig 定义 Docker + gVisor (runsc) 容器配额、稀疏盘与三级冷却阈值。
type SandboxConfig struct {
	DockerSocket         string  `json:"docker_socket"`
	Runtime              string  `json:"runtime"`
	Image                string  `json:"image"`
	NetworkName          string  `json:"network_name"`
	NetworkSubnet        string  `json:"network_subnet"`
	SandboxProxyURL      string  `json:"sandbox_proxy_url"`
	CPUCores             float64 `json:"cpu_cores"`
	MemoryMB             int64   `json:"memory_mb"`
	PidsLimit            int64   `json:"pids_limit"`
	DiskQuotaMB          int64   `json:"disk_quota_mb"`
	TmpfsSizeMB          int64   `json:"tmpfs_size_mb"`
	DefaultMaxConcurrent int     `json:"default_max_concurrent"`
	FreezeIdleMinutes    int     `json:"freeze_idle_minutes"`
	StopIdleMinutes      int     `json:"stop_idle_minutes"`
	ArchiveIdleHours     int     `json:"archive_idle_hours"`
	ExpireIdleHours      int     `json:"expire_idle_hours"`
	MaxRetainedPerUser   int     `json:"max_retained_per_user"`
	UseLoopDisk          bool    `json:"use_loop_disk"`
}

// HarnessConfig 定义内置工具执行约束、心跳间隔与导出产物过期策略。
type HarnessConfig struct {
	MaxToolSteps        int `json:"max_tool_steps"`
	MaxToolOutputBytes  int `json:"max_tool_output_bytes"`
	DefaultCmdTimeoutMS int `json:"default_cmd_timeout_ms"`
	MaxCmdTimeoutMS     int `json:"max_cmd_timeout_ms"`
	ArtifactTTLSeconds  int `json:"artifact_ttl_seconds"`
	SSEHeartbeatSeconds int `json:"sse_heartbeat_seconds"`
}

// Default 返回通用开箱即用的安全默认配置（默认不启用外部代理隧道，PublicBaseURL 按请求头动态推导）。
func Default() Config {
	return Config{
		ListenAddr:    "127.0.0.1:8090",
		PublicBaseURL: "",
		DataDir:       "./data",
		Database: DatabaseConfig{
			Driver:                 "sqlite",
			DSN:                    "",
			MaxOpenConns:           25,
			MaxIdleConns:           10,
			ConnMaxLifetimeSeconds: 300,
		},
		Network: NetworkConfig{
			TunnelProxyURL:     "",
			EgressListenAddr:   "172.28.0.1:3128",
			EgressRatePerSec:   25,
			EgressBurst:        50,
			EgressBandwidthBPS: 4 * 1024 * 1024, // 单沙箱限速 4MB/s，防止出站带宽耗尽
			DirectDomains: []string{
				"tsinghua.edu.cn",
				"ustc.edu.cn",
				"aliyun.com",
				"aliyuncs.com",
				"tencent.com",
				"tencentyun.com",
				"myqcloud.com",
				"npmmirror.com",
				"goproxy.cn",
				"rsproxy.cn",
				"deepseek.com",
				"siliconflow.cn",
				"bigmodel.cn",
				"moonshot.cn",
				"volces.com",
			},
		},
		Sandbox: SandboxConfig{
			DockerSocket:         "/var/run/docker.sock",
			Runtime:              "runsc",
			Image:                "agent-sandbox-base:latest",
			NetworkName:          "sandbox_net",
			NetworkSubnet:        "172.28.0.0/16",
			SandboxProxyURL:      "http://172.28.0.1:3128",
			CPUCores:             1.0,
			MemoryMB:             1024,
			PidsLimit:            256,
			DiskQuotaMB:          2048,
			TmpfsSizeMB:          256,
			DefaultMaxConcurrent: 3,
			FreezeIdleMinutes:    5,
			StopIdleMinutes:      30,
			ArchiveIdleHours:     72,  // 闲置 3 天自动压缩归档省磁盘
			ExpireIdleHours:      720, // 闲置 30 天彻底物理删除沙箱与轨迹
			MaxRetainedPerUser:   15,  // 单用户最多保留 15 个沙箱工作区，超出按 LRU 自动淘汰最旧非活跃沙箱
			UseLoopDisk:          true,
		},
		Harness: HarnessConfig{
			MaxToolSteps:        25,
			MaxToolOutputBytes:  32 * 1024,
			DefaultCmdTimeoutMS: 30000,
			MaxCmdTimeoutMS:     300000,
			ArtifactTTLSeconds:  3600,
			SSEHeartbeatSeconds: 5,
		},
	}
}

// Load 从可选的 JSON 文件与环境变量加载配置，并确保主密钥安全就绪。
func Load(path string) (Config, error) {
	cfg := Default()
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return cfg, fmt.Errorf("读取配置文件失败: %w", err)
		}
		if err == nil {
			if err := json.Unmarshal(raw, &cfg); err != nil {
				return cfg, fmt.Errorf("解析配置文件失败: %w", err)
			}
		}
	}

	if v := strings.TrimSpace(os.Getenv("ASG_LISTEN_ADDR")); v != "" {
		cfg.ListenAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("ASG_PUBLIC_BASE_URL")); v != "" {
		cfg.PublicBaseURL = strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(os.Getenv("ASG_DATA_DIR")); v != "" {
		cfg.DataDir = v
	}
	if v := strings.TrimSpace(os.Getenv("ASG_MASTER_KEY")); v != "" {
		cfg.MasterKey = v
	}
	if v := strings.TrimSpace(os.Getenv("ASG_ADMIN_USERNAME")); v != "" {
		cfg.AdminUsername = v
	}
	if v := strings.TrimSpace(os.Getenv("ASG_DB_DRIVER")); v != "" {
		cfg.Database.Driver = v
	}
	if v, ok := os.LookupEnv("ASG_DB_DSN"); ok {
		cfg.Database.DSN = strings.TrimSpace(v)
	}
	if v := strings.TrimSpace(os.Getenv("ASG_DB_MAX_OPEN_CONNS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.Database.MaxOpenConns = n
		}
	}

	cfg.Database.Driver = strings.ToLower(strings.TrimSpace(cfg.Database.Driver))
	if cfg.Database.Driver == "" {
		cfg.Database.Driver = "sqlite"
	}
	switch cfg.Database.Driver {
	case "sqlite":
	case "mysql":
		if strings.TrimSpace(cfg.Database.DSN) == "" {
			return cfg, errors.New("启用 mysql 数据库驱动时必须配置 database.dsn（或环境变量 ASG_DB_DSN）")
		}
	default:
		return cfg, fmt.Errorf("不支持的数据库驱动 %q（仅支持 sqlite 或 mysql）", cfg.Database.Driver)
	}
	if v, ok := os.LookupEnv("ASG_TUNNEL_PROXY_URL"); ok {
		cfg.Network.TunnelProxyURL = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("ASG_EGRESS_LISTEN_ADDR"); ok {
		cfg.Network.EgressListenAddr = strings.TrimSpace(v)
	}
	if v := strings.TrimSpace(os.Getenv("ASG_EXTRA_BLOCKED_CIDRS")); v != "" {
		parts := strings.Split(v, ",")
		cidrs := make([]string, 0, len(parts))
		for _, p := range parts {
			if clean := strings.TrimSpace(p); clean != "" {
				cidrs = append(cidrs, clean)
			}
		}
		cfg.Network.ExtraBlockedCIDRs = cidrs
	}
	if v := strings.TrimSpace(os.Getenv("ASG_SANDBOX_RUNTIME")); v != "" {
		cfg.Sandbox.Runtime = v
	}

	cfg.PublicBaseURL = strings.TrimRight(cfg.PublicBaseURL, "/")
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return cfg, fmt.Errorf("创建数据目录失败: %w", err)
	}

	if cfg.MasterKey == "" {
		keyPath := filepath.Join(cfg.DataDir, "master.key")
		if b, err := os.ReadFile(keyPath); err == nil && len(strings.TrimSpace(string(b))) >= 32 {
			cfg.MasterKey = strings.TrimSpace(string(b))
		} else {
			buf := make([]byte, 32)
			if _, err := rand.Read(buf); err != nil {
				return cfg, fmt.Errorf("生成服务端主密钥失败: %w", err)
			}
			cfg.MasterKey = hex.EncodeToString(buf)
			if err := os.WriteFile(keyPath, []byte(cfg.MasterKey+"\n"), 0o600); err != nil {
				return cfg, fmt.Errorf("持久化服务端主密钥失败: %w", err)
			}
		}
	}
	return cfg, nil
}
