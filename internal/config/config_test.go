package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDefaultsAndEnvOverrides(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ASG_DATA_DIR", tmp)
	t.Setenv("ASG_LISTEN_ADDR", "0.0.0.0:9090")
	t.Setenv("ASG_EXTRA_BLOCKED_CIDRS", "198.51.100.0/24, 203.0.113.0/24")
	t.Setenv("ASG_TUNNEL_PROXY_URL", "http://127.0.0.1:17890")

	cfg, err := Load(filepath.Join(tmp, "nonexistent.json"))
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if cfg.ListenAddr != "0.0.0.0:9090" {
		t.Fatalf("ListenAddr 环境变量未生效: %q", cfg.ListenAddr)
	}
	if cfg.Network.TunnelProxyURL != "http://127.0.0.1:17890" {
		t.Fatalf("TunnelProxyURL 环境变量未生效: %q", cfg.Network.TunnelProxyURL)
	}
	if len(cfg.Network.ExtraBlockedCIDRs) != 2 || cfg.Network.ExtraBlockedCIDRs[0] != "198.51.100.0/24" {
		t.Fatalf("ExtraBlockedCIDRs 解析不符: %+v", cfg.Network.ExtraBlockedCIDRs)
	}
	if len(cfg.MasterKey) != 64 {
		t.Fatalf("期望自动生成 64 位十六进制 MasterKey，实际长度 %d", len(cfg.MasterKey))
	}

	// 二次加载应稳定复用已持久化的 master.key
	cfg2, err := Load("")
	if err != nil {
		t.Fatalf("二次 Load 失败: %v", err)
	}
	if cfg2.MasterKey != cfg.MasterKey {
		t.Fatalf("MasterKey 未稳定持久化复用")
	}

	info, err := os.Stat(filepath.Join(tmp, "master.key"))
	if err != nil {
		t.Fatalf("master.key 文件不存在: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("期望 master.key 权限为 0600，实际为 %o", info.Mode().Perm())
	}
	if cfg.Database.Driver != "sqlite" {
		t.Fatalf("默认数据库驱动应为 sqlite，实际为 %q", cfg.Database.Driver)
	}
}

func TestLoadDatabaseDriverValidation(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ASG_DATA_DIR", tmp)
	t.Setenv("ASG_DB_DRIVER", "mysql")
	t.Setenv("ASG_DB_DSN", "")

	if _, err := Load(""); err == nil {
		t.Fatalf("期望 mysql 驱动未配置 DSN 时返回错误")
	}

	t.Setenv("ASG_DB_DSN", "user:pass@tcp(127.0.0.1:3306)/asg")
	t.Setenv("ASG_DB_MAX_OPEN_CONNS", "40")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("合法 mysql 配置加载失败: %v", err)
	}
	if cfg.Database.Driver != "mysql" || cfg.Database.MaxOpenConns != 40 {
		t.Fatalf("mysql 配置解析异常: %+v", cfg.Database)
	}

	t.Setenv("ASG_DB_DRIVER", "postgres")
	if _, err := Load(""); err == nil {
		t.Fatalf("期望未知数据库驱动返回错误")
	}
}
