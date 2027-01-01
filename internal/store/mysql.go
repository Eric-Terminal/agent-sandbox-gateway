package store

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
	"github.com/go-sql-driver/mysql"
)

const (
	defaultMySQLMaxOpenConns    = 25
	defaultMySQLMaxIdleConns    = 10
	defaultMySQLConnMaxLifetime = 300 * time.Second
	defaultMySQLDialTimeout     = 10 * time.Second
	defaultMySQLReadTimeout     = 30 * time.Second
	defaultMySQLWriteTimeout    = 30 * time.Second
)

// 编译期确保 MySQLStore 完整实现 Repository 契约。
var _ Repository = (*MySQLStore)(nil)

// MySQLStore 基于纯 Go github.com/go-sql-driver/mysql 驱动实现 MySQL 8.0+ / MariaDB 持久化存储，
// 并复用 SQLiteStore 的标准占位符 CRUD 逻辑以避免重复代码。
type MySQLStore struct {
	*SQLiteStore
}

// Open 根据全局配置中的数据库驱动类型打开对应持久化存储实例（默认内置 SQLite，可选外部 MySQL）。
func Open(cfg config.Config) (Repository, error) {
	driver := strings.ToLower(strings.TrimSpace(cfg.Database.Driver))
	switch driver {
	case "", "sqlite":
		dsn := strings.TrimSpace(cfg.Database.DSN)
		if dsn == "" {
			dsn = filepath.Join(cfg.DataDir, "gateway.db")
		}
		return NewSQLiteStore(dsn)
	case "mysql":
		return NewMySQLStore(cfg.Database)
	default:
		return nil, fmt.Errorf("不支持的数据库驱动 %q（仅支持 sqlite 或 mysql）", cfg.Database.Driver)
	}
}

// NormalizeMySQLDSN 校验并规范化 MySQL DSN，补齐默认 utf8mb4 字符集、超时与 matched-rows 计数语义。
func NormalizeMySQLDSN(rawDSN string) (string, error) {
	trimmed := strings.TrimSpace(rawDSN)
	if trimmed == "" {
		return "", errors.New("MySQL DSN 不能为空")
	}

	mc, err := mysql.ParseDSN(trimmed)
	if err != nil {
		return "", fmt.Errorf("解析 MySQL DSN 失败: %w", err)
	}

	if mc.Timeout == 0 {
		mc.Timeout = defaultMySQLDialTimeout
	}
	if mc.ReadTimeout == 0 {
		mc.ReadTimeout = defaultMySQLReadTimeout
	}
	if mc.WriteTimeout == 0 {
		mc.WriteTimeout = defaultMySQLWriteTimeout
	}

	// go-sql-driver/mysql v1.8+ 将 charset 解析到私有字段 charsets 而非 Params，
	// 因此通过原始查询串检测是否已显式指定 charset，避免覆盖或输出重复参数。
	hasCharset := false
	hasClientFoundRows := false
	if _, rawQuery, ok := strings.Cut(trimmed, "?"); ok {
		if qv, qErr := url.ParseQuery(rawQuery); qErr == nil {
			for k, vals := range qv {
				if strings.EqualFold(k, "charset") {
					for _, v := range vals {
						if strings.TrimSpace(v) != "" {
							hasCharset = true
							break
						}
					}
				}
				if strings.EqualFold(k, "clientFoundRows") {
					hasClientFoundRows = true
				}
			}
		}
	}

	if mc.Params == nil {
		mc.Params = make(map[string]string)
	}
	if !hasCharset {
		mc.Params["charset"] = "utf8mb4"
	}

	// 若用户未显式配置 clientFoundRows，则默认开启以使 RowsAffected 返回匹配行数，与 SQLite 语义一致。
	if !hasClientFoundRows {
		mc.ClientFoundRows = true
	}

	return mc.FormatDSN(), nil
}

// NewMySQLStore 打开 MySQL/MariaDB 连接池、验证连通性，并幂等初始化全部 InnoDB 表结构与增量列迁移。
func NewMySQLStore(cfg config.DatabaseConfig) (*MySQLStore, error) {
	dsn, err := NormalizeMySQLDSN(cfg.DSN)
	if err != nil {
		return nil, err
	}

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("打开 MySQL 数据库连接失败: %w", err)
	}

	maxOpen := cfg.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = defaultMySQLMaxOpenConns
	}
	maxIdle := cfg.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = defaultMySQLMaxIdleConns
	}
	if maxIdle > maxOpen {
		maxIdle = maxOpen
	}
	connLifetime := time.Duration(cfg.ConnMaxLifetimeSeconds) * time.Second
	if connLifetime <= 0 {
		connLifetime = defaultMySQLConnMaxLifetime
	}

	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxIdle)
	db.SetConnMaxLifetime(connLifetime)

	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("连接 MySQL 数据库失败: %w", err)
	}

	ms := &MySQLStore{
		SQLiteStore: &SQLiteStore{
			db:      db,
			dialect: dialectMySQL,
		},
	}
	if err := ms.migrateMySQL(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return ms, nil
}

// mysqlSchemaDDL 返回全部 19 张业务表的 MySQL InnoDB + utf8mb4 建表语句（索引与外键全部内联声明）。
func mysqlSchemaDDL() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS users (
			id BIGINT PRIMARY KEY AUTO_INCREMENT,
			username VARCHAR(64) NOT NULL,
			password_hash VARCHAR(255) NOT NULL,
			role VARCHAR(32) NOT NULL,
			status VARCHAR(32) NOT NULL,
			invite_code VARCHAR(64) NOT NULL DEFAULT '',
			two_factor_enabled TINYINT NOT NULL DEFAULT 0,
			max_concurrent_sandboxes INT NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			UNIQUE KEY uk_users_username (username)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS user_totp (
			user_id BIGINT PRIMARY KEY,
			encrypted_secret TEXT NOT NULL,
			verified TINYINT NOT NULL DEFAULT 0,
			last_used_step BIGINT NOT NULL DEFAULT 0,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			CONSTRAINT fk_user_totp_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS user_passkeys (
			id BIGINT PRIMARY KEY AUTO_INCREMENT,
			user_id BIGINT NOT NULL,
			name VARCHAR(255) NOT NULL,
			credential_id VARCHAR(512) NOT NULL,
			public_key_der TEXT NOT NULL,
			algorithm INT NOT NULL,
			sign_count BIGINT NOT NULL DEFAULT 0,
			aaguid VARCHAR(128) NOT NULL DEFAULT '',
			transports_json VARCHAR(512) NOT NULL DEFAULT '[]',
			last_used_at BIGINT NULL,
			created_at BIGINT NOT NULL,
			UNIQUE KEY uk_user_passkeys_credential_id (credential_id),
			INDEX idx_user_passkeys_user_id (user_id),
			CONSTRAINT fk_user_passkeys_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS user_recovery_codes (
			id BIGINT PRIMARY KEY AUTO_INCREMENT,
			user_id BIGINT NOT NULL,
			code_hash VARCHAR(128) NOT NULL,
			used_at BIGINT NULL,
			created_at BIGINT NOT NULL,
			UNIQUE KEY uk_user_recovery_codes_user_hash (user_id, code_hash),
			INDEX idx_user_recovery_codes_user_id (user_id),
			CONSTRAINT fk_user_recovery_codes_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS invite_codes (
			id BIGINT PRIMARY KEY AUTO_INCREMENT,
			code VARCHAR(64) NOT NULL,
			note VARCHAR(512) NOT NULL DEFAULT '',
			max_uses INT NOT NULL,
			used_count INT NOT NULL DEFAULT 0,
			max_concurrent_sandboxes INT NOT NULL,
			created_by BIGINT NOT NULL,
			expires_at BIGINT NULL,
			created_at BIGINT NOT NULL,
			UNIQUE KEY uk_invite_codes_code (code)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS web_sessions (
			token_hash VARCHAR(128) PRIMARY KEY,
			user_id BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			created_at BIGINT NOT NULL,
			INDEX idx_web_sessions_user_id (user_id),
			INDEX idx_web_sessions_expires_at (expires_at),
			CONSTRAINT fk_web_sessions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS upstream_channels (
			id BIGINT PRIMARY KEY AUTO_INCREMENT,
			user_id BIGINT NOT NULL,
			name VARCHAR(255) NOT NULL,
			protocol VARCHAR(32) NOT NULL DEFAULT 'openai',
			base_url VARCHAR(1024) NOT NULL,
			encrypted_api_key TEXT NOT NULL,
			masked_api_key VARCHAR(128) NOT NULL,
			default_model VARCHAR(255) NOT NULL DEFAULT '',
			is_shared TINYINT NOT NULL DEFAULT 0,
			shared_daily_token_limit BIGINT NOT NULL DEFAULT 0,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			INDEX idx_upstream_channels_user_id (user_id),
			CONSTRAINT fk_upstream_channels_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS gateway_keys (
			id BIGINT PRIMARY KEY AUTO_INCREMENT,
			user_id BIGINT NOT NULL,
			channel_id BIGINT NOT NULL,
			agent_id VARCHAR(128) NOT NULL DEFAULT '',
			name VARCHAR(255) NOT NULL,
			key_prefix VARCHAR(64) NOT NULL,
			key_hash VARCHAR(128) NOT NULL,
			daily_token_limit BIGINT NOT NULL DEFAULT 0,
			daily_request_limit INT NOT NULL DEFAULT 0,
			total_prompt_tokens BIGINT NOT NULL DEFAULT 0,
			total_completion_tokens BIGINT NOT NULL DEFAULT 0,
			total_requests BIGINT NOT NULL DEFAULT 0,
			last_used_at BIGINT NULL,
			created_at BIGINT NOT NULL,
			UNIQUE KEY uk_gateway_keys_key_hash (key_hash),
			INDEX idx_gateway_keys_user_id (user_id),
			INDEX idx_gateway_keys_channel_id (channel_id),
			CONSTRAINT fk_gateway_keys_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
			CONSTRAINT fk_gateway_keys_channel FOREIGN KEY (channel_id) REFERENCES upstream_channels(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS user_sandbox_envs (
			id BIGINT PRIMARY KEY AUTO_INCREMENT,
			user_id BIGINT NOT NULL,
			env_key VARCHAR(255) NOT NULL,
			encrypted_value TEXT NOT NULL,
			masked_value VARCHAR(255) NOT NULL,
			description VARCHAR(1024) NOT NULL DEFAULT '',
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			UNIQUE KEY uk_user_sandbox_envs_user_key (user_id, env_key),
			INDEX idx_user_sandbox_envs_user_id (user_id),
			CONSTRAINT fk_user_sandbox_envs_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS sandboxes (
			id VARCHAR(128) PRIMARY KEY,
			user_id BIGINT NOT NULL,
			container_id VARCHAR(128) NOT NULL DEFAULT '',
			container_name VARCHAR(255) NOT NULL DEFAULT '',
			container_ip VARCHAR(64) NOT NULL DEFAULT '',
			state VARCHAR(32) NOT NULL,
			workspace_dir VARCHAR(1024) NOT NULL DEFAULT '',
			loop_image_path VARCHAR(1024) NOT NULL DEFAULT '',
			archive_path VARCHAR(1024) NOT NULL DEFAULT '',
			disk_quota_mb BIGINT NOT NULL DEFAULT 0,
			last_active_at BIGINT NOT NULL,
			created_at BIGINT NOT NULL,
			INDEX idx_sandboxes_user_id (user_id),
			INDEX idx_sandboxes_state (state)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS turn_trajectories (
			anchor_hash VARCHAR(128) NOT NULL,
			user_id BIGINT NOT NULL,
			channel_id BIGINT NOT NULL,
			sandbox_id VARCHAR(128) NOT NULL,
			expanded_messages_json LONGTEXT NOT NULL,
			created_at BIGINT NOT NULL,
			PRIMARY KEY (user_id, anchor_hash),
			INDEX idx_turn_trajectories_sandbox_id (sandbox_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS response_records (
			response_id VARCHAR(128) PRIMARY KEY,
			previous_response_id VARCHAR(128) NOT NULL DEFAULT '',
			user_id BIGINT NOT NULL,
			channel_id BIGINT NOT NULL,
			sandbox_id VARCHAR(128) NOT NULL,
			model VARCHAR(255) NOT NULL DEFAULT '',
			status VARCHAR(32) NOT NULL DEFAULT 'completed',
			error_text TEXT NOT NULL,
			history_messages_json LONGTEXT NOT NULL,
			response_json LONGBLOB NOT NULL,
			created_at BIGINT NOT NULL,
			INDEX idx_response_records_user_id (user_id),
			INDEX idx_response_records_sandbox_id (sandbox_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS user_files (
			id VARCHAR(128) PRIMARY KEY,
			user_id BIGINT NOT NULL,
			filename VARCHAR(512) NOT NULL,
			purpose VARCHAR(64) NOT NULL,
			bytes BIGINT NOT NULL,
			storage_path VARCHAR(1024) NOT NULL,
			created_at BIGINT NOT NULL,
			INDEX idx_user_files_user_id (user_id),
			CONSTRAINT fk_user_files_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS skills (
			id VARCHAR(128) PRIMARY KEY,
			user_id BIGINT NOT NULL,
			name VARCHAR(255) NOT NULL,
			description TEXT NOT NULL,
			content LONGTEXT NOT NULL,
			enabled TINYINT NOT NULL DEFAULT 1,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			UNIQUE KEY uk_skills_user_name (user_id, name),
			INDEX idx_skills_user_id (user_id),
			CONSTRAINT fk_skills_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS agent_profiles (
			id VARCHAR(128) PRIMARY KEY,
			user_id BIGINT NOT NULL,
			name VARCHAR(255) NOT NULL,
			description TEXT NOT NULL,
			model VARCHAR(255) NOT NULL DEFAULT '',
			instructions LONGTEXT NOT NULL,
			skill_ids_json TEXT NOT NULL,
			encrypted_env_json LONGTEXT NOT NULL,
			env_keys_json TEXT NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			INDEX idx_agent_profiles_user_id (user_id),
			CONSTRAINT fk_agent_profiles_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS agent_sessions (
			id VARCHAR(128) PRIMARY KEY,
			user_id BIGINT NOT NULL,
			channel_id BIGINT NOT NULL,
			agent_id VARCHAR(128) NOT NULL DEFAULT '',
			sandbox_id VARCHAR(128) NOT NULL DEFAULT '',
			model VARCHAR(255) NOT NULL DEFAULT '',
			instructions LONGTEXT NOT NULL,
			title VARCHAR(512) NOT NULL DEFAULT '',
			status VARCHAR(32) NOT NULL,
			messages_json LONGTEXT NOT NULL,
			last_seq BIGINT NOT NULL DEFAULT 0,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			INDEX idx_agent_sessions_user_id (user_id),
			INDEX idx_agent_sessions_updated_at (updated_at),
			CONSTRAINT fk_agent_sessions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS agent_session_events (
			session_id VARCHAR(128) NOT NULL,
			seq BIGINT NOT NULL,
			turn_id VARCHAR(128) NOT NULL DEFAULT '',
			event_type VARCHAR(64) NOT NULL,
			payload_json LONGTEXT NOT NULL,
			created_at BIGINT NOT NULL,
			PRIMARY KEY (session_id, seq),
			CONSTRAINT fk_agent_session_events_session FOREIGN KEY (session_id) REFERENCES agent_sessions(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS agent_automations (
			id VARCHAR(128) PRIMARY KEY,
			user_id BIGINT NOT NULL,
			channel_id BIGINT NOT NULL,
			agent_id VARCHAR(128) NOT NULL DEFAULT '',
			model VARCHAR(255) NOT NULL DEFAULT '',
			name VARCHAR(255) NOT NULL,
			schedule_type VARCHAR(32) NOT NULL,
			cron_expression VARCHAR(128) NOT NULL DEFAULT '',
			timezone VARCHAR(64) NOT NULL DEFAULT 'UTC',
			run_at BIGINT NULL,
			target_type VARCHAR(32) NOT NULL,
			target_session_id VARCHAR(128) NOT NULL DEFAULT '',
			sandbox_id VARCHAR(128) NOT NULL DEFAULT '',
			prompt LONGTEXT NOT NULL,
			status VARCHAR(32) NOT NULL,
			next_run_at BIGINT NULL,
			last_run_at BIGINT NULL,
			last_status VARCHAR(32) NOT NULL DEFAULT '',
			last_error TEXT NOT NULL,
			notify_policy VARCHAR(32) NOT NULL DEFAULT 'always',
			created_by_tool TINYINT NOT NULL DEFAULT 0,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			INDEX idx_agent_automations_user_id (user_id),
			INDEX idx_agent_automations_due (status, next_run_at),
			CONSTRAINT fk_agent_automations_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
			CONSTRAINT fk_agent_automations_channel FOREIGN KEY (channel_id) REFERENCES upstream_channels(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS automation_invocations (
			id VARCHAR(128) PRIMARY KEY,
			automation_id VARCHAR(128) NOT NULL,
			user_id BIGINT NOT NULL,
			trigger_source VARCHAR(32) NOT NULL,
			session_id VARCHAR(128) NOT NULL DEFAULT '',
			turn_id VARCHAR(128) NOT NULL DEFAULT '',
			sandbox_id VARCHAR(128) NOT NULL DEFAULT '',
			status VARCHAR(32) NOT NULL,
			output_preview TEXT NOT NULL,
			error_text TEXT NOT NULL,
			started_at BIGINT NOT NULL,
			finished_at BIGINT NULL,
			INDEX idx_automation_invocations_auto_started (automation_id, started_at),
			CONSTRAINT fk_automation_invocations_auto FOREIGN KEY (automation_id) REFERENCES agent_automations(id) ON DELETE CASCADE,
			CONSTRAINT fk_automation_invocations_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS daily_usage_stats (
			usage_date VARCHAR(16) NOT NULL,
			user_id BIGINT NOT NULL,
			gateway_key_id BIGINT NOT NULL DEFAULT 0,
			channel_id BIGINT NOT NULL DEFAULT 0,
			prompt_tokens BIGINT NOT NULL DEFAULT 0,
			completion_tokens BIGINT NOT NULL DEFAULT 0,
			request_count BIGINT NOT NULL DEFAULT 0,
			updated_at BIGINT NOT NULL,
			PRIMARY KEY (usage_date, user_id, gateway_key_id, channel_id),
			INDEX idx_daily_usage_stats_user_date (usage_date, user_id),
			INDEX idx_daily_usage_stats_key_date (usage_date, gateway_key_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,

		`CREATE TABLE IF NOT EXISTS notification_channels (
			id BIGINT PRIMARY KEY AUTO_INCREMENT,
			user_id BIGINT NOT NULL,
			name VARCHAR(255) NOT NULL,
			provider VARCHAR(32) NOT NULL,
			encrypted_config_json LONGTEXT NOT NULL,
			masked_target VARCHAR(255) NOT NULL DEFAULT '',
			enabled TINYINT NOT NULL DEFAULT 1,
			on_success TINYINT NOT NULL DEFAULT 1,
			on_failure TINYINT NOT NULL DEFAULT 1,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			INDEX idx_notification_channels_user_id (user_id),
			CONSTRAINT fk_notification_channels_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`,
	}
}

func (s *SQLiteStore) migrateMySQL() error {
	for _, ddl := range mysqlSchemaDDL() {
		if _, err := s.db.Exec(ddl); err != nil {
			return fmt.Errorf("初始化 MySQL 数据库表结构失败: %w", err)
		}
	}

	// 对旧版 MySQL 表结构幂等补齐增量列，确保滚动升级无缝兼容。
	migrations := []struct {
		table  string
		col    string
		colDef string
	}{
		{"users", "two_factor_enabled", "TINYINT NOT NULL DEFAULT 0"},
		{"upstream_channels", "protocol", "VARCHAR(32) NOT NULL DEFAULT 'openai'"},
		{"upstream_channels", "is_shared", "TINYINT NOT NULL DEFAULT 0"},
		{"upstream_channels", "shared_daily_token_limit", "BIGINT NOT NULL DEFAULT 0"},
		{"gateway_keys", "agent_id", "VARCHAR(128) NOT NULL DEFAULT ''"},
		{"gateway_keys", "daily_token_limit", "BIGINT NOT NULL DEFAULT 0"},
		{"gateway_keys", "daily_request_limit", "INT NOT NULL DEFAULT 0"},
		{"gateway_keys", "total_prompt_tokens", "BIGINT NOT NULL DEFAULT 0"},
		{"gateway_keys", "total_completion_tokens", "BIGINT NOT NULL DEFAULT 0"},
		{"gateway_keys", "total_requests", "BIGINT NOT NULL DEFAULT 0"},
		{"agent_automations", "notify_policy", "VARCHAR(32) NOT NULL DEFAULT 'always'"},
		{"response_records", "status", "VARCHAR(32) NOT NULL DEFAULT 'completed'"},
		{"response_records", "error_text", "VARCHAR(2048) NOT NULL DEFAULT ''"},
	}
	for _, m := range migrations {
		if err := s.ensureMySQLColumnExists(m.table, m.col, m.colDef); err != nil {
			return err
		}
	}
	return nil
}

// ensureMySQLColumnExists 通过 INFORMATION_SCHEMA 幂等检测缺失列并按需执行 ALTER TABLE 补齐。
func (s *SQLiteStore) ensureMySQLColumnExists(table, col, colDef string) error {
	var count int
	err := s.db.QueryRow(`
		SELECT COUNT(*)
		FROM INFORMATION_SCHEMA.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?
	`, table, col).Scan(&count)
	if err != nil {
		return fmt.Errorf("检查 MySQL 数据表 %s 列 %s 失败: %w", table, col, err)
	}
	if count > 0 {
		return nil
	}
	if _, err := s.db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s;", table, col, colDef)); err != nil {
		return fmt.Errorf("为 MySQL 数据表 %s 补齐列 %s 失败: %w", table, col, err)
	}
	return nil
}
