package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	_ "modernc.org/sqlite"
)

// dbDialect 标识底层 SQL 存储引擎方言，用于在共享 CRUD 实现中处理少量方言差异。
type dbDialect uint8

const (
	dialectSQLite dbDialect = iota
	dialectMySQL
)

// 编译期确保 SQLiteStore 完整实现 Repository 契约。
var _ Repository = (*SQLiteStore)(nil)

// SQLiteStore 基于纯 Go modernc.org/sqlite 实现网关全部持久化能力，并作为共享 SQL 执行内核被 MySQLStore 复用。
type SQLiteStore struct {
	db      *sql.DB
	dialect dbDialect
}

func (s *SQLiteStore) isMySQL() bool {
	return s != nil && s.dialect == dialectMySQL
}

// NewSQLiteStore 打开或初始化 SQLite 数据库，启用 WAL、外键约束与忙等待，并自动创建所有表与索引。
func NewSQLiteStore(dbPath string) (*SQLiteStore, error) {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" {
		return nil, errors.New("数据库路径不能为空")
	}

	if !isMemoryDSN(trimmed) {
		dir := filepath.Dir(trimmed)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("创建数据库目录失败: %w", err)
			}
		}
	}

	db, err := sql.Open("sqlite", trimmed)
	if err != nil {
		return nil, fmt.Errorf("打开 SQLite 数据库失败: %w", err)
	}

	// 单连接池确保连接级 PRAGMA（如 foreign_keys、busy_timeout）持久生效，
	// 同时避免 SQLite 并发写入锁竞争与 :memory: 多连接隔离问题。
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("连接 SQLite 数据库失败: %w", err)
	}

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
	}
	for _, stmt := range pragmas {
		if _, err := db.Exec(stmt); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("执行 SQLite PRAGMA(%s) 失败: %w", stmt, err)
		}
	}

	s := &SQLiteStore{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close 释放底层数据库连接。
func (s *SQLiteStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *SQLiteStore) migrate() error {
	schema := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			role TEXT NOT NULL,
			status TEXT NOT NULL,
			invite_code TEXT NOT NULL DEFAULT '',
			two_factor_enabled INTEGER NOT NULL DEFAULT 0,
			max_concurrent_sandboxes INTEGER NOT NULL,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS user_totp (
			user_id INTEGER PRIMARY KEY,
			encrypted_secret TEXT NOT NULL,
			verified INTEGER NOT NULL DEFAULT 0,
			last_used_step INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		);`,
		`CREATE TABLE IF NOT EXISTS user_passkeys (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			name TEXT NOT NULL,
			credential_id TEXT NOT NULL UNIQUE,
			public_key_der TEXT NOT NULL,
			algorithm INTEGER NOT NULL,
			sign_count INTEGER NOT NULL DEFAULT 0,
			aaguid TEXT NOT NULL DEFAULT '',
			transports_json TEXT NOT NULL DEFAULT '[]',
			last_used_at INTEGER,
			created_at INTEGER NOT NULL,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_user_passkeys_user_id ON user_passkeys(user_id);`,
		`CREATE TABLE IF NOT EXISTS user_recovery_codes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			code_hash TEXT NOT NULL,
			used_at INTEGER,
			created_at INTEGER NOT NULL,
			UNIQUE(user_id, code_hash),
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_user_recovery_codes_user_id ON user_recovery_codes(user_id);`,
		`CREATE TABLE IF NOT EXISTS invite_codes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			code TEXT NOT NULL UNIQUE,
			note TEXT NOT NULL DEFAULT '',
			max_uses INTEGER NOT NULL,
			used_count INTEGER NOT NULL DEFAULT 0,
			max_concurrent_sandboxes INTEGER NOT NULL,
			created_by INTEGER NOT NULL,
			expires_at INTEGER,
			created_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS web_sessions (
			token_hash TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			created_at INTEGER NOT NULL,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_web_sessions_user_id ON web_sessions(user_id);`,
		`CREATE INDEX IF NOT EXISTS idx_web_sessions_expires_at ON web_sessions(expires_at);`,

		`CREATE TABLE IF NOT EXISTS upstream_channels (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			name TEXT NOT NULL,
			protocol TEXT NOT NULL DEFAULT 'openai',
			base_url TEXT NOT NULL,
			encrypted_api_key TEXT NOT NULL,
			masked_api_key TEXT NOT NULL,
			default_model TEXT NOT NULL DEFAULT '',
			is_shared INTEGER NOT NULL DEFAULT 0,
			shared_daily_token_limit INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_upstream_channels_user_id ON upstream_channels(user_id);`,

		`CREATE TABLE IF NOT EXISTS gateway_keys (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			channel_id INTEGER NOT NULL,
			agent_id TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL,
			key_prefix TEXT NOT NULL,
			key_hash TEXT NOT NULL UNIQUE,
			daily_token_limit INTEGER NOT NULL DEFAULT 0,
			daily_request_limit INTEGER NOT NULL DEFAULT 0,
			total_prompt_tokens INTEGER NOT NULL DEFAULT 0,
			total_completion_tokens INTEGER NOT NULL DEFAULT 0,
			total_requests INTEGER NOT NULL DEFAULT 0,
			last_used_at INTEGER,
			created_at INTEGER NOT NULL,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
			FOREIGN KEY (channel_id) REFERENCES upstream_channels(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_keys_user_id ON gateway_keys(user_id);`,
		`CREATE INDEX IF NOT EXISTS idx_gateway_keys_channel_id ON gateway_keys(channel_id);`,

		`CREATE TABLE IF NOT EXISTS user_sandbox_envs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			env_key TEXT NOT NULL,
			encrypted_value TEXT NOT NULL,
			masked_value TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			UNIQUE(user_id, env_key),
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_user_sandbox_envs_user_id ON user_sandbox_envs(user_id);`,

		`CREATE TABLE IF NOT EXISTS sandboxes (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			container_id TEXT NOT NULL DEFAULT '',
			container_name TEXT NOT NULL DEFAULT '',
			container_ip TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL,
			workspace_dir TEXT NOT NULL DEFAULT '',
			loop_image_path TEXT NOT NULL DEFAULT '',
			archive_path TEXT NOT NULL DEFAULT '',
			disk_quota_mb INTEGER NOT NULL DEFAULT 0,
			last_active_at INTEGER NOT NULL,
			created_at INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_sandboxes_user_id ON sandboxes(user_id);`,
		`CREATE INDEX IF NOT EXISTS idx_sandboxes_state ON sandboxes(state);`,

		`CREATE TABLE IF NOT EXISTS turn_trajectories (
			anchor_hash TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			channel_id INTEGER NOT NULL,
			sandbox_id TEXT NOT NULL,
			expanded_messages_json TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			PRIMARY KEY (user_id, anchor_hash)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_turn_trajectories_sandbox_id ON turn_trajectories(sandbox_id);`,

		`CREATE TABLE IF NOT EXISTS response_records (
			response_id TEXT PRIMARY KEY,
			previous_response_id TEXT NOT NULL DEFAULT '',
			user_id INTEGER NOT NULL,
			channel_id INTEGER NOT NULL,
			sandbox_id TEXT NOT NULL,
			model TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'completed',
			error_text TEXT NOT NULL DEFAULT '',
			history_messages_json TEXT NOT NULL,
			response_json BLOB NOT NULL,
			created_at INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_response_records_user_id ON response_records(user_id);`,

		`CREATE TABLE IF NOT EXISTS user_files (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			filename TEXT NOT NULL,
			purpose TEXT NOT NULL,
			bytes INTEGER NOT NULL,
			storage_path TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_user_files_user_id ON user_files(user_id);`,

		`CREATE TABLE IF NOT EXISTS skills (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			name TEXT NOT NULL,
			description TEXT NOT NULL,
			content TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			UNIQUE(user_id, name),
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_skills_user_id ON skills(user_id);`,

		`CREATE TABLE IF NOT EXISTS agent_profiles (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			name TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			model TEXT NOT NULL DEFAULT '',
			instructions TEXT NOT NULL DEFAULT '',
			skill_ids_json TEXT NOT NULL DEFAULT '[]',
			encrypted_env_json TEXT NOT NULL DEFAULT '',
			env_keys_json TEXT NOT NULL DEFAULT '[]',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_agent_profiles_user_id ON agent_profiles(user_id);`,

		`CREATE TABLE IF NOT EXISTS agent_sessions (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			channel_id INTEGER NOT NULL,
			agent_id TEXT NOT NULL DEFAULT '',
			sandbox_id TEXT NOT NULL DEFAULT '',
			model TEXT NOT NULL DEFAULT '',
			instructions TEXT NOT NULL DEFAULT '',
			title TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL,
			messages_json TEXT NOT NULL DEFAULT '[]',
			last_seq INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_agent_sessions_user_id ON agent_sessions(user_id);`,
		`CREATE INDEX IF NOT EXISTS idx_agent_sessions_updated_at ON agent_sessions(updated_at);`,

		`CREATE TABLE IF NOT EXISTS agent_session_events (
			session_id TEXT NOT NULL,
			seq INTEGER NOT NULL,
			turn_id TEXT NOT NULL DEFAULT '',
			event_type TEXT NOT NULL,
			payload_json TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			PRIMARY KEY (session_id, seq),
			FOREIGN KEY (session_id) REFERENCES agent_sessions(id) ON DELETE CASCADE
		);`,

		`CREATE TABLE IF NOT EXISTS agent_automations (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			channel_id INTEGER NOT NULL,
			agent_id TEXT NOT NULL DEFAULT '',
			model TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL,
			schedule_type TEXT NOT NULL,
			cron_expression TEXT NOT NULL DEFAULT '',
			timezone TEXT NOT NULL DEFAULT 'UTC',
			run_at INTEGER,
			target_type TEXT NOT NULL,
			target_session_id TEXT NOT NULL DEFAULT '',
			sandbox_id TEXT NOT NULL DEFAULT '',
			prompt TEXT NOT NULL,
			status TEXT NOT NULL,
			next_run_at INTEGER,
			last_run_at INTEGER,
			last_status TEXT NOT NULL DEFAULT '',
			last_error TEXT NOT NULL DEFAULT '',
			notify_policy TEXT NOT NULL DEFAULT 'always',
			created_by_tool INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
			FOREIGN KEY (channel_id) REFERENCES upstream_channels(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_agent_automations_user_id ON agent_automations(user_id);`,
		`CREATE INDEX IF NOT EXISTS idx_agent_automations_due ON agent_automations(status, next_run_at);`,

		`CREATE TABLE IF NOT EXISTS automation_invocations (
			id TEXT PRIMARY KEY,
			automation_id TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			trigger_source TEXT NOT NULL,
			session_id TEXT NOT NULL DEFAULT '',
			turn_id TEXT NOT NULL DEFAULT '',
			sandbox_id TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL,
			output_preview TEXT NOT NULL DEFAULT '',
			error_text TEXT NOT NULL DEFAULT '',
			started_at INTEGER NOT NULL,
			finished_at INTEGER,
			FOREIGN KEY (automation_id) REFERENCES agent_automations(id) ON DELETE CASCADE,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_automation_invocations_auto_started ON automation_invocations(automation_id, started_at DESC);`,

		`CREATE TABLE IF NOT EXISTS daily_usage_stats (
			usage_date TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			gateway_key_id INTEGER NOT NULL DEFAULT 0,
			channel_id INTEGER NOT NULL DEFAULT 0,
			prompt_tokens INTEGER NOT NULL DEFAULT 0,
			completion_tokens INTEGER NOT NULL DEFAULT 0,
			request_count INTEGER NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL,
			PRIMARY KEY (usage_date, user_id, gateway_key_id, channel_id)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_daily_usage_stats_user_date ON daily_usage_stats(usage_date, user_id);`,
		`CREATE INDEX IF NOT EXISTS idx_daily_usage_stats_key_date ON daily_usage_stats(usage_date, gateway_key_id);`,

		`CREATE TABLE IF NOT EXISTS notification_channels (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			name TEXT NOT NULL,
			provider TEXT NOT NULL,
			encrypted_config_json TEXT NOT NULL,
			masked_target TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1,
			on_success INTEGER NOT NULL DEFAULT 1,
			on_failure INTEGER NOT NULL DEFAULT 1,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_notification_channels_user_id ON notification_channels(user_id);`,
	}

	for _, ddl := range schema {
		if _, err := s.db.Exec(ddl); err != nil {
			return fmt.Errorf("初始化数据库表结构失败: %w", err)
		}
	}

	// 对旧版 SQLite 数据库幂等补齐新增列，确保热重启无缝升级。
	migrations := []struct {
		table  string
		col    string
		colDef string
	}{
		{"users", "two_factor_enabled", "INTEGER NOT NULL DEFAULT 0"},
		{"upstream_channels", "protocol", "TEXT NOT NULL DEFAULT 'openai'"},
		{"upstream_channels", "is_shared", "INTEGER NOT NULL DEFAULT 0"},
		{"upstream_channels", "shared_daily_token_limit", "INTEGER NOT NULL DEFAULT 0"},
		{"gateway_keys", "agent_id", "TEXT NOT NULL DEFAULT ''"},
		{"gateway_keys", "daily_token_limit", "INTEGER NOT NULL DEFAULT 0"},
		{"gateway_keys", "daily_request_limit", "INTEGER NOT NULL DEFAULT 0"},
		{"gateway_keys", "total_prompt_tokens", "INTEGER NOT NULL DEFAULT 0"},
		{"gateway_keys", "total_completion_tokens", "INTEGER NOT NULL DEFAULT 0"},
		{"gateway_keys", "total_requests", "INTEGER NOT NULL DEFAULT 0"},
		{"agent_automations", "notify_policy", "TEXT NOT NULL DEFAULT 'always'"},
		{"response_records", "status", "TEXT NOT NULL DEFAULT 'completed'"},
		{"response_records", "error_text", "TEXT NOT NULL DEFAULT ''"},
	}
	for _, m := range migrations {
		if err := s.ensureColumnExists(m.table, m.col, m.colDef); err != nil {
			return err
		}
	}
	return nil
}

// ensureColumnExists 幂等检查并补齐已有数据表的缺失列，避免旧库热重启升级失败。
func (s *SQLiteStore) ensureColumnExists(table, col, colDef string) error {
	rows, err := s.db.Query(fmt.Sprintf("PRAGMA table_info(%s);", table))
	if err != nil {
		return fmt.Errorf("检查数据表 %s 列结构失败: %w", table, err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			cid        int
			name, ctype string
			notNull    int
			dfltValue  sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dfltValue, &pk); err != nil {
			return fmt.Errorf("读取数据表 %s 列结构失败: %w", table, err)
		}
		if strings.EqualFold(name, col) {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("遍历数据表 %s 列结构失败: %w", table, err)
	}

	if _, err := s.db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s;", table, col, colDef)); err != nil {
		return fmt.Errorf("为数据表 %s 补齐列 %s 失败: %w", table, col, err)
	}
	return nil
}

func isMemoryDSN(dsn string) bool {
	return dsn == ":memory:" || strings.Contains(strings.ToLower(dsn), "mode=memory")
}

// isUniqueConstraintErr 识别 SQLite 与 MySQL/MariaDB 返回的唯一键或主键约束冲突错误。
func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	var mysqlErr *mysql.MySQLError
	if errors.As(err, &mysqlErr) && mysqlErr.Number == 1062 {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "PRIMARY KEY constraint failed")
}

// isForeignKeyConstraintErr 识别 SQLite 与 MySQL/MariaDB 返回的外键约束冲突错误。
func isForeignKeyConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	var mysqlErr *mysql.MySQLError
	if errors.As(err, &mysqlErr) && (mysqlErr.Number == 1451 || mysqlErr.Number == 1452) {
		return true
	}
	return strings.Contains(err.Error(), "FOREIGN KEY constraint failed")
}

func timeToUnixNano(t time.Time) int64 {
	return t.UTC().UnixNano()
}

func unixNanoToTime(ns int64) time.Time {
	return time.Unix(0, ns).UTC()
}
