package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// 编译期确保 SQLiteStore 完整实现 Repository 契约。
var _ Repository = (*SQLiteStore)(nil)

// SQLiteStore 基于纯 Go modernc.org/sqlite 实现网关全部持久化能力。
type SQLiteStore struct {
	db *sql.DB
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
			max_concurrent_sandboxes INTEGER NOT NULL,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);`,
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
			base_url TEXT NOT NULL,
			encrypted_api_key TEXT NOT NULL,
			masked_api_key TEXT NOT NULL,
			default_model TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_upstream_channels_user_id ON upstream_channels(user_id);`,

		`CREATE TABLE IF NOT EXISTS gateway_keys (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			channel_id INTEGER NOT NULL,
			name TEXT NOT NULL,
			key_prefix TEXT NOT NULL,
			key_hash TEXT NOT NULL UNIQUE,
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
			history_messages_json TEXT NOT NULL,
			response_json BLOB NOT NULL,
			created_at INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_response_records_user_id ON response_records(user_id);`,
	}

	for _, ddl := range schema {
		if _, err := s.db.Exec(ddl); err != nil {
			return fmt.Errorf("初始化数据库表结构失败: %w", err)
		}
	}
	return nil
}

func isMemoryDSN(dsn string) bool {
	return dsn == ":memory:" || strings.Contains(strings.ToLower(dsn), "mode=memory")
}

// isUniqueConstraintErr 识别 modernc.org/sqlite 返回的唯一键约束冲突错误。
func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "PRIMARY KEY constraint failed")
}

// isForeignKeyConstraintErr 识别外键引用不存在的约束错误。
func isForeignKeyConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "FOREIGN KEY constraint failed")
}

func timeToUnixNano(t time.Time) int64 {
	return t.UTC().UnixNano()
}

func unixNanoToTime(ns int64) time.Time {
	return time.Unix(0, ns).UTC()
}
