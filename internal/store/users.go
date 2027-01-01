package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

func (s *SQLiteStore) CreateUser(
	ctx context.Context,
	username, passwordHash string,
	role model.UserRole,
	status model.UserStatus,
	maxSandboxes int,
) (*model.User, error) {
	now := time.Now().UTC()
	nowNS := timeToUnixNano(now)

	res, err := s.db.ExecContext(ctx, `
		INSERT INTO users (username, password_hash, role, status, invite_code, max_concurrent_sandboxes, created_at, updated_at)
		VALUES (?, ?, ?, ?, '', ?, ?, ?)
	`, username, passwordHash, string(role), string(status), maxSandboxes, nowNS, nowNS)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, ErrAlreadyExists
		}
		return nil, fmt.Errorf("创建用户失败: %w", err)
	}

	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("获取新用户 ID 失败: %w", err)
	}

	return &model.User{
		ID:                     id,
		Username:               username,
		PasswordHash:           passwordHash,
		Role:                   role,
		Status:                 status,
		MaxConcurrentSandboxes: maxSandboxes,
		CreatedAt:              now,
		UpdatedAt:              now,
	}, nil
}

func (s *SQLiteStore) GetUserByUsername(ctx context.Context, username string) (*model.User, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, username, password_hash, role, status, invite_code, two_factor_enabled, max_concurrent_sandboxes, created_at, updated_at
		FROM users
		WHERE username = ?
	`, username)
	u, err := scanUser(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("按用户名查询用户失败: %w", err)
	}
	return u, nil
}

func (s *SQLiteStore) GetUserByID(ctx context.Context, id int64) (*model.User, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, username, password_hash, role, status, invite_code, two_factor_enabled, max_concurrent_sandboxes, created_at, updated_at
		FROM users
		WHERE id = ?
	`, id)
	u, err := scanUser(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("按 ID 查询用户失败: %w", err)
	}
	return u, nil
}

func (s *SQLiteStore) CountUsers(ctx context.Context) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return 0, fmt.Errorf("统计用户总数失败: %w", err)
	}
	return count, nil
}

func (s *SQLiteStore) ListUsers(ctx context.Context) ([]model.User, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, username, password_hash, role, status, invite_code, two_factor_enabled, max_concurrent_sandboxes, created_at, updated_at
		FROM users
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("查询用户列表失败: %w", err)
	}
	defer rows.Close()

	users := make([]model.User, 0)
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, fmt.Errorf("读取用户记录失败: %w", err)
		}
		users = append(users, *u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历用户列表失败: %w", err)
	}
	return users, nil
}

func (s *SQLiteStore) UpdateUserStatusAndQuota(
	ctx context.Context,
	userID int64,
	status model.UserStatus,
	maxSandboxes int,
) error {
	nowNS := timeToUnixNano(time.Now().UTC())
	res, err := s.db.ExecContext(ctx, `
		UPDATE users
		SET status = ?, max_concurrent_sandboxes = ?, updated_at = ?
		WHERE id = ?
	`, string(status), maxSandboxes, nowNS, userID)
	if err != nil {
		return fmt.Errorf("更新用户状态与配额失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取更新影响行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) UpdateUserPassword(ctx context.Context, userID int64, passwordHash string) error {
	nowNS := timeToUnixNano(time.Now().UTC())
	res, err := s.db.ExecContext(ctx, `
		UPDATE users
		SET password_hash = ?, updated_at = ?
		WHERE id = ?
	`, passwordHash, nowNS, userID)
	if err != nil {
		return fmt.Errorf("更新用户密码失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取密码更新影响行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) CreateWebSession(ctx context.Context, tokenHash string, userID int64, expiresAt time.Time) error {
	nowNS := timeToUnixNano(time.Now().UTC())
	query := `
		INSERT INTO web_sessions (token_hash, user_id, expires_at, created_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(token_hash) DO UPDATE SET
			user_id = excluded.user_id,
			expires_at = excluded.expires_at,
			created_at = excluded.created_at
	`
	if s.isMySQL() {
		query = `
			INSERT INTO web_sessions (token_hash, user_id, expires_at, created_at)
			VALUES (?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE
				user_id = VALUES(user_id),
				expires_at = VALUES(expires_at),
				created_at = VALUES(created_at)
		`
	}
	_, err := s.db.ExecContext(ctx, query, tokenHash, userID, timeToUnixNano(expiresAt), nowNS)
	if err != nil {
		if isForeignKeyConstraintErr(err) {
			return ErrNotFound
		}
		return fmt.Errorf("创建 Web 会话失败: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetUserByWebSession(ctx context.Context, tokenHash string, now time.Time) (*model.User, error) {
	var (
		u         model.User
		role      string
		status    string
		twoFAInt  int
		createdNS int64
		updatedNS int64
		expiresNS int64
	)

	err := s.db.QueryRowContext(ctx, `
		SELECT
			u.id, u.username, u.password_hash, u.role, u.status, u.invite_code, u.two_factor_enabled, u.max_concurrent_sandboxes, u.created_at, u.updated_at,
			ws.expires_at
		FROM web_sessions ws
		INNER JOIN users u ON u.id = ws.user_id
		WHERE ws.token_hash = ?
	`, tokenHash).Scan(
		&u.ID, &u.Username, &u.PasswordHash, &role, &status, &u.InviteCode, &twoFAInt, &u.MaxConcurrentSandboxes, &createdNS, &updatedNS,
		&expiresNS,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrUnauthorized
		}
		return nil, fmt.Errorf("查询 Web 会话失败: %w", err)
	}

	if expiresNS <= timeToUnixNano(now) {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM web_sessions WHERE token_hash = ?`, tokenHash)
		return nil, ErrUnauthorized
	}

	u.Role = model.UserRole(role)
	u.Status = model.UserStatus(status)
	u.TwoFactorEnabled = twoFAInt != 0
	u.CreatedAt = unixNanoToTime(createdNS)
	u.UpdatedAt = unixNanoToTime(updatedNS)
	return &u, nil
}

func (s *SQLiteStore) DeleteWebSession(ctx context.Context, tokenHash string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM web_sessions WHERE token_hash = ?`, tokenHash); err != nil {
		return fmt.Errorf("删除 Web 会话失败: %w", err)
	}
	return nil
}

func (s *SQLiteStore) DeleteUserWebSessions(ctx context.Context, userID int64) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM web_sessions WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("清理用户 Web 会话失败: %w", err)
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanUser(scanner rowScanner) (*model.User, error) {
	var (
		u         model.User
		role      string
		status    string
		twoFAInt  int
		createdNS int64
		updatedNS int64
	)
	if err := scanner.Scan(
		&u.ID, &u.Username, &u.PasswordHash, &role, &status, &u.InviteCode, &twoFAInt, &u.MaxConcurrentSandboxes, &createdNS, &updatedNS,
	); err != nil {
		return nil, err
	}
	u.Role = model.UserRole(role)
	u.Status = model.UserStatus(status)
	u.TwoFactorEnabled = twoFAInt != 0
	u.CreatedAt = unixNanoToTime(createdNS)
	u.UpdatedAt = unixNanoToTime(updatedNS)
	return &u, nil
}
