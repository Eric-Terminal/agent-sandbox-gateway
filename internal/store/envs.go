package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

// UpsertUserSandboxEnv 按 (user_id, env_key) 幂等创建或覆盖用户级持久化沙箱环境变量，并返回完整持久化记录。
func (s *SQLiteStore) UpsertUserSandboxEnv(ctx context.Context, env *model.SandboxEnvVar) (*model.SandboxEnvVar, error) {
	if env == nil {
		return nil, errors.New("环境变量参数不能为空")
	}

	nowNS := timeToUnixNano(time.Now().UTC())
	query := `
		INSERT INTO user_sandbox_envs (
			user_id, env_key, encrypted_value, masked_value, description, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(user_id, env_key) DO UPDATE SET
			encrypted_value = excluded.encrypted_value,
			masked_value = excluded.masked_value,
			description = excluded.description,
			updated_at = excluded.updated_at
	`
	if s.isMySQL() {
		query = `
			INSERT INTO user_sandbox_envs (
				user_id, env_key, encrypted_value, masked_value, description, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE
				encrypted_value = VALUES(encrypted_value),
				masked_value = VALUES(masked_value),
				description = VALUES(description),
				updated_at = VALUES(updated_at)
		`
	}
	_, err := s.db.ExecContext(ctx, query, env.UserID, env.Key, env.EncryptedValue, env.MaskedValue, env.Description, nowNS, nowNS)
	if err != nil {
		if isForeignKeyConstraintErr(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("保存用户沙箱环境变量失败: %w", err)
	}

	// 冲突更新时 LastInsertId 不可靠且需保留原始 created_at，因此回查返回权威记录。
	row := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, env_key, encrypted_value, masked_value, description, created_at, updated_at
		FROM user_sandbox_envs
		WHERE user_id = ? AND env_key = ?
	`, env.UserID, env.Key)
	out, err := scanSandboxEnv(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("回查用户沙箱环境变量失败: %w", err)
	}
	return out, nil
}

// ListUserSandboxEnvs 按变量名字典序返回指定用户的全部持久化沙箱环境变量。
func (s *SQLiteStore) ListUserSandboxEnvs(ctx context.Context, userID int64) ([]model.SandboxEnvVar, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, env_key, encrypted_value, masked_value, description, created_at, updated_at
		FROM user_sandbox_envs
		WHERE user_id = ?
		ORDER BY env_key ASC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("查询用户沙箱环境变量列表失败: %w", err)
	}
	defer rows.Close()

	envs := make([]model.SandboxEnvVar, 0)
	for rows.Next() {
		item, err := scanSandboxEnv(rows)
		if err != nil {
			return nil, fmt.Errorf("读取用户沙箱环境变量记录失败: %w", err)
		}
		envs = append(envs, *item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历用户沙箱环境变量列表失败: %w", err)
	}
	return envs, nil
}

// DeleteUserSandboxEnv 严格校验记录 ID 与所属用户归属后删除环境变量，防止越权操作。
func (s *SQLiteStore) DeleteUserSandboxEnv(ctx context.Context, userID, envID int64) error {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM user_sandbox_envs
		WHERE id = ? AND user_id = ?
	`, envID, userID)
	if err != nil {
		return fmt.Errorf("删除用户沙箱环境变量失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取用户沙箱环境变量删除行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func scanSandboxEnv(scanner rowScanner) (*model.SandboxEnvVar, error) {
	var (
		item      model.SandboxEnvVar
		createdNS int64
		updatedNS int64
	)
	if err := scanner.Scan(
		&item.ID, &item.UserID, &item.Key,
		&item.EncryptedValue, &item.MaskedValue, &item.Description,
		&createdNS, &updatedNS,
	); err != nil {
		return nil, err
	}
	item.CreatedAt = unixNanoToTime(createdNS)
	item.UpdatedAt = unixNanoToTime(updatedNS)
	return &item, nil
}
