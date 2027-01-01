package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

func (s *SQLiteStore) SetUserTwoFactorEnabled(ctx context.Context, userID int64, enabled bool) error {
	flag := 0
	if enabled {
		flag = 1
	}
	nowNS := timeToUnixNano(time.Now().UTC())
	res, err := s.db.ExecContext(ctx, `
		UPDATE users
		SET two_factor_enabled = ?, updated_at = ?
		WHERE id = ?
	`, flag, nowNS, userID)
	if err != nil {
		return fmt.Errorf("更新用户双因素认证开关失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取双因素开关更新行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) UpsertUserTOTP(ctx context.Context, totp *model.UserTOTP) error {
	now := time.Now().UTC()
	created := totp.CreatedAt
	if created.IsZero() {
		created = now
	}
	verified := 0
	if totp.Verified {
		verified = 1
	}
	query := `
		INSERT INTO user_totp (user_id, encrypted_secret, verified, last_used_step, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(user_id) DO UPDATE SET
			encrypted_secret = excluded.encrypted_secret,
			verified = excluded.verified,
			last_used_step = excluded.last_used_step,
			updated_at = excluded.updated_at
	`
	if s.isMySQL() {
		query = `
			INSERT INTO user_totp (user_id, encrypted_secret, verified, last_used_step, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE
				encrypted_secret = VALUES(encrypted_secret),
				verified = VALUES(verified),
				last_used_step = VALUES(last_used_step),
				updated_at = VALUES(updated_at)
		`
	}
	_, err := s.db.ExecContext(ctx, query, totp.UserID, totp.EncryptedSecret, verified, totp.LastUsedStep, timeToUnixNano(created), timeToUnixNano(now))
	if err != nil {
		if isForeignKeyConstraintErr(err) {
			return ErrNotFound
		}
		return fmt.Errorf("保存用户 TOTP 配置失败: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetUserTOTP(ctx context.Context, userID int64) (*model.UserTOTP, error) {
	var (
		t         model.UserTOTP
		verified  int
		createdNS int64
		updatedNS int64
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT user_id, encrypted_secret, verified, last_used_step, created_at, updated_at
		FROM user_totp
		WHERE user_id = ?
	`, userID).Scan(&t.UserID, &t.EncryptedSecret, &verified, &t.LastUsedStep, &createdNS, &updatedNS)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("查询用户 TOTP 配置失败: %w", err)
	}
	t.Verified = verified != 0
	t.CreatedAt = unixNanoToTime(createdNS)
	t.UpdatedAt = unixNanoToTime(updatedNS)
	return &t, nil
}

func (s *SQLiteStore) AdvanceUserTOTPStep(ctx context.Context, userID int64, newStep int64) (bool, error) {
	nowNS := timeToUnixNano(time.Now().UTC())
	res, err := s.db.ExecContext(ctx, `
		UPDATE user_totp
		SET last_used_step = ?, updated_at = ?
		WHERE user_id = ? AND verified = 1 AND last_used_step < ?
	`, newStep, nowNS, userID, newStep)
	if err != nil {
		return false, fmt.Errorf("推进 TOTP 时间步失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("读取 TOTP 更新行数失败: %w", err)
	}
	return affected > 0, nil
}

func (s *SQLiteStore) DeleteUserTOTP(ctx context.Context, userID int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM user_totp WHERE user_id = ?`, userID)
	if err != nil {
		return fmt.Errorf("删除用户 TOTP 失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取删除 TOTP 影响行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) CreateUserPasskey(ctx context.Context, pk *model.UserPasskey) (*model.UserPasskey, error) {
	now := time.Now().UTC()
	created := pk.CreatedAt
	if created.IsZero() {
		created = now
	}
	transportsJSON := "[]"
	if len(pk.Transports) > 0 {
		if b, err := json.Marshal(pk.Transports); err == nil {
			transportsJSON = string(b)
		}
	}

	res, err := s.db.ExecContext(ctx, `
		INSERT INTO user_passkeys (
			user_id, name, credential_id, public_key_der, algorithm,
			sign_count, aaguid, transports_json, last_used_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
	`, pk.UserID, pk.Name, pk.CredentialID, pk.PublicKeyDER, pk.Algorithm, int64(pk.SignCount), pk.AAGUID, transportsJSON, timeToUnixNano(created))
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, ErrAlreadyExists
		}
		if isForeignKeyConstraintErr(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("保存 Passkey 凭证失败: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("读取新 Passkey ID 失败: %w", err)
	}
	out := *pk
	out.ID = id
	out.CreatedAt = created.UTC()
	out.Transports = append([]string(nil), pk.Transports...)
	return &out, nil
}

func (s *SQLiteStore) GetUserPasskeyByCredentialID(ctx context.Context, credentialID string) (*model.UserPasskey, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, name, credential_id, public_key_der, algorithm, sign_count, aaguid, transports_json, last_used_at, created_at
		FROM user_passkeys
		WHERE credential_id = ?
	`, credentialID)
	pk, err := scanPasskey(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("按 CredentialID 查询 Passkey 失败: %w", err)
	}
	return pk, nil
}

func (s *SQLiteStore) ListUserPasskeys(ctx context.Context, userID int64) ([]model.UserPasskey, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, name, credential_id, public_key_der, algorithm, sign_count, aaguid, transports_json, last_used_at, created_at
		FROM user_passkeys
		WHERE user_id = ?
		ORDER BY created_at DESC, id DESC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("查询用户 Passkey 列表失败: %w", err)
	}
	defer rows.Close()

	list := make([]model.UserPasskey, 0)
	for rows.Next() {
		pk, err := scanPasskey(rows)
		if err != nil {
			return nil, fmt.Errorf("解析 Passkey 记录失败: %w", err)
		}
		list = append(list, *pk)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历 Passkey 列表失败: %w", err)
	}
	return list, nil
}

func (s *SQLiteStore) UpdateUserPasskeyUsage(ctx context.Context, passkeyID int64, signCount uint32, usedAt time.Time) error {
	if usedAt.IsZero() {
		usedAt = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE user_passkeys
		SET sign_count = ?, last_used_at = ?
		WHERE id = ?
	`, int64(signCount), timeToUnixNano(usedAt), passkeyID)
	if err != nil {
		return fmt.Errorf("更新 Passkey 使用记录失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取 Passkey 更新行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) RenameUserPasskey(ctx context.Context, userID, passkeyID int64, name string) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE user_passkeys SET name = ? WHERE id = ? AND user_id = ?
	`, name, passkeyID, userID)
	if err != nil {
		return fmt.Errorf("重命名 Passkey 失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取重命名 Passkey 影响行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) DeleteUserPasskey(ctx context.Context, userID, passkeyID int64) error {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM user_passkeys WHERE id = ? AND user_id = ?
	`, passkeyID, userID)
	if err != nil {
		return fmt.Errorf("删除 Passkey 失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取删除 Passkey 影响行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) ReplaceUserRecoveryCodes(ctx context.Context, userID int64, codeHashes []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("开启恢复码事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("清理旧恢复码失败: %w", err)
	}
	nowNS := timeToUnixNano(time.Now().UTC())
	for _, h := range codeHashes {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO user_recovery_codes (user_id, code_hash, used_at, created_at)
			VALUES (?, ?, NULL, ?)
		`, userID, h, nowNS); err != nil {
			if isForeignKeyConstraintErr(err) {
				return ErrNotFound
			}
			return fmt.Errorf("写入新恢复码哈希失败: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("提交恢复码事务失败: %w", err)
	}
	return nil
}

func (s *SQLiteStore) ConsumeUserRecoveryCode(ctx context.Context, userID int64, codeHash string, usedAt time.Time) (bool, error) {
	if usedAt.IsZero() {
		usedAt = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE user_recovery_codes
		SET used_at = ?
		WHERE user_id = ? AND code_hash = ? AND used_at IS NULL
	`, timeToUnixNano(usedAt), userID, codeHash)
	if err != nil {
		return false, fmt.Errorf("核销恢复码失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("读取恢复码核销行数失败: %w", err)
	}
	return affected > 0, nil
}

func (s *SQLiteStore) CountUnusedRecoveryCodes(ctx context.Context, userID int64) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ? AND used_at IS NULL
	`, userID).Scan(&count); err != nil {
		return 0, fmt.Errorf("统计剩余恢复码失败: %w", err)
	}
	return count, nil
}

func (s *SQLiteStore) ResetUserMFA(ctx context.Context, userID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("开启重置 MFA 事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	nowNS := timeToUnixNano(time.Now().UTC())
	res, err := tx.ExecContext(ctx, `
		UPDATE users SET two_factor_enabled = 0, updated_at = ? WHERE id = ?
	`, nowNS, userID)
	if err != nil {
		return fmt.Errorf("关闭用户 2FA 状态失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取重置 MFA 用户行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}

	for _, q := range []string{
		`DELETE FROM user_totp WHERE user_id = ?`,
		`DELETE FROM user_passkeys WHERE user_id = ?`,
		`DELETE FROM user_recovery_codes WHERE user_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, userID); err != nil {
			return fmt.Errorf("清理用户 MFA 凭证失败: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("提交重置 MFA 事务失败: %w", err)
	}
	return nil
}

func scanPasskey(scanner rowScanner) (*model.UserPasskey, error) {
	var (
		pk             model.UserPasskey
		signCount      int64
		transportsJSON string
		lastUsedNS     sql.NullInt64
		createdNS      int64
	)
	if err := scanner.Scan(
		&pk.ID, &pk.UserID, &pk.Name, &pk.CredentialID, &pk.PublicKeyDER, &pk.Algorithm,
		&signCount, &pk.AAGUID, &transportsJSON, &lastUsedNS, &createdNS,
	); err != nil {
		return nil, err
	}
	pk.SignCount = uint32(signCount)
	if transportsJSON != "" {
		_ = json.Unmarshal([]byte(transportsJSON), &pk.Transports)
	}
	if lastUsedNS.Valid {
		t := unixNanoToTime(lastUsedNS.Int64)
		pk.LastUsedAt = &t
	}
	pk.CreatedAt = unixNanoToTime(createdNS)
	return &pk, nil
}
