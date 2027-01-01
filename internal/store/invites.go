package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

// BootstrapFirstAdmin 在单事务内仅当系统尚无任何用户时创建首个管理员账号，防止并发竞态产生多个首管理员。
func (s *SQLiteStore) BootstrapFirstAdmin(
	ctx context.Context,
	username, passwordHash string,
	maxSandboxes int,
) (*model.User, error) {
	var (
		tx  *sql.Tx
		err error
	)
	if s.isMySQL() {
		// MySQL 多连接池/多实例并发初始化时，在固定连接上借助会话级命名锁保证严格互斥。
		conn, connErr := s.db.Conn(ctx)
		if connErr != nil {
			return nil, fmt.Errorf("获取首管理员初始化数据库连接失败: %w", connErr)
		}
		defer func() {
			_ = conn.Close()
		}()

		var locked sql.NullInt64
		if err := conn.QueryRowContext(ctx, `SELECT GET_LOCK('asg_bootstrap_first_admin', 5)`).Scan(&locked); err != nil {
			return nil, fmt.Errorf("获取首管理员初始化互斥锁失败: %w", err)
		}
		if !locked.Valid || locked.Int64 != 1 {
			return nil, errors.New("获取首管理员初始化互斥锁超时，请稍后重试")
		}
		defer func() {
			relCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_, _ = conn.ExecContext(relCtx, `DO RELEASE_LOCK('asg_bootstrap_first_admin')`)
		}()

		tx, err = conn.BeginTx(ctx, nil)
	} else {
		tx, err = s.db.BeginTx(ctx, nil)
	}
	if err != nil {
		return nil, fmt.Errorf("开启首管理员初始化事务失败: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return nil, fmt.Errorf("检查系统用户数量失败: %w", err)
	}
	if count > 0 {
		return nil, ErrBootstrapClosed
	}

	now := time.Now().UTC()
	nowNS := timeToUnixNano(now)
	res, err := tx.ExecContext(ctx, `
		INSERT INTO users (username, password_hash, role, status, invite_code, max_concurrent_sandboxes, created_at, updated_at)
		VALUES (?, ?, ?, ?, '', ?, ?, ?)
	`, username, passwordHash, string(model.RoleAdmin), string(model.StatusActive), maxSandboxes, nowNS, nowNS)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, ErrAlreadyExists
		}
		return nil, fmt.Errorf("创建首个管理员失败: %w", err)
	}

	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("获取首个管理员 ID 失败: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("提交首管理员初始化事务失败: %w", err)
	}

	return &model.User{
		ID:                     id,
		Username:               username,
		PasswordHash:           passwordHash,
		Role:                   model.RoleAdmin,
		Status:                 model.StatusActive,
		InviteCode:             "",
		MaxConcurrentSandboxes: maxSandboxes,
		CreatedAt:              now,
		UpdatedAt:              now,
	}, nil
}

// RegisterUserWithInviteCode 在单事务内原子核销激活码并创建已激活的普通用户；
// 若用户名冲突则回滚整笔事务，避免白白消耗激活码可用次数。
func (s *SQLiteStore) RegisterUserWithInviteCode(
	ctx context.Context,
	username, passwordHash, inviteCode string,
	now time.Time,
) (*model.User, error) {
	cleanCode := strings.ToUpper(strings.TrimSpace(inviteCode))
	if cleanCode == "" {
		return nil, ErrInvalidInviteCode
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	nowNS := timeToUnixNano(now)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("开启激活码注册事务失败: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var (
		inviteID           int64
		storedCode         string
		maxUses            int
		usedCount          int
		inviteMaxSandboxes int
		expiresAtNS        sql.NullInt64
	)
	err = tx.QueryRowContext(ctx, `
		SELECT id, code, max_uses, used_count, max_concurrent_sandboxes, expires_at
		FROM invite_codes
		WHERE code = ?
	`, cleanCode).Scan(&inviteID, &storedCode, &maxUses, &usedCount, &inviteMaxSandboxes, &expiresAtNS)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrInvalidInviteCode
		}
		return nil, fmt.Errorf("查询激活码失败: %w", err)
	}

	if (expiresAtNS.Valid && nowNS > expiresAtNS.Int64) || usedCount >= maxUses {
		return nil, ErrInvalidInviteCode
	}

	// 通过 WHERE used_count < max_uses 做条件更新，兜底防止并发超扣。
	updRes, err := tx.ExecContext(ctx, `
		UPDATE invite_codes
		SET used_count = used_count + 1
		WHERE id = ? AND used_count < max_uses
	`, inviteID)
	if err != nil {
		return nil, fmt.Errorf("扣减激活码次数失败: %w", err)
	}
	affected, err := updRes.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("读取激活码更新行数失败: %w", err)
	}
	if affected != 1 {
		return nil, ErrInvalidInviteCode
	}

	insRes, err := tx.ExecContext(ctx, `
		INSERT INTO users (username, password_hash, role, status, invite_code, max_concurrent_sandboxes, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, username, passwordHash, string(model.RoleUser), string(model.StatusActive), storedCode, inviteMaxSandboxes, nowNS, nowNS)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, ErrAlreadyExists
		}
		return nil, fmt.Errorf("创建激活码注册用户失败: %w", err)
	}

	userID, err := insRes.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("获取新注册用户 ID 失败: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("提交激活码注册事务失败: %w", err)
	}

	return &model.User{
		ID:                     userID,
		Username:               username,
		PasswordHash:           passwordHash,
		Role:                   model.RoleUser,
		Status:                 model.StatusActive,
		InviteCode:             storedCode,
		MaxConcurrentSandboxes: inviteMaxSandboxes,
		CreatedAt:              now,
		UpdatedAt:              now,
	}, nil
}

// CreateInviteCode 持久化一条新激活码记录，统一规范化为大写去空白格式。
func (s *SQLiteStore) CreateInviteCode(ctx context.Context, invite *model.InviteCode) (*model.InviteCode, error) {
	cleanCode := strings.ToUpper(strings.TrimSpace(invite.Code))
	now := time.Now().UTC()
	nowNS := timeToUnixNano(now)

	var (
		expiresAtNS  sql.NullInt64
		expiresAtOut *time.Time
	)
	if invite.ExpiresAt != nil {
		t := invite.ExpiresAt.UTC()
		expiresAtNS = sql.NullInt64{Int64: timeToUnixNano(t), Valid: true}
		expiresAtOut = &t
	}

	res, err := s.db.ExecContext(ctx, `
		INSERT INTO invite_codes (code, note, max_uses, used_count, max_concurrent_sandboxes, created_by, expires_at, created_at)
		VALUES (?, ?, ?, 0, ?, ?, ?, ?)
	`, cleanCode, invite.Note, invite.MaxUses, invite.MaxConcurrentSandboxes, invite.CreatedBy, expiresAtNS, nowNS)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, ErrAlreadyExists
		}
		return nil, fmt.Errorf("创建激活码失败: %w", err)
	}

	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("获取激活码 ID 失败: %w", err)
	}

	out := *invite
	out.ID = id
	out.Code = cleanCode
	out.UsedCount = 0
	out.ExpiresAt = expiresAtOut
	out.CreatedAt = now
	return &out, nil
}

// ListInviteCodes 按创建倒序（id DESC）返回全部激活码列表。
func (s *SQLiteStore) ListInviteCodes(ctx context.Context) ([]model.InviteCode, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, code, note, max_uses, used_count, max_concurrent_sandboxes, created_by, expires_at, created_at
		FROM invite_codes
		ORDER BY id DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("查询激活码列表失败: %w", err)
	}
	defer rows.Close()

	invites := make([]model.InviteCode, 0)
	for rows.Next() {
		var (
			inv         model.InviteCode
			expiresAtNS sql.NullInt64
			createdNS   int64
		)
		if err := rows.Scan(
			&inv.ID, &inv.Code, &inv.Note, &inv.MaxUses, &inv.UsedCount,
			&inv.MaxConcurrentSandboxes, &inv.CreatedBy, &expiresAtNS, &createdNS,
		); err != nil {
			return nil, fmt.Errorf("读取激活码记录失败: %w", err)
		}
		if expiresAtNS.Valid {
			t := unixNanoToTime(expiresAtNS.Int64)
			inv.ExpiresAt = &t
		}
		inv.CreatedAt = unixNanoToTime(createdNS)
		invites = append(invites, inv)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历激活码列表失败: %w", err)
	}
	return invites, nil
}

// DeleteInviteCode 按 ID 删除指定激活码，不存在时返回 ErrNotFound。
func (s *SQLiteStore) DeleteInviteCode(ctx context.Context, inviteID int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM invite_codes WHERE id = ?`, inviteID)
	if err != nil {
		return fmt.Errorf("删除激活码失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取激活码删除行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}
