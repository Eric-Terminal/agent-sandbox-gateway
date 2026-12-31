package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

func (s *SQLiteStore) CreateUpstreamChannel(ctx context.Context, ch *model.UpstreamChannel) (*model.UpstreamChannel, error) {
	now := time.Now().UTC()
	nowNS := timeToUnixNano(now)

	res, err := s.db.ExecContext(ctx, `
		INSERT INTO upstream_channels (user_id, name, base_url, encrypted_api_key, masked_api_key, default_model, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, ch.UserID, ch.Name, ch.BaseURL, ch.EncryptedAPIKey, ch.MaskedAPIKey, ch.DefaultModel, nowNS, nowNS)
	if err != nil {
		if isForeignKeyConstraintErr(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("创建上游渠道失败: %w", err)
	}

	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("获取上游渠道 ID 失败: %w", err)
	}

	out := *ch
	out.ID = id
	out.CreatedAt = now
	out.UpdatedAt = now
	return &out, nil
}

func (s *SQLiteStore) UpdateUpstreamChannel(ctx context.Context, ch *model.UpstreamChannel) error {
	nowNS := timeToUnixNano(time.Now().UTC())

	var (
		res sql.Result
		err error
	)
	if ch.EncryptedAPIKey != "" {
		res, err = s.db.ExecContext(ctx, `
			UPDATE upstream_channels
			SET name = ?, base_url = ?, encrypted_api_key = ?, masked_api_key = ?, default_model = ?, updated_at = ?
			WHERE id = ? AND user_id = ?
		`, ch.Name, ch.BaseURL, ch.EncryptedAPIKey, ch.MaskedAPIKey, ch.DefaultModel, nowNS, ch.ID, ch.UserID)
	} else {
		// 允许编辑渠道名称/URL/默认模型时留空密钥，保留既有加密凭证。
		res, err = s.db.ExecContext(ctx, `
			UPDATE upstream_channels
			SET name = ?, base_url = ?, default_model = ?, updated_at = ?
			WHERE id = ? AND user_id = ?
		`, ch.Name, ch.BaseURL, ch.DefaultModel, nowNS, ch.ID, ch.UserID)
	}
	if err != nil {
		return fmt.Errorf("更新上游渠道失败: %w", err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取渠道更新行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) DeleteUpstreamChannel(ctx context.Context, userID, channelID int64) error {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM upstream_channels
		WHERE id = ? AND user_id = ?
	`, channelID, userID)
	if err != nil {
		return fmt.Errorf("删除上游渠道失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取渠道删除行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) GetUpstreamChannel(ctx context.Context, userID, channelID int64) (*model.UpstreamChannel, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, name, base_url, encrypted_api_key, masked_api_key, default_model, created_at, updated_at
		FROM upstream_channels
		WHERE id = ? AND user_id = ?
	`, channelID, userID)
	ch, err := scanChannel(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("查询上游渠道失败: %w", err)
	}
	return ch, nil
}

func (s *SQLiteStore) ListUpstreamChannels(ctx context.Context, userID int64) ([]model.UpstreamChannel, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, name, base_url, encrypted_api_key, masked_api_key, default_model, created_at, updated_at
		FROM upstream_channels
		WHERE user_id = ?
		ORDER BY id DESC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("查询上游渠道列表失败: %w", err)
	}
	defer rows.Close()

	channels := make([]model.UpstreamChannel, 0)
	for rows.Next() {
		ch, err := scanChannel(rows)
		if err != nil {
			return nil, fmt.Errorf("读取上游渠道记录失败: %w", err)
		}
		channels = append(channels, *ch)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历上游渠道列表失败: %w", err)
	}
	return channels, nil
}

func (s *SQLiteStore) CreateGatewayKey(ctx context.Context, key *model.GatewayKey) (*model.GatewayKey, error) {
	// 防止越权将网关 Key 绑定到其他用户的上游渠道。
	var channelName string
	err := s.db.QueryRowContext(ctx, `
		SELECT name FROM upstream_channels WHERE id = ? AND user_id = ?
	`, key.ChannelID, key.UserID).Scan(&channelName)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("校验上游渠道归属失败: %w", err)
	}

	var agentName string
	if key.AgentID != "" {
		// 若关联了用户自身的 Agent 蓝图则顺带回填名称，便于响应直接展示。
		err = s.db.QueryRowContext(ctx, `
			SELECT name FROM agent_profiles WHERE id = ? AND user_id = ?
		`, key.AgentID, key.UserID).Scan(&agentName)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("查询关联 Agent 蓝图失败: %w", err)
		}
	}

	now := time.Now().UTC()
	nowNS := timeToUnixNano(now)
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO gateway_keys (user_id, channel_id, agent_id, name, key_prefix, key_hash, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, key.UserID, key.ChannelID, key.AgentID, key.Name, key.KeyPrefix, key.KeyHash, nowNS)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, ErrAlreadyExists
		}
		if isForeignKeyConstraintErr(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("签发网关密钥失败: %w", err)
	}

	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("获取网关密钥 ID 失败: %w", err)
	}

	out := *key
	out.ID = id
	out.ChannelName = channelName
	out.AgentName = agentName
	out.CreatedAt = now
	return &out, nil
}

func (s *SQLiteStore) GetGatewayKeyByID(ctx context.Context, userID, keyID int64) (*model.GatewayKey, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			gk.id, gk.user_id, gk.channel_id, COALESCE(uc.name, ''),
			gk.agent_id, COALESCE(ap.name, ''),
			gk.name, gk.key_prefix, gk.key_hash, gk.last_used_at, gk.created_at
		FROM gateway_keys gk
		LEFT JOIN upstream_channels uc ON uc.id = gk.channel_id
		LEFT JOIN agent_profiles ap ON ap.id = gk.agent_id AND ap.user_id = gk.user_id
		WHERE gk.id = ? AND gk.user_id = ?
	`, keyID, userID)
	gk, err := scanGatewayKey(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("查询网关密钥失败: %w", err)
	}
	return gk, nil
}

func (s *SQLiteStore) ListGatewayKeys(ctx context.Context, userID int64) ([]model.GatewayKey, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			gk.id, gk.user_id, gk.channel_id, COALESCE(uc.name, ''),
			gk.agent_id, COALESCE(ap.name, ''),
			gk.name, gk.key_prefix, gk.key_hash, gk.last_used_at, gk.created_at
		FROM gateway_keys gk
		LEFT JOIN upstream_channels uc ON uc.id = gk.channel_id
		LEFT JOIN agent_profiles ap ON ap.id = gk.agent_id AND ap.user_id = gk.user_id
		WHERE gk.user_id = ?
		ORDER BY gk.id DESC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("查询网关密钥列表失败: %w", err)
	}
	defer rows.Close()

	keys := make([]model.GatewayKey, 0)
	for rows.Next() {
		gk, err := scanGatewayKey(rows)
		if err != nil {
			return nil, fmt.Errorf("读取网关密钥记录失败: %w", err)
		}
		keys = append(keys, *gk)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历网关密钥列表失败: %w", err)
	}
	return keys, nil
}

func (s *SQLiteStore) DeleteGatewayKey(ctx context.Context, userID, keyID int64) error {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM gateway_keys
		WHERE id = ? AND user_id = ?
	`, keyID, userID)
	if err != nil {
		return fmt.Errorf("删除网关密钥失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取网关密钥删除行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) LookupGatewayKey(ctx context.Context, keyHash string) (*model.User, *model.UpstreamChannel, int64, error) {
	var (
		keyID       int64
		u           model.User
		uRole       string
		uStatus     string
		uCreatedNS  int64
		uUpdatedNS  int64
		ch          model.UpstreamChannel
		chCreatedNS int64
		chUpdatedNS int64
	)

	err := s.db.QueryRowContext(ctx, `
		SELECT
			gk.id,
			u.id, u.username, u.password_hash, u.role, u.status, u.max_concurrent_sandboxes, u.created_at, u.updated_at,
			uc.id, uc.user_id, uc.name, uc.base_url, uc.encrypted_api_key, uc.masked_api_key, uc.default_model, uc.created_at, uc.updated_at
		FROM gateway_keys gk
		INNER JOIN users u ON u.id = gk.user_id
		INNER JOIN upstream_channels uc ON uc.id = gk.channel_id
		WHERE gk.key_hash = ?
	`, keyHash).Scan(
		&keyID,
		&u.ID, &u.Username, &u.PasswordHash, &uRole, &uStatus, &u.MaxConcurrentSandboxes, &uCreatedNS, &uUpdatedNS,
		&ch.ID, &ch.UserID, &ch.Name, &ch.BaseURL, &ch.EncryptedAPIKey, &ch.MaskedAPIKey, &ch.DefaultModel, &chCreatedNS, &chUpdatedNS,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, 0, ErrNotFound
		}
		return nil, nil, 0, fmt.Errorf("联表校验网关密钥失败: %w", err)
	}

	u.Role = model.UserRole(uRole)
	u.Status = model.UserStatus(uStatus)
	u.CreatedAt = unixNanoToTime(uCreatedNS)
	u.UpdatedAt = unixNanoToTime(uUpdatedNS)

	ch.CreatedAt = unixNanoToTime(chCreatedNS)
	ch.UpdatedAt = unixNanoToTime(chUpdatedNS)

	// 顺带刷新最近使用时间；若刷新失败不影响本次鉴权返回。
	_, _ = s.db.ExecContext(ctx, `
		UPDATE gateway_keys SET last_used_at = ? WHERE id = ?
	`, timeToUnixNano(time.Now().UTC()), keyID)

	return &u, &ch, keyID, nil
}

func scanChannel(scanner rowScanner) (*model.UpstreamChannel, error) {
	var (
		ch        model.UpstreamChannel
		createdNS int64
		updatedNS int64
	)
	if err := scanner.Scan(
		&ch.ID, &ch.UserID, &ch.Name, &ch.BaseURL,
		&ch.EncryptedAPIKey, &ch.MaskedAPIKey, &ch.DefaultModel,
		&createdNS, &updatedNS,
	); err != nil {
		return nil, err
	}
	ch.CreatedAt = unixNanoToTime(createdNS)
	ch.UpdatedAt = unixNanoToTime(updatedNS)
	return &ch, nil
}

func scanGatewayKey(scanner rowScanner) (*model.GatewayKey, error) {
	var (
		gk         model.GatewayKey
		lastUsedNS sql.NullInt64
		createdNS  int64
	)
	if err := scanner.Scan(
		&gk.ID, &gk.UserID, &gk.ChannelID, &gk.ChannelName,
		&gk.AgentID, &gk.AgentName,
		&gk.Name, &gk.KeyPrefix, &gk.KeyHash, &lastUsedNS, &createdNS,
	); err != nil {
		return nil, err
	}
	if lastUsedNS.Valid {
		t := unixNanoToTime(lastUsedNS.Int64)
		gk.LastUsedAt = &t
	}
	gk.CreatedAt = unixNanoToTime(createdNS)
	return &gk, nil
}
