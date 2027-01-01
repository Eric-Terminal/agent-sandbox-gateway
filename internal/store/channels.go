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

func normalizeChannelProtocol(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "anthropic":
		return "anthropic"
	default:
		return "openai"
	}
}

func (s *SQLiteStore) CreateUpstreamChannel(ctx context.Context, ch *model.UpstreamChannel) (*model.UpstreamChannel, error) {
	now := time.Now().UTC()
	nowNS := timeToUnixNano(now)
	proto := normalizeChannelProtocol(ch.Protocol)

	res, err := s.db.ExecContext(ctx, `
		INSERT INTO upstream_channels (
			user_id, name, protocol, base_url, encrypted_api_key, masked_api_key,
			default_model, is_shared, shared_daily_token_limit, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, ch.UserID, ch.Name, proto, ch.BaseURL, ch.EncryptedAPIKey, ch.MaskedAPIKey,
		ch.DefaultModel, boolToInt(ch.IsShared), ch.SharedDailyTokenLimit, nowNS, nowNS)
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
	out.Protocol = proto
	out.CreatedAt = now
	out.UpdatedAt = now
	return &out, nil
}

func (s *SQLiteStore) UpdateUpstreamChannel(ctx context.Context, ch *model.UpstreamChannel) error {
	nowNS := timeToUnixNano(time.Now().UTC())
	proto := normalizeChannelProtocol(ch.Protocol)

	var (
		res sql.Result
		err error
	)
	if ch.EncryptedAPIKey != "" {
		res, err = s.db.ExecContext(ctx, `
			UPDATE upstream_channels
			SET name = ?, protocol = ?, base_url = ?, encrypted_api_key = ?, masked_api_key = ?,
				default_model = ?, is_shared = ?, shared_daily_token_limit = ?, updated_at = ?
			WHERE id = ? AND user_id = ?
		`, ch.Name, proto, ch.BaseURL, ch.EncryptedAPIKey, ch.MaskedAPIKey,
			ch.DefaultModel, boolToInt(ch.IsShared), ch.SharedDailyTokenLimit, nowNS, ch.ID, ch.UserID)
	} else {
		res, err = s.db.ExecContext(ctx, `
			UPDATE upstream_channels
			SET name = ?, protocol = ?, base_url = ?, default_model = ?,
				is_shared = ?, shared_daily_token_limit = ?, updated_at = ?
			WHERE id = ? AND user_id = ?
		`, ch.Name, proto, ch.BaseURL, ch.DefaultModel,
			boolToInt(ch.IsShared), ch.SharedDailyTokenLimit, nowNS, ch.ID, ch.UserID)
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

const selectChannelColsSQL = `
	SELECT id, user_id, name, protocol, base_url, encrypted_api_key, masked_api_key,
		default_model, is_shared, shared_daily_token_limit, created_at, updated_at
	FROM upstream_channels
`

func (s *SQLiteStore) GetUpstreamChannel(ctx context.Context, userID, channelID int64) (*model.UpstreamChannel, error) {
	row := s.db.QueryRowContext(ctx, selectChannelColsSQL+`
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

func (s *SQLiteStore) GetAccessibleUpstreamChannel(ctx context.Context, userID, channelID int64) (*model.UpstreamChannel, error) {
	row := s.db.QueryRowContext(ctx, selectChannelColsSQL+`
		WHERE id = ? AND (user_id = ? OR is_shared = 1)
	`, channelID, userID)
	ch, err := scanChannel(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("查询可用上游渠道失败: %w", err)
	}
	return ch, nil
}

func (s *SQLiteStore) ListUpstreamChannels(ctx context.Context, userID int64) ([]model.UpstreamChannel, error) {
	rows, err := s.db.QueryContext(ctx, selectChannelColsSQL+`
		WHERE user_id = ?
		ORDER BY id DESC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("查询上游渠道列表失败: %w", err)
	}
	defer rows.Close()
	return collectChannels(rows)
}

func (s *SQLiteStore) ListAvailableChannelsForUser(ctx context.Context, userID int64) ([]model.UpstreamChannel, error) {
	rows, err := s.db.QueryContext(ctx, selectChannelColsSQL+`
		WHERE user_id = ? OR is_shared = 1
		ORDER BY CASE WHEN user_id = ? THEN 0 ELSE 1 END ASC, id DESC
	`, userID, userID)
	if err != nil {
		return nil, fmt.Errorf("查询用户可用渠道列表失败: %w", err)
	}
	defer rows.Close()
	return collectChannels(rows)
}

func collectChannels(rows *sql.Rows) ([]model.UpstreamChannel, error) {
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
	// 允许绑定用户自己的上游渠道或管理员开放的公共共享渠道（is_shared = 1）。
	var (
		channelName   string
		channelOwner  int64
		channelShared int
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT name, user_id, is_shared FROM upstream_channels
		WHERE id = ? AND (user_id = ? OR is_shared = 1)
	`, key.ChannelID, key.UserID).Scan(&channelName, &channelOwner, &channelShared)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("校验上游渠道归属失败: %w", err)
	}

	var agentName string
	if key.AgentID != "" {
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
		INSERT INTO gateway_keys (
			user_id, channel_id, agent_id, name, key_prefix, key_hash,
			daily_token_limit, daily_request_limit, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, key.UserID, key.ChannelID, key.AgentID, key.Name, key.KeyPrefix, key.KeyHash,
		key.DailyTokenLimit, key.DailyRequestLimit, nowNS)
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
	out.ChannelIsShared = channelShared != 0 && channelOwner != key.UserID
	out.AgentName = agentName
	out.CreatedAt = now
	return &out, nil
}

func (s *SQLiteStore) UpdateGatewayKeyLimits(ctx context.Context, userID, keyID int64, dailyTokenLimit int64, dailyRequestLimit int) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE gateway_keys
		SET daily_token_limit = ?, daily_request_limit = ?
		WHERE id = ? AND user_id = ?
	`, dailyTokenLimit, dailyRequestLimit, keyID, userID)
	if err != nil {
		return fmt.Errorf("更新网关密钥限额失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取密钥限额更新行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

const selectGatewayKeyJoinSQL = `
	SELECT
		gk.id, gk.user_id, gk.channel_id, COALESCE(uc.name, ''),
		COALESCE(uc.user_id, 0), COALESCE(uc.is_shared, 0),
		gk.agent_id, COALESCE(ap.name, ''),
		gk.name, gk.key_prefix, gk.key_hash,
		gk.daily_token_limit, gk.daily_request_limit,
		COALESCE(du.prompt_tokens, 0) + COALESCE(du.completion_tokens, 0),
		COALESCE(du.request_count, 0),
		gk.total_prompt_tokens, gk.total_completion_tokens, gk.total_requests,
		gk.last_used_at, gk.created_at
	FROM gateway_keys gk
	LEFT JOIN upstream_channels uc ON uc.id = gk.channel_id
	LEFT JOIN agent_profiles ap ON ap.id = gk.agent_id AND ap.user_id = gk.user_id
	LEFT JOIN (
		SELECT gateway_key_id, SUM(prompt_tokens) AS prompt_tokens, SUM(completion_tokens) AS completion_tokens, SUM(request_count) AS request_count
		FROM daily_usage_stats
		WHERE usage_date = ?
		GROUP BY gateway_key_id
	) du ON du.gateway_key_id = gk.id
`

func (s *SQLiteStore) GetGatewayKeyByID(ctx context.Context, userID, keyID int64) (*model.GatewayKey, error) {
	today := time.Now().UTC().Format("2006-01-02")
	row := s.db.QueryRowContext(ctx, selectGatewayKeyJoinSQL+`
		WHERE gk.id = ? AND gk.user_id = ?
	`, today, keyID, userID)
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
	today := time.Now().UTC().Format("2006-01-02")
	rows, err := s.db.QueryContext(ctx, selectGatewayKeyJoinSQL+`
		WHERE gk.user_id = ?
		ORDER BY gk.id DESC
	`, today, userID)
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
		chShared    int
		chCreatedNS int64
		chUpdatedNS int64
	)

	err := s.db.QueryRowContext(ctx, `
		SELECT
			gk.id,
			u.id, u.username, u.password_hash, u.role, u.status, u.max_concurrent_sandboxes, u.created_at, u.updated_at,
			uc.id, uc.user_id, uc.name, uc.protocol, uc.base_url, uc.encrypted_api_key, uc.masked_api_key,
			uc.default_model, uc.is_shared, uc.shared_daily_token_limit, uc.created_at, uc.updated_at
		FROM gateway_keys gk
		INNER JOIN users u ON u.id = gk.user_id
		INNER JOIN upstream_channels uc ON uc.id = gk.channel_id AND (uc.user_id = gk.user_id OR uc.is_shared = 1)
		WHERE gk.key_hash = ?
	`, keyHash).Scan(
		&keyID,
		&u.ID, &u.Username, &u.PasswordHash, &uRole, &uStatus, &u.MaxConcurrentSandboxes, &uCreatedNS, &uUpdatedNS,
		&ch.ID, &ch.UserID, &ch.Name, &ch.Protocol, &ch.BaseURL, &ch.EncryptedAPIKey, &ch.MaskedAPIKey,
		&ch.DefaultModel, &chShared, &ch.SharedDailyTokenLimit, &chCreatedNS, &chUpdatedNS,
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

	ch.Protocol = normalizeChannelProtocol(ch.Protocol)
	ch.IsShared = chShared != 0
	ch.CreatedAt = unixNanoToTime(chCreatedNS)
	ch.UpdatedAt = unixNanoToTime(chUpdatedNS)

	_, _ = s.db.ExecContext(ctx, `
		UPDATE gateway_keys SET last_used_at = ? WHERE id = ?
	`, timeToUnixNano(time.Now().UTC()), keyID)

	return &u, &ch, keyID, nil
}

func scanChannel(scanner rowScanner) (*model.UpstreamChannel, error) {
	var (
		ch        model.UpstreamChannel
		isShared  int
		createdNS int64
		updatedNS int64
	)
	if err := scanner.Scan(
		&ch.ID, &ch.UserID, &ch.Name, &ch.Protocol, &ch.BaseURL,
		&ch.EncryptedAPIKey, &ch.MaskedAPIKey, &ch.DefaultModel,
		&isShared, &ch.SharedDailyTokenLimit,
		&createdNS, &updatedNS,
	); err != nil {
		return nil, err
	}
	ch.Protocol = normalizeChannelProtocol(ch.Protocol)
	ch.IsShared = isShared != 0
	ch.CreatedAt = unixNanoToTime(createdNS)
	ch.UpdatedAt = unixNanoToTime(updatedNS)
	return &ch, nil
}

func scanGatewayKey(scanner rowScanner) (*model.GatewayKey, error) {
	var (
		gk            model.GatewayKey
		channelOwner  int64
		channelShared int
		lastUsedNS    sql.NullInt64
		createdNS     int64
	)
	if err := scanner.Scan(
		&gk.ID, &gk.UserID, &gk.ChannelID, &gk.ChannelName,
		&channelOwner, &channelShared,
		&gk.AgentID, &gk.AgentName,
		&gk.Name, &gk.KeyPrefix, &gk.KeyHash,
		&gk.DailyTokenLimit, &gk.DailyRequestLimit,
		&gk.TodayTokens, &gk.TodayRequests,
		&gk.TotalPromptTokens, &gk.TotalCompletionTokens, &gk.TotalRequests,
		&lastUsedNS, &createdNS,
	); err != nil {
		return nil, err
	}
	gk.ChannelIsShared = channelShared != 0 && channelOwner != gk.UserID
	if lastUsedNS.Valid {
		t := unixNanoToTime(lastUsedNS.Int64)
		gk.LastUsedAt = &t
	}
	gk.CreatedAt = unixNanoToTime(createdNS)
	return &gk, nil
}
