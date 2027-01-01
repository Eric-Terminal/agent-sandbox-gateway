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

// RecordTokenUsage 原子累加单日（UTC YYYY-MM-DD）Token 消耗与调用次数，并同步刷新关联 ek_ Key 的历史总计。
func (s *SQLiteStore) RecordTokenUsage(
	ctx context.Context,
	usageDate string,
	userID, gatewayKeyID, channelID, promptTokens, completionTokens int64,
	requests int,
) error {
	dateStr := strings.TrimSpace(usageDate)
	if dateStr == "" {
		dateStr = time.Now().UTC().Format("2006-01-02")
	}
	if promptTokens < 0 {
		promptTokens = 0
	}
	if completionTokens < 0 {
		completionTokens = 0
	}
	if requests < 0 {
		requests = 0
	}
	nowNS := timeToUnixNano(time.Now().UTC())

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("开启用量记账事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if s.isMySQL() {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO daily_usage_stats (
				usage_date, user_id, gateway_key_id, channel_id,
				prompt_tokens, completion_tokens, request_count, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE
				prompt_tokens = prompt_tokens + VALUES(prompt_tokens),
				completion_tokens = completion_tokens + VALUES(completion_tokens),
				request_count = request_count + VALUES(request_count),
				updated_at = VALUES(updated_at)
		`, dateStr, userID, gatewayKeyID, channelID, promptTokens, completionTokens, requests, nowNS)
	} else {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO daily_usage_stats (
				usage_date, user_id, gateway_key_id, channel_id,
				prompt_tokens, completion_tokens, request_count, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(usage_date, user_id, gateway_key_id, channel_id) DO UPDATE SET
				prompt_tokens = daily_usage_stats.prompt_tokens + excluded.prompt_tokens,
				completion_tokens = daily_usage_stats.completion_tokens + excluded.completion_tokens,
				request_count = daily_usage_stats.request_count + excluded.request_count,
				updated_at = excluded.updated_at
		`, dateStr, userID, gatewayKeyID, channelID, promptTokens, completionTokens, requests, nowNS)
	}
	if err != nil {
		return fmt.Errorf("写入每日 Token 用量统计失败: %w", err)
	}

	if gatewayKeyID > 0 {
		if _, err := tx.ExecContext(ctx, `
			UPDATE gateway_keys
			SET total_prompt_tokens = total_prompt_tokens + ?,
				total_completion_tokens = total_completion_tokens + ?,
				total_requests = total_requests + ?
			WHERE id = ?
		`, promptTokens, completionTokens, requests, gatewayKeyID); err != nil {
			return fmt.Errorf("累加网关密钥历史总用量失败: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("提交用量记账事务失败: %w", err)
	}
	return nil
}

// GetKeyDailyUsage 查询指定网关 API Key 在给定 UTC 日期的总消耗 Token 数与请求次数，供鉴权阶段熔断校验。
func (s *SQLiteStore) GetKeyDailyUsage(ctx context.Context, usageDate string, gatewayKeyID int64) (int64, int, error) {
	if gatewayKeyID <= 0 {
		return 0, 0, nil
	}
	var totalTokens int64
	var reqCount int
	err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(prompt_tokens + completion_tokens), 0), COALESCE(SUM(request_count), 0)
		FROM daily_usage_stats
		WHERE usage_date = ? AND gateway_key_id = ?
	`, usageDate, gatewayKeyID).Scan(&totalTokens, &reqCount)
	if err != nil {
		return 0, 0, fmt.Errorf("查询密钥单日用量失败: %w", err)
	}
	return totalTokens, reqCount, nil
}

// GetUserSharedChannelDailyUsage 按 (usage_date, user_id, channel_id) 汇总用户在指定渠道上的当日总消耗，防止多开 Key 绕过公共共享渠道配额。
func (s *SQLiteStore) GetUserSharedChannelDailyUsage(ctx context.Context, usageDate string, userID, channelID int64) (int64, int, error) {
	var totalTokens int64
	var reqCount int
	err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(prompt_tokens + completion_tokens), 0), COALESCE(SUM(request_count), 0)
		FROM daily_usage_stats
		WHERE usage_date = ? AND user_id = ? AND channel_id = ?
	`, usageDate, userID, channelID).Scan(&totalTokens, &reqCount)
	if err != nil {
		return 0, 0, fmt.Errorf("查询用户共享渠道单日用量失败: %w", err)
	}
	return totalTokens, reqCount, nil
}

func (s *SQLiteStore) GetUserDailyUsage(ctx context.Context, usageDate string, userID int64) (model.DailyUsageSummary, error) {
	sum := model.DailyUsageSummary{Date: usageDate}
	err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(completion_tokens), 0), COALESCE(SUM(request_count), 0)
		FROM daily_usage_stats
		WHERE usage_date = ? AND user_id = ?
	`, usageDate, userID).Scan(&sum.PromptTokens, &sum.CompletionTokens, &sum.RequestCount)
	if err != nil {
		return sum, fmt.Errorf("查询用户单日总用量失败: %w", err)
	}
	sum.TotalTokens = sum.PromptTokens + sum.CompletionTokens
	return sum, nil
}

func (s *SQLiteStore) GetGlobalDailyUsage(ctx context.Context, usageDate string) (model.DailyUsageSummary, error) {
	sum := model.DailyUsageSummary{Date: usageDate}
	err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(completion_tokens), 0), COALESCE(SUM(request_count), 0)
		FROM daily_usage_stats
		WHERE usage_date = ?
	`, usageDate).Scan(&sum.PromptTokens, &sum.CompletionTokens, &sum.RequestCount)
	if err != nil {
		return sum, fmt.Errorf("查询全站单日总用量失败: %w", err)
	}
	sum.TotalTokens = sum.PromptTokens + sum.CompletionTokens
	return sum, nil
}

// CreateNotificationChannel 创建一条加密保存的主动消息推送渠道。
func (s *SQLiteStore) CreateNotificationChannel(ctx context.Context, nc *model.NotificationChannel) (*model.NotificationChannel, error) {
	now := time.Now().UTC()
	nowNS := timeToUnixNano(now)

	res, err := s.db.ExecContext(ctx, `
		INSERT INTO notification_channels (
			user_id, name, provider, encrypted_config_json, masked_target,
			enabled, on_success, on_failure, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		nc.UserID, nc.Name, string(nc.Provider), nc.EncryptedConfigJSON, nc.MaskedTarget,
		boolToInt(nc.Enabled), boolToInt(nc.OnSuccess), boolToInt(nc.OnFailure), nowNS, nowNS,
	)
	if err != nil {
		if isForeignKeyConstraintErr(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("创建消息推送渠道失败: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("获取消息推送渠道 ID 失败: %w", err)
	}
	out := *nc
	out.ID = id
	out.CreatedAt = now
	out.UpdatedAt = now
	return &out, nil
}

// UpdateNotificationChannel 更新指定用户的推送渠道；当 EncryptedConfigJSON 为空时保留原有加密凭据。
func (s *SQLiteStore) UpdateNotificationChannel(ctx context.Context, nc *model.NotificationChannel) error {
	nowNS := timeToUnixNano(time.Now().UTC())
	var (
		res sql.Result
		err error
	)
	if nc.EncryptedConfigJSON != "" {
		res, err = s.db.ExecContext(ctx, `
			UPDATE notification_channels
			SET name = ?, provider = ?, encrypted_config_json = ?, masked_target = ?,
				enabled = ?, on_success = ?, on_failure = ?, updated_at = ?
			WHERE id = ? AND user_id = ?
		`,
			nc.Name, string(nc.Provider), nc.EncryptedConfigJSON, nc.MaskedTarget,
			boolToInt(nc.Enabled), boolToInt(nc.OnSuccess), boolToInt(nc.OnFailure),
			nowNS, nc.ID, nc.UserID,
		)
	} else {
		res, err = s.db.ExecContext(ctx, `
			UPDATE notification_channels
			SET name = ?, enabled = ?, on_success = ?, on_failure = ?, updated_at = ?
			WHERE id = ? AND user_id = ?
		`,
			nc.Name, boolToInt(nc.Enabled), boolToInt(nc.OnSuccess), boolToInt(nc.OnFailure),
			nowNS, nc.ID, nc.UserID,
		)
	}
	if err != nil {
		return fmt.Errorf("更新消息推送渠道失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取消息推送渠道更新行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) GetNotificationChannel(ctx context.Context, userID, id int64) (*model.NotificationChannel, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, name, provider, encrypted_config_json, masked_target,
			enabled, on_success, on_failure, created_at, updated_at
		FROM notification_channels
		WHERE id = ? AND user_id = ?
	`, id, userID)
	nc, err := scanNotificationChannel(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("查询消息推送渠道失败: %w", err)
	}
	return nc, nil
}

func (s *SQLiteStore) ListNotificationChannels(ctx context.Context, userID int64) ([]model.NotificationChannel, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, name, provider, encrypted_config_json, masked_target,
			enabled, on_success, on_failure, created_at, updated_at
		FROM notification_channels
		WHERE user_id = ?
		ORDER BY id DESC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("查询消息推送渠道列表失败: %w", err)
	}
	defer rows.Close()

	list := make([]model.NotificationChannel, 0)
	for rows.Next() {
		nc, err := scanNotificationChannel(rows)
		if err != nil {
			return nil, fmt.Errorf("读取消息推送渠道记录失败: %w", err)
		}
		list = append(list, *nc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历消息推送渠道列表失败: %w", err)
	}
	return list, nil
}

func (s *SQLiteStore) DeleteNotificationChannel(ctx context.Context, userID, id int64) error {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM notification_channels WHERE id = ? AND user_id = ?
	`, id, userID)
	if err != nil {
		return fmt.Errorf("删除消息推送渠道失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取删除消息推送渠道行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func scanNotificationChannel(scanner rowScanner) (*model.NotificationChannel, error) {
	var (
		nc                               model.NotificationChannel
		provider                         string
		enabled, onSuccess, onFailure    int
		createdNS, updatedNS             int64
	)
	if err := scanner.Scan(
		&nc.ID, &nc.UserID, &nc.Name, &provider, &nc.EncryptedConfigJSON, &nc.MaskedTarget,
		&enabled, &onSuccess, &onFailure, &createdNS, &updatedNS,
	); err != nil {
		return nil, err
	}
	nc.Provider = model.NotificationProvider(provider)
	nc.Enabled = enabled != 0
	nc.OnSuccess = onSuccess != 0
	nc.OnFailure = onFailure != 0
	nc.CreatedAt = unixNanoToTime(createdNS)
	nc.UpdatedAt = unixNanoToTime(updatedNS)
	return &nc, nil
}
