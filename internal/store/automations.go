package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

const maxInvocationsPerAutomation = 50

func (s *SQLiteStore) CreateAutomation(ctx context.Context, auto *model.AgentAutomation) (*model.AgentAutomation, error) {
	now := time.Now().UTC()
	createdAt := auto.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	updatedAt := auto.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}

	var runAtNS, nextRunNS, lastRunNS any
	if auto.RunAt != nil {
		runAtNS = timeToUnixNano(*auto.RunAt)
	}
	if auto.NextRunAt != nil {
		nextRunNS = timeToUnixNano(*auto.NextRunAt)
	}
	if auto.LastRunAt != nil {
		lastRunNS = timeToUnixNano(*auto.LastRunAt)
	}
	byTool := 0
	if auto.CreatedByTool {
		byTool = 1
	}
	notifyPolicy := auto.NotifyPolicy
	if notifyPolicy == "" {
		notifyPolicy = "always"
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO agent_automations (
			id, user_id, channel_id, agent_id, model, name,
			schedule_type, cron_expression, timezone, run_at,
			target_type, target_session_id, sandbox_id, prompt,
			status, next_run_at, last_run_at, last_status, last_error,
			notify_policy, created_by_tool, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		auto.ID, auto.UserID, auto.ChannelID, auto.AgentID, auto.Model, auto.Name,
		string(auto.ScheduleType), auto.CronExpression, auto.Timezone, runAtNS,
		string(auto.TargetType), auto.TargetSessionID, auto.SandboxID, auto.Prompt,
		string(auto.Status), nextRunNS, lastRunNS, auto.LastStatus, auto.LastError,
		notifyPolicy, byTool, timeToUnixNano(createdAt), timeToUnixNano(updatedAt),
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, ErrAlreadyExists
		}
		if isForeignKeyConstraintErr(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("创建定时任务失败: %w", err)
	}

	return s.GetAutomation(ctx, auto.UserID, auto.ID)
}

func (s *SQLiteStore) UpdateAutomation(ctx context.Context, auto *model.AgentAutomation) (*model.AgentAutomation, error) {
	now := time.Now().UTC()
	var runAtNS, nextRunNS, lastRunNS any
	if auto.RunAt != nil {
		runAtNS = timeToUnixNano(*auto.RunAt)
	}
	if auto.NextRunAt != nil {
		nextRunNS = timeToUnixNano(*auto.NextRunAt)
	}
	if auto.LastRunAt != nil {
		lastRunNS = timeToUnixNano(*auto.LastRunAt)
	}

	notifyPolicy := auto.NotifyPolicy
	if notifyPolicy == "" {
		notifyPolicy = "always"
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE agent_automations
		SET channel_id = ?, agent_id = ?, model = ?, name = ?,
			schedule_type = ?, cron_expression = ?, timezone = ?, run_at = ?,
			target_type = ?, target_session_id = ?, sandbox_id = ?, prompt = ?,
			status = ?, next_run_at = ?, last_run_at = ?, last_status = ?, last_error = ?,
			notify_policy = ?, updated_at = ?
		WHERE id = ? AND user_id = ?
	`,
		auto.ChannelID, auto.AgentID, auto.Model, auto.Name,
		string(auto.ScheduleType), auto.CronExpression, auto.Timezone, runAtNS,
		string(auto.TargetType), auto.TargetSessionID, auto.SandboxID, auto.Prompt,
		string(auto.Status), nextRunNS, lastRunNS, auto.LastStatus, auto.LastError,
		notifyPolicy, timeToUnixNano(now), auto.ID, auto.UserID,
	)
	if err != nil {
		if isForeignKeyConstraintErr(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("更新定时任务失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("读取更新定时任务影响行数失败: %w", err)
	}
	if affected == 0 {
		return nil, ErrNotFound
	}
	return s.GetAutomation(ctx, auto.UserID, auto.ID)
}

const selectAutomationJoinSQL = `
	SELECT
		a.id, a.user_id, a.channel_id, COALESCE(c.name, ''),
		a.agent_id, COALESCE(ag.name, ''), a.model, a.name,
		a.schedule_type, a.cron_expression, a.timezone, a.run_at,
		a.target_type, a.target_session_id, a.sandbox_id, a.prompt,
		a.status, a.next_run_at, a.last_run_at, a.last_status, a.last_error,
		a.notify_policy, a.created_by_tool, a.created_at, a.updated_at
	FROM agent_automations a
	LEFT JOIN upstream_channels c ON c.id = a.channel_id AND (c.user_id = a.user_id OR c.is_shared = 1)
	LEFT JOIN agent_profiles ag ON ag.id = a.agent_id AND ag.user_id = a.user_id
`

func (s *SQLiteStore) GetAutomation(ctx context.Context, userID int64, automationID string) (*model.AgentAutomation, error) {
	row := s.db.QueryRowContext(ctx, selectAutomationJoinSQL+`
		WHERE a.user_id = ? AND a.id = ?
	`, userID, automationID)
	auto, err := scanAutomation(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("查询定时任务失败: %w", err)
	}
	return auto, nil
}

func (s *SQLiteStore) ListAutomations(ctx context.Context, userID int64) ([]model.AgentAutomation, error) {
	rows, err := s.db.QueryContext(ctx, selectAutomationJoinSQL+`
		WHERE a.user_id = ?
		ORDER BY a.created_at DESC, a.id ASC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("查询定时任务列表失败: %w", err)
	}
	defer rows.Close()

	list := make([]model.AgentAutomation, 0)
	for rows.Next() {
		item, err := scanAutomation(rows)
		if err != nil {
			return nil, fmt.Errorf("读取定时任务记录失败: %w", err)
		}
		list = append(list, *item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历定时任务列表失败: %w", err)
	}
	return list, nil
}

func (s *SQLiteStore) DeleteAutomation(ctx context.Context, userID int64, automationID string) error {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM agent_automations WHERE id = ? AND user_id = ?
	`, automationID, userID)
	if err != nil {
		return fmt.Errorf("删除定时任务失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取删除定时任务影响行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) ListDueAutomations(ctx context.Context, now time.Time, limit int) ([]model.AgentAutomation, error) {
	if limit <= 0 {
		limit = 32
	}
	nowNS := timeToUnixNano(now)

	// 先自动暂停属于非激活（已禁用）账号的到期任务，确保禁用账号后无人值守定时任务立即停火。
	_, _ = s.db.ExecContext(ctx, `
		UPDATE agent_automations
		SET status = 'paused', next_run_at = NULL, last_error = '所属账号已被禁用，自动暂停', updated_at = ?
		WHERE status = 'active' AND user_id IN (SELECT id FROM users WHERE status != 'active')
	`, nowNS)

	rows, err := s.db.QueryContext(ctx, selectAutomationJoinSQL+`
		INNER JOIN users u ON u.id = a.user_id AND u.status = 'active'
		WHERE a.status = 'active' AND a.next_run_at IS NOT NULL AND a.next_run_at <= ?
		ORDER BY a.next_run_at ASC
		LIMIT ?
	`, nowNS, limit)
	if err != nil {
		return nil, fmt.Errorf("查询到期定时任务失败: %w", err)
	}
	defer rows.Close()

	due := make([]model.AgentAutomation, 0)
	for rows.Next() {
		item, err := scanAutomation(rows)
		if err != nil {
			return nil, fmt.Errorf("解析到期定时任务失败: %w", err)
		}
		due = append(due, *item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历到期定时任务失败: %w", err)
	}
	return due, nil
}

func (s *SQLiteStore) CreateAutomationInvocation(ctx context.Context, inv *model.AutomationInvocation) (*model.AutomationInvocation, error) {
	started := inv.StartedAt
	if started.IsZero() {
		started = time.Now().UTC()
	}
	var finishedNS any
	if inv.FinishedAt != nil {
		finishedNS = timeToUnixNano(*inv.FinishedAt)
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO automation_invocations (
			id, automation_id, user_id, trigger_source,
			session_id, turn_id, sandbox_id, status,
			output_preview, error_text, started_at, finished_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		inv.ID, inv.AutomationID, inv.UserID, inv.TriggerSource,
		inv.SessionID, inv.TurnID, inv.SandboxID, inv.Status,
		inv.OutputPreview, inv.ErrorText, timeToUnixNano(started), finishedNS,
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, ErrAlreadyExists
		}
		if isForeignKeyConstraintErr(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("创建定时任务执行记录失败: %w", err)
	}

	// 单任务仅保留最近 maxInvocationsPerAutomation 条执行历史，避免长期周期运行无限膨胀；
	// 使用派生表包装子查询以同时兼容 SQLite 与 MySQL/MariaDB（规避 Error 1093 及 IN+LIMIT 限制）。
	_, _ = s.db.ExecContext(ctx, `
		DELETE FROM automation_invocations
		WHERE automation_id = ? AND id NOT IN (
			SELECT keep_id FROM (
				SELECT id AS keep_id FROM automation_invocations
				WHERE automation_id = ?
				ORDER BY started_at DESC, id DESC
				LIMIT ?
			) AS keep_rows
		)
	`, inv.AutomationID, inv.AutomationID, maxInvocationsPerAutomation)

	cp := *inv
	cp.StartedAt = started.UTC()
	if inv.FinishedAt != nil {
		ft := inv.FinishedAt.UTC()
		cp.FinishedAt = &ft
	}
	return &cp, nil
}

func (s *SQLiteStore) UpdateAutomationInvocation(ctx context.Context, inv *model.AutomationInvocation) error {
	var finishedNS any
	if inv.FinishedAt != nil {
		finishedNS = timeToUnixNano(*inv.FinishedAt)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE automation_invocations
		SET session_id = ?, turn_id = ?, sandbox_id = ?, status = ?,
			output_preview = ?, error_text = ?, finished_at = ?
		WHERE id = ? AND user_id = ?
	`,
		inv.SessionID, inv.TurnID, inv.SandboxID, inv.Status,
		inv.OutputPreview, inv.ErrorText, finishedNS,
		inv.ID, inv.UserID,
	)
	if err != nil {
		return fmt.Errorf("更新定时任务执行记录失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取更新执行记录影响行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) ListAutomationInvocations(ctx context.Context, userID int64, automationID string, limit int) ([]model.AutomationInvocation, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	// 先校验任务归属，确保跨租户隔离。
	if _, err := s.GetAutomation(ctx, userID, automationID); err != nil {
		return nil, err
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT
			id, automation_id, user_id, trigger_source,
			session_id, turn_id, sandbox_id, status,
			output_preview, error_text, started_at, finished_at
		FROM automation_invocations
		WHERE user_id = ? AND automation_id = ?
		ORDER BY started_at DESC, id DESC
		LIMIT ?
	`, userID, automationID, limit)
	if err != nil {
		return nil, fmt.Errorf("查询定时任务执行记录失败: %w", err)
	}
	defer rows.Close()

	list := make([]model.AutomationInvocation, 0)
	for rows.Next() {
		var (
			item       model.AutomationInvocation
			startedNS  int64
			finishedNS sql.NullInt64
		)
		if err := rows.Scan(
			&item.ID, &item.AutomationID, &item.UserID, &item.TriggerSource,
			&item.SessionID, &item.TurnID, &item.SandboxID, &item.Status,
			&item.OutputPreview, &item.ErrorText, &startedNS, &finishedNS,
		); err != nil {
			return nil, fmt.Errorf("读取定时任务执行记录失败: %w", err)
		}
		item.StartedAt = unixNanoToTime(startedNS)
		if finishedNS.Valid {
			t := unixNanoToTime(finishedNS.Int64)
			item.FinishedAt = &t
		}
		list = append(list, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历定时任务执行记录失败: %w", err)
	}
	return list, nil
}

func scanAutomation(scanner rowScanner) (*model.AgentAutomation, error) {
	var (
		a                         model.AgentAutomation
		schedType, targetType, st string
		runAtNS, nextNS, lastNS   sql.NullInt64
		byTool                    int
		createdNS, updatedNS      int64
	)
	if err := scanner.Scan(
		&a.ID, &a.UserID, &a.ChannelID, &a.ChannelName,
		&a.AgentID, &a.AgentName, &a.Model, &a.Name,
		&schedType, &a.CronExpression, &a.Timezone, &runAtNS,
		&targetType, &a.TargetSessionID, &a.SandboxID, &a.Prompt,
		&st, &nextNS, &lastNS, &a.LastStatus, &a.LastError,
		&a.NotifyPolicy, &byTool, &createdNS, &updatedNS,
	); err != nil {
		return nil, err
	}
	if a.NotifyPolicy == "" {
		a.NotifyPolicy = "always"
	}
	a.ScheduleType = model.AutomationScheduleType(schedType)
	a.TargetType = model.AutomationTargetType(targetType)
	a.Status = model.AutomationStatus(st)
	if runAtNS.Valid {
		t := unixNanoToTime(runAtNS.Int64)
		a.RunAt = &t
	}
	if nextNS.Valid {
		t := unixNanoToTime(nextNS.Int64)
		a.NextRunAt = &t
	}
	if lastNS.Valid {
		t := unixNanoToTime(lastNS.Int64)
		a.LastRunAt = &t
	}
	a.CreatedByTool = byTool != 0
	a.CreatedAt = unixNanoToTime(createdNS)
	a.UpdatedAt = unixNanoToTime(updatedNS)
	return &a, nil
}
