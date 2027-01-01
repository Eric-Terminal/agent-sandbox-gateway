package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

func (s *SQLiteStore) UpsertSandbox(ctx context.Context, info *model.SandboxInfo) error {
	now := time.Now().UTC()
	createdAt := info.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	lastActiveAt := info.LastActiveAt
	if lastActiveAt.IsZero() {
		lastActiveAt = now
	}

	query := `
		INSERT INTO sandboxes (
			id, user_id, container_id, container_name, container_ip, state,
			workspace_dir, loop_image_path, archive_path, disk_quota_mb,
			last_active_at, created_at
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			user_id = excluded.user_id,
			container_id = excluded.container_id,
			container_name = excluded.container_name,
			container_ip = excluded.container_ip,
			state = excluded.state,
			workspace_dir = excluded.workspace_dir,
			loop_image_path = excluded.loop_image_path,
			archive_path = excluded.archive_path,
			disk_quota_mb = excluded.disk_quota_mb,
			last_active_at = excluded.last_active_at
	`
	if s.isMySQL() {
		query = `
			INSERT INTO sandboxes (
				id, user_id, container_id, container_name, container_ip, state,
				workspace_dir, loop_image_path, archive_path, disk_quota_mb,
				last_active_at, created_at
			)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE
				user_id = VALUES(user_id),
				container_id = VALUES(container_id),
				container_name = VALUES(container_name),
				container_ip = VALUES(container_ip),
				state = VALUES(state),
				workspace_dir = VALUES(workspace_dir),
				loop_image_path = VALUES(loop_image_path),
				archive_path = VALUES(archive_path),
				disk_quota_mb = VALUES(disk_quota_mb),
				last_active_at = VALUES(last_active_at)
		`
	}
	_, err := s.db.ExecContext(ctx, query,
		info.ID, info.UserID, info.ContainerID, info.ContainerName, info.ContainerIP, string(info.State),
		info.WorkspaceDir, info.LoopImagePath, info.ArchivePath, info.DiskQuotaMB,
		timeToUnixNano(lastActiveAt), timeToUnixNano(createdAt),
	)
	if err != nil {
		return fmt.Errorf("保存沙箱记录失败: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetSandbox(ctx context.Context, sandboxID string) (*model.SandboxInfo, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			id, user_id, container_id, container_name, container_ip, state,
			workspace_dir, loop_image_path, archive_path, disk_quota_mb,
			last_active_at, created_at
		FROM sandboxes
		WHERE id = ?
	`, sandboxID)
	info, err := scanSandbox(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("查询沙箱记录失败: %w", err)
	}
	return info, nil
}

func (s *SQLiteStore) ListSandboxesByUser(ctx context.Context, userID int64) ([]model.SandboxInfo, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			id, user_id, container_id, container_name, container_ip, state,
			workspace_dir, loop_image_path, archive_path, disk_quota_mb,
			last_active_at, created_at
		FROM sandboxes
		WHERE user_id = ?
		ORDER BY last_active_at DESC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("查询用户沙箱列表失败: %w", err)
	}
	defer rows.Close()
	return collectSandboxes(rows)
}

func (s *SQLiteStore) ListAllSandboxes(ctx context.Context) ([]model.SandboxInfo, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			id, user_id, container_id, container_name, container_ip, state,
			workspace_dir, loop_image_path, archive_path, disk_quota_mb,
			last_active_at, created_at
		FROM sandboxes
		ORDER BY last_active_at DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("查询全部沙箱列表失败: %w", err)
	}
	defer rows.Close()
	return collectSandboxes(rows)
}

func (s *SQLiteStore) DeleteSandboxRecord(ctx context.Context, sandboxID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sandboxes WHERE id = ?`, sandboxID)
	if err != nil {
		return fmt.Errorf("删除沙箱记录失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取沙箱删除行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) SaveTurnTrajectory(ctx context.Context, traj *model.TurnTrajectory) error {
	msgs := traj.ExpandedMessages
	if msgs == nil {
		msgs = []model.ChatMessage{}
	}
	payload, err := json.Marshal(msgs)
	if err != nil {
		return fmt.Errorf("序列化轨迹消息失败: %w", err)
	}

	createdAt := traj.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	query := `
		INSERT INTO turn_trajectories (anchor_hash, user_id, channel_id, sandbox_id, expanded_messages_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(user_id, anchor_hash) DO UPDATE SET
			channel_id = excluded.channel_id,
			sandbox_id = excluded.sandbox_id,
			expanded_messages_json = excluded.expanded_messages_json,
			created_at = excluded.created_at
	`
	if s.isMySQL() {
		query = `
			INSERT INTO turn_trajectories (anchor_hash, user_id, channel_id, sandbox_id, expanded_messages_json, created_at)
			VALUES (?, ?, ?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE
				channel_id = VALUES(channel_id),
				sandbox_id = VALUES(sandbox_id),
				expanded_messages_json = VALUES(expanded_messages_json),
				created_at = VALUES(created_at)
		`
	}
	_, err = s.db.ExecContext(ctx, query, traj.AnchorHash, traj.UserID, traj.ChannelID, traj.SandboxID, string(payload), timeToUnixNano(createdAt))
	if err != nil {
		return fmt.Errorf("保存多轮轨迹锚点失败: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetTurnTrajectoriesByHashes(
	ctx context.Context,
	userID int64,
	hashes []string,
) (map[string]model.TurnTrajectory, error) {
	result := make(map[string]model.TurnTrajectory)
	if len(hashes) == 0 {
		return result, nil
	}

	// 去重并过滤空哈希，避免无意义的重复 IN 占位符。
	unique := make([]string, 0, len(hashes))
	seen := make(map[string]struct{}, len(hashes))
	for _, h := range hashes {
		if h == "" {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		unique = append(unique, h)
	}
	if len(unique) == 0 {
		return result, nil
	}

	// 按 500 条分批查询，防止超长多轮对话触及 SQLite 绑定参数上限。
	const batchSize = 500
	for start := 0; start < len(unique); start += batchSize {
		end := start + batchSize
		if end > len(unique) {
			end = len(unique)
		}
		batch := unique[start:end]

		placeholders := strings.TrimRight(strings.Repeat("?,", len(batch)), ",")
		args := make([]any, 0, len(batch)+1)
		args = append(args, userID)
		for _, h := range batch {
			args = append(args, h)
		}

		query := fmt.Sprintf(`
			SELECT anchor_hash, user_id, channel_id, sandbox_id, expanded_messages_json, created_at
			FROM turn_trajectories
			WHERE user_id = ? AND anchor_hash IN (%s)
		`, placeholders)

		rows, err := s.db.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, fmt.Errorf("批量查询多轮轨迹锚点失败: %w", err)
		}

		for rows.Next() {
			var (
				traj       model.TurnTrajectory
				rawMsgs    string
				createdNS  int64
			)
			if err := rows.Scan(
				&traj.AnchorHash, &traj.UserID, &traj.ChannelID, &traj.SandboxID, &rawMsgs, &createdNS,
			); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("读取多轮轨迹记录失败: %w", err)
			}
			if err := json.Unmarshal([]byte(rawMsgs), &traj.ExpandedMessages); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("反序列化轨迹消息失败: %w", err)
			}
			traj.CreatedAt = unixNanoToTime(createdNS)
			result[traj.AnchorHash] = traj
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("遍历多轮轨迹结果失败: %w", err)
		}
		_ = rows.Close()
	}

	return result, nil
}

func (s *SQLiteStore) SaveResponseRecord(ctx context.Context, rec *model.ResponseRecord) error {
	history := rec.HistoryMessages
	if history == nil {
		history = []model.ChatMessage{}
	}
	historyJSON, err := json.Marshal(history)
	if err != nil {
		return fmt.Errorf("序列化 Responses 历史消息失败: %w", err)
	}

	createdAt := rec.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	respBytes := rec.ResponseJSON
	if respBytes == nil {
		respBytes = []byte("{}")
	}

	status := strings.TrimSpace(rec.Status)
	if status == "" {
		status = "completed"
	}

	query := `
		INSERT INTO response_records (
			response_id, previous_response_id, user_id, channel_id, sandbox_id,
			model, status, error_text, history_messages_json, response_json, created_at
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(response_id) DO UPDATE SET
			previous_response_id = excluded.previous_response_id,
			user_id = excluded.user_id,
			channel_id = excluded.channel_id,
			sandbox_id = excluded.sandbox_id,
			model = excluded.model,
			status = excluded.status,
			error_text = excluded.error_text,
			history_messages_json = excluded.history_messages_json,
			response_json = excluded.response_json,
			created_at = excluded.created_at
	`
	if s.isMySQL() {
		query = `
			INSERT INTO response_records (
				response_id, previous_response_id, user_id, channel_id, sandbox_id,
				model, status, error_text, history_messages_json, response_json, created_at
			)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE
				previous_response_id = VALUES(previous_response_id),
				user_id = VALUES(user_id),
				channel_id = VALUES(channel_id),
				sandbox_id = VALUES(sandbox_id),
				model = VALUES(model),
				status = VALUES(status),
				error_text = VALUES(error_text),
				history_messages_json = VALUES(history_messages_json),
				response_json = VALUES(response_json),
				created_at = VALUES(created_at)
		`
	}
	_, err = s.db.ExecContext(ctx, query,
		rec.ResponseID, rec.PreviousResponseID, rec.UserID, rec.ChannelID, rec.SandboxID,
		rec.Model, status, rec.ErrorText, string(historyJSON), respBytes, timeToUnixNano(createdAt),
	)
	if err != nil {
		return fmt.Errorf("保存 Responses 状态记录失败: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetResponseRecord(ctx context.Context, userID int64, responseID string) (*model.ResponseRecord, error) {
	var (
		rec         model.ResponseRecord
		historyJSON string
		createdNS   int64
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT
			response_id, previous_response_id, user_id, channel_id, sandbox_id,
			model, status, error_text, history_messages_json, response_json, created_at
		FROM response_records
		WHERE response_id = ? AND user_id = ?
	`, responseID, userID).Scan(
		&rec.ResponseID, &rec.PreviousResponseID, &rec.UserID, &rec.ChannelID, &rec.SandboxID,
		&rec.Model, &rec.Status, &rec.ErrorText, &historyJSON, &rec.ResponseJSON, &createdNS,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("查询 Responses 状态记录失败: %w", err)
	}
	if strings.TrimSpace(rec.Status) == "" {
		rec.Status = "completed"
	}
	if err := json.Unmarshal([]byte(historyJSON), &rec.HistoryMessages); err != nil {
		return nil, fmt.Errorf("反序列化 Responses 历史消息失败: %w", err)
	}
	rec.CreatedAt = unixNanoToTime(createdNS)
	return &rec, nil
}

// DeleteSandboxTrajectories 原子删除绑定指定沙箱的所有多轮轨迹锚点与 Responses 状态记录。
func (s *SQLiteStore) DeleteSandboxTrajectories(ctx context.Context, sandboxID string) error {
	if strings.TrimSpace(sandboxID) == "" {
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("开启清理沙箱轨迹事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM turn_trajectories WHERE sandbox_id = ?`, sandboxID); err != nil {
		return fmt.Errorf("删除沙箱多轮轨迹失败: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM response_records WHERE sandbox_id = ?`, sandboxID); err != nil {
		return fmt.Errorf("删除沙箱 Responses 记录失败: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("提交清理沙箱轨迹事务失败: %w", err)
	}
	return nil
}

// PruneExpiredData 定期清理已过期 Web 登录会话，并在 trajectoryCutoff 非零时清理陈旧轨迹与 Responses 记录。
func (s *SQLiteStore) PruneExpiredData(ctx context.Context, now, trajectoryCutoff time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("开启过期数据清理事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM web_sessions WHERE expires_at < ?`, timeToUnixNano(now)); err != nil {
		return fmt.Errorf("清理过期 Web 会话失败: %w", err)
	}

	if !trajectoryCutoff.IsZero() {
		cutoffNS := timeToUnixNano(trajectoryCutoff)
		if _, err := tx.ExecContext(ctx, `DELETE FROM turn_trajectories WHERE created_at < ?`, cutoffNS); err != nil {
			return fmt.Errorf("清理陈旧多轮轨迹失败: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM response_records WHERE created_at < ?`, cutoffNS); err != nil {
			return fmt.Errorf("清理陈旧 Responses 记录失败: %w", err)
		}
		// 跳过 running 中的异步会话，外键级联同步清理对应 agent_session_events。
		if _, err := tx.ExecContext(ctx, `DELETE FROM agent_sessions WHERE updated_at < ? AND status != ?`, cutoffNS, string(model.SessionRunning)); err != nil {
			return fmt.Errorf("清理陈旧异步会话失败: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("提交过期数据清理事务失败: %w", err)
	}
	return nil
}

func scanSandbox(scanner rowScanner) (*model.SandboxInfo, error) {
	var (
		info         model.SandboxInfo
		state        string
		lastActiveNS int64
		createdNS    int64
	)
	if err := scanner.Scan(
		&info.ID, &info.UserID, &info.ContainerID, &info.ContainerName, &info.ContainerIP, &state,
		&info.WorkspaceDir, &info.LoopImagePath, &info.ArchivePath, &info.DiskQuotaMB,
		&lastActiveNS, &createdNS,
	); err != nil {
		return nil, err
	}
	info.State = model.SandboxState(state)
	info.LastActiveAt = unixNanoToTime(lastActiveNS)
	info.CreatedAt = unixNanoToTime(createdNS)
	return &info, nil
}

func collectSandboxes(rows *sql.Rows) ([]model.SandboxInfo, error) {
	list := make([]model.SandboxInfo, 0)
	for rows.Next() {
		info, err := scanSandbox(rows)
		if err != nil {
			return nil, fmt.Errorf("读取沙箱记录失败: %w", err)
		}
		list = append(list, *info)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历沙箱列表失败: %w", err)
	}
	return list, nil
}
