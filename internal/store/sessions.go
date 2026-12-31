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

const defaultSessionEventsLimit = 500

// CreateAgentSession 创建持久化的有状态异步会话。
func (s *SQLiteStore) CreateAgentSession(ctx context.Context, sess *model.AgentSession) (*model.AgentSession, error) {
	if sess == nil {
		return nil, errors.New("会话参数不能为空")
	}

	msgs := sess.Messages
	if msgs == nil {
		msgs = []model.ChatMessage{}
	}
	msgsJSON, err := json.Marshal(msgs)
	if err != nil {
		return nil, fmt.Errorf("序列化会话消息失败: %w", err)
	}

	status := sess.Status
	if strings.TrimSpace(string(status)) == "" {
		status = model.SessionIdle
	}

	now := time.Now().UTC()
	createdAt := sess.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	updatedAt := sess.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO agent_sessions (
			id, user_id, channel_id, agent_id, sandbox_id, model, instructions,
			title, status, messages_json, last_seq, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		sess.ID, sess.UserID, sess.ChannelID, sess.AgentID, sess.SandboxID,
		sess.Model, sess.Instructions, sess.Title, string(status),
		string(msgsJSON), sess.LastSeq, timeToUnixNano(createdAt), timeToUnixNano(updatedAt),
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, ErrAlreadyExists
		}
		if isForeignKeyConstraintErr(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("创建异步会话失败: %w", err)
	}

	out := *sess
	out.Status = status
	out.Messages = append([]model.ChatMessage(nil), msgs...)
	if out.Messages == nil {
		out.Messages = []model.ChatMessage{}
	}
	out.CreatedAt = createdAt.UTC()
	out.UpdatedAt = updatedAt.UTC()
	return &out, nil
}

// GetAgentSession 按用户隔离校验并查询单个异步会话。
func (s *SQLiteStore) GetAgentSession(ctx context.Context, userID int64, sessionID string) (*model.AgentSession, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			id, user_id, channel_id, agent_id, sandbox_id, model, instructions,
			title, status, messages_json, last_seq, created_at, updated_at
		FROM agent_sessions
		WHERE id = ? AND user_id = ?
	`, sessionID, userID)
	sess, err := scanAgentSession(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("查询异步会话失败: %w", err)
	}
	return sess, nil
}

// ListAgentSessions 按最近更新时间倒序返回指定用户的异步会话列表。
func (s *SQLiteStore) ListAgentSessions(ctx context.Context, userID int64) ([]model.AgentSession, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			id, user_id, channel_id, agent_id, sandbox_id, model, instructions,
			title, status, messages_json, last_seq, created_at, updated_at
		FROM agent_sessions
		WHERE user_id = ?
		ORDER BY updated_at DESC, id DESC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("查询异步会话列表失败: %w", err)
	}
	defer rows.Close()

	sessions := make([]model.AgentSession, 0)
	for rows.Next() {
		sess, err := scanAgentSession(rows)
		if err != nil {
			return nil, fmt.Errorf("读取异步会话记录失败: %w", err)
		}
		sessions = append(sessions, *sess)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历异步会话列表失败: %w", err)
	}
	return sessions, nil
}

// UpdateAgentSession 校验会话归属后更新会话状态与消息；保留数据库内原子递增的 last_seq 避免并发覆盖。
func (s *SQLiteStore) UpdateAgentSession(ctx context.Context, sess *model.AgentSession) error {
	if sess == nil {
		return errors.New("会话参数不能为空")
	}

	msgs := sess.Messages
	if msgs == nil {
		msgs = []model.ChatMessage{}
	}
	msgsJSON, err := json.Marshal(msgs)
	if err != nil {
		return fmt.Errorf("序列化会话消息失败: %w", err)
	}

	status := sess.Status
	if strings.TrimSpace(string(status)) == "" {
		status = model.SessionIdle
	}

	updatedAt := sess.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}

	res, err := s.db.ExecContext(ctx, `
		UPDATE agent_sessions
		SET channel_id = ?, agent_id = ?, sandbox_id = ?, model = ?, instructions = ?,
			title = ?, status = ?, messages_json = ?, updated_at = ?
		WHERE id = ? AND user_id = ?
	`,
		sess.ChannelID, sess.AgentID, sess.SandboxID, sess.Model, sess.Instructions,
		sess.Title, string(status), string(msgsJSON), timeToUnixNano(updatedAt),
		sess.ID, sess.UserID,
	)
	if err != nil {
		return fmt.Errorf("更新异步会话失败: %w", err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取异步会话更新行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteAgentSession 校验归属后删除异步会话（通过外键级联清理关联事件）。
func (s *SQLiteStore) DeleteAgentSession(ctx context.Context, userID int64, sessionID string) error {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM agent_sessions
		WHERE id = ? AND user_id = ?
	`, sessionID, userID)
	if err != nil {
		return fmt.Errorf("删除异步会话失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取异步会话删除行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// AppendAgentSessionEvent 在单事务内原子递增会话 last_seq 并落盘事件，保证同会话事件序号严格单调递增。
func (s *SQLiteStore) AppendAgentSessionEvent(
	ctx context.Context,
	sessionID, turnID, eventType string,
	payload []byte,
) (*model.AgentSessionEvent, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("开启追加会话事件事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	nowNS := timeToUnixNano(now)

	res, err := tx.ExecContext(ctx, `
		UPDATE agent_sessions
		SET last_seq = last_seq + 1, updated_at = ?
		WHERE id = ?
	`, nowNS, sessionID)
	if err != nil {
		return nil, fmt.Errorf("递增会话事件序号失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("读取会话事件序号更新行数失败: %w", err)
	}
	if affected == 0 {
		return nil, ErrNotFound
	}

	var seq int64
	if err := tx.QueryRowContext(ctx, `
		SELECT last_seq FROM agent_sessions WHERE id = ?
	`, sessionID).Scan(&seq); err != nil {
		return nil, fmt.Errorf("读取会话最新事件序号失败: %w", err)
	}

	payloadCopy := append([]byte(nil), payload...)
	if len(payloadCopy) == 0 {
		payloadCopy = []byte("{}")
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO agent_session_events (session_id, seq, turn_id, event_type, payload_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, sessionID, seq, turnID, eventType, string(payloadCopy), nowNS); err != nil {
		return nil, fmt.Errorf("写入会话事件记录失败: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("提交追加会话事件事务失败: %w", err)
	}

	return &model.AgentSessionEvent{
		SessionID: sessionID,
		Seq:       seq,
		TurnID:    turnID,
		Type:      eventType,
		Payload:   json.RawMessage(payloadCopy),
		CreatedAt: now,
	}, nil
}

// ListAgentSessionEventsAfter 按 seq 升序游标分页查询指定会话在 afterSeq 之后的事件流。
func (s *SQLiteStore) ListAgentSessionEventsAfter(
	ctx context.Context,
	sessionID string,
	afterSeq int64,
	limit int,
) ([]model.AgentSessionEvent, error) {
	if limit <= 0 {
		limit = defaultSessionEventsLimit
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT session_id, seq, turn_id, event_type, payload_json, created_at
		FROM agent_session_events
		WHERE session_id = ? AND seq > ?
		ORDER BY seq ASC
		LIMIT ?
	`, sessionID, afterSeq, limit)
	if err != nil {
		return nil, fmt.Errorf("查询会话事件流失败: %w", err)
	}
	defer rows.Close()

	events := make([]model.AgentSessionEvent, 0)
	for rows.Next() {
		var (
			ev          model.AgentSessionEvent
			payloadJSON string
			createdNS   int64
		)
		if err := rows.Scan(
			&ev.SessionID, &ev.Seq, &ev.TurnID, &ev.Type, &payloadJSON, &createdNS,
		); err != nil {
			return nil, fmt.Errorf("读取会话事件记录失败: %w", err)
		}
		ev.Payload = json.RawMessage(payloadJSON)
		ev.CreatedAt = unixNanoToTime(createdNS)
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历会话事件流失败: %w", err)
	}
	return events, nil
}

func scanAgentSession(scanner rowScanner) (*model.AgentSession, error) {
	var (
		sess      model.AgentSession
		status    string
		msgsJSON  string
		createdNS int64
		updatedNS int64
	)
	if err := scanner.Scan(
		&sess.ID, &sess.UserID, &sess.ChannelID, &sess.AgentID, &sess.SandboxID,
		&sess.Model, &sess.Instructions, &sess.Title, &status, &msgsJSON,
		&sess.LastSeq, &createdNS, &updatedNS,
	); err != nil {
		return nil, err
	}
	sess.Status = model.AgentSessionStatus(status)
	if err := json.Unmarshal([]byte(msgsJSON), &sess.Messages); err != nil {
		return nil, fmt.Errorf("反序列化会话消息失败: %w", err)
	}
	if sess.Messages == nil {
		sess.Messages = []model.ChatMessage{}
	}
	sess.CreatedAt = unixNanoToTime(createdNS)
	sess.UpdatedAt = unixNanoToTime(updatedNS)
	return &sess, nil
}
