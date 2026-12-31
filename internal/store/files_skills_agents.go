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

// CreateUserFile 持久化用户上传文件的元数据。
func (s *SQLiteStore) CreateUserFile(ctx context.Context, f *model.UserFile) (*model.UserFile, error) {
	if f == nil {
		return nil, errors.New("文件元数据不能为空")
	}

	createdAt := f.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO user_files (id, user_id, filename, purpose, bytes, storage_path, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, f.ID, f.UserID, f.Filename, f.Purpose, f.Bytes, f.StoragePath, timeToUnixNano(createdAt))
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, ErrAlreadyExists
		}
		if isForeignKeyConstraintErr(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("创建用户文件记录失败: %w", err)
	}

	out := *f
	out.CreatedAt = createdAt.UTC()
	return &out, nil
}

// GetUserFile 按用户隔离校验并查询单个上传文件记录。
func (s *SQLiteStore) GetUserFile(ctx context.Context, userID int64, fileID string) (*model.UserFile, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, filename, purpose, bytes, storage_path, created_at
		FROM user_files
		WHERE id = ? AND user_id = ?
	`, fileID, userID)
	f, err := scanUserFile(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("查询用户文件记录失败: %w", err)
	}
	return f, nil
}

// ListUserFiles 按创建时间倒序返回指定用户的上传文件列表。
func (s *SQLiteStore) ListUserFiles(ctx context.Context, userID int64) ([]model.UserFile, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, filename, purpose, bytes, storage_path, created_at
		FROM user_files
		WHERE user_id = ?
		ORDER BY created_at DESC, id DESC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("查询用户文件列表失败: %w", err)
	}
	defer rows.Close()

	files := make([]model.UserFile, 0)
	for rows.Next() {
		f, err := scanUserFile(rows)
		if err != nil {
			return nil, fmt.Errorf("读取用户文件记录失败: %w", err)
		}
		files = append(files, *f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历用户文件列表失败: %w", err)
	}
	return files, nil
}

// DeleteUserFile 在单事务内校验归属、删除文件元数据并返回原记录（供调用方继续清理磁盘文件）。
func (s *SQLiteStore) DeleteUserFile(ctx context.Context, userID int64, fileID string) (*model.UserFile, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("开启删除用户文件事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	row := tx.QueryRowContext(ctx, `
		SELECT id, user_id, filename, purpose, bytes, storage_path, created_at
		FROM user_files
		WHERE id = ? AND user_id = ?
	`, fileID, userID)
	f, err := scanUserFile(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("查询待删除用户文件失败: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `
		DELETE FROM user_files
		WHERE id = ? AND user_id = ?
	`, fileID, userID); err != nil {
		return nil, fmt.Errorf("删除用户文件记录失败: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("提交删除用户文件事务失败: %w", err)
	}
	return f, nil
}

// CreateSkill 创建模块化技能包；同一用户下名称重复返回 ErrAlreadyExists。
func (s *SQLiteStore) CreateSkill(ctx context.Context, sk *model.Skill) (*model.Skill, error) {
	if sk == nil {
		return nil, errors.New("技能包参数不能为空")
	}

	now := time.Now().UTC()
	createdAt := sk.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	updatedAt := sk.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO skills (id, user_id, name, description, content, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, sk.ID, sk.UserID, sk.Name, sk.Description, sk.Content, boolToInt(sk.Enabled), timeToUnixNano(createdAt), timeToUnixNano(updatedAt))
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, ErrAlreadyExists
		}
		if isForeignKeyConstraintErr(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("创建技能包失败: %w", err)
	}

	out := *sk
	out.CreatedAt = createdAt.UTC()
	out.UpdatedAt = updatedAt.UTC()
	return &out, nil
}

// UpdateSkill 校验技能包归属后更新字段；不存在返回 ErrNotFound，同名冲突返回 ErrAlreadyExists。
func (s *SQLiteStore) UpdateSkill(ctx context.Context, sk *model.Skill) (*model.Skill, error) {
	if sk == nil {
		return nil, errors.New("技能包参数不能为空")
	}

	nowNS := timeToUnixNano(time.Now().UTC())
	res, err := s.db.ExecContext(ctx, `
		UPDATE skills
		SET name = ?, description = ?, content = ?, enabled = ?, updated_at = ?
		WHERE id = ? AND user_id = ?
	`, sk.Name, sk.Description, sk.Content, boolToInt(sk.Enabled), nowNS, sk.ID, sk.UserID)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, ErrAlreadyExists
		}
		return nil, fmt.Errorf("更新技能包失败: %w", err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("读取技能包更新行数失败: %w", err)
	}
	if affected == 0 {
		return nil, ErrNotFound
	}
	return s.GetSkill(ctx, sk.UserID, sk.ID)
}

// GetSkill 按用户隔离校验并查询单个技能包。
func (s *SQLiteStore) GetSkill(ctx context.Context, userID int64, skillID string) (*model.Skill, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, name, description, content, enabled, created_at, updated_at
		FROM skills
		WHERE id = ? AND user_id = ?
	`, skillID, userID)
	sk, err := scanSkill(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("查询技能包失败: %w", err)
	}
	return sk, nil
}

// ListSkills 按名称字典序返回指定用户的技能包列表。
func (s *SQLiteStore) ListSkills(ctx context.Context, userID int64) ([]model.Skill, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, name, description, content, enabled, created_at, updated_at
		FROM skills
		WHERE user_id = ?
		ORDER BY name ASC, id ASC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("查询技能包列表失败: %w", err)
	}
	defer rows.Close()

	skills := make([]model.Skill, 0)
	for rows.Next() {
		sk, err := scanSkill(rows)
		if err != nil {
			return nil, fmt.Errorf("读取技能包记录失败: %w", err)
		}
		skills = append(skills, *sk)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历技能包列表失败: %w", err)
	}
	return skills, nil
}

// DeleteSkill 校验归属后删除技能包。
func (s *SQLiteStore) DeleteSkill(ctx context.Context, userID int64, skillID string) error {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM skills
		WHERE id = ? AND user_id = ?
	`, skillID, userID)
	if err != nil {
		return fmt.Errorf("删除技能包失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取技能包删除行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// CreateAgentProfile 创建 Agent 预设蓝图。
func (s *SQLiteStore) CreateAgentProfile(ctx context.Context, ag *model.AgentProfile) (*model.AgentProfile, error) {
	if ag == nil {
		return nil, errors.New("Agent 蓝图参数不能为空")
	}

	skillIDs := normalizeStringSlice(ag.SkillIDs)
	skillIDsJSON, err := json.Marshal(skillIDs)
	if err != nil {
		return nil, fmt.Errorf("序列化 Agent 关联技能 ID 失败: %w", err)
	}
	envKeys := normalizeStringSlice(ag.EnvKeys)
	envKeysJSON, err := json.Marshal(envKeys)
	if err != nil {
		return nil, fmt.Errorf("序列化 Agent 环境变量键名失败: %w", err)
	}

	now := time.Now().UTC()
	createdAt := ag.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	updatedAt := ag.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO agent_profiles (
			id, user_id, name, description, model, instructions,
			skill_ids_json, encrypted_env_json, env_keys_json, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		ag.ID, ag.UserID, ag.Name, ag.Description, ag.Model, ag.Instructions,
		string(skillIDsJSON), ag.EncryptedEnvJSON, string(envKeysJSON),
		timeToUnixNano(createdAt), timeToUnixNano(updatedAt),
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, ErrAlreadyExists
		}
		if isForeignKeyConstraintErr(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("创建 Agent 蓝图失败: %w", err)
	}

	out := *ag
	out.SkillIDs = skillIDs
	out.EnvKeys = envKeys
	out.CreatedAt = createdAt.UTC()
	out.UpdatedAt = updatedAt.UTC()
	return &out, nil
}

// UpdateAgentProfile 校验归属后更新 Agent 预设蓝图；不存在返回 ErrNotFound。
func (s *SQLiteStore) UpdateAgentProfile(ctx context.Context, ag *model.AgentProfile) (*model.AgentProfile, error) {
	if ag == nil {
		return nil, errors.New("Agent 蓝图参数不能为空")
	}

	skillIDsJSON, err := json.Marshal(normalizeStringSlice(ag.SkillIDs))
	if err != nil {
		return nil, fmt.Errorf("序列化 Agent 关联技能 ID 失败: %w", err)
	}
	envKeysJSON, err := json.Marshal(normalizeStringSlice(ag.EnvKeys))
	if err != nil {
		return nil, fmt.Errorf("序列化 Agent 环境变量键名失败: %w", err)
	}

	nowNS := timeToUnixNano(time.Now().UTC())
	res, err := s.db.ExecContext(ctx, `
		UPDATE agent_profiles
		SET name = ?, description = ?, model = ?, instructions = ?,
			skill_ids_json = ?, encrypted_env_json = ?, env_keys_json = ?, updated_at = ?
		WHERE id = ? AND user_id = ?
	`,
		ag.Name, ag.Description, ag.Model, ag.Instructions,
		string(skillIDsJSON), ag.EncryptedEnvJSON, string(envKeysJSON), nowNS,
		ag.ID, ag.UserID,
	)
	if err != nil {
		return nil, fmt.Errorf("更新 Agent 蓝图失败: %w", err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("读取 Agent 蓝图更新行数失败: %w", err)
	}
	if affected == 0 {
		return nil, ErrNotFound
	}
	return s.GetAgentProfile(ctx, ag.UserID, ag.ID)
}

// GetAgentProfile 按用户隔离校验并查询单个 Agent 蓝图。
func (s *SQLiteStore) GetAgentProfile(ctx context.Context, userID int64, agentID string) (*model.AgentProfile, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			id, user_id, name, description, model, instructions,
			skill_ids_json, encrypted_env_json, env_keys_json, created_at, updated_at
		FROM agent_profiles
		WHERE id = ? AND user_id = ?
	`, agentID, userID)
	ag, err := scanAgentProfile(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("查询 Agent 蓝图失败: %w", err)
	}
	return ag, nil
}

// ListAgentProfiles 按创建时间倒序返回指定用户的 Agent 蓝图列表。
func (s *SQLiteStore) ListAgentProfiles(ctx context.Context, userID int64) ([]model.AgentProfile, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			id, user_id, name, description, model, instructions,
			skill_ids_json, encrypted_env_json, env_keys_json, created_at, updated_at
		FROM agent_profiles
		WHERE user_id = ?
		ORDER BY created_at DESC, id DESC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("查询 Agent 蓝图列表失败: %w", err)
	}
	defer rows.Close()

	list := make([]model.AgentProfile, 0)
	for rows.Next() {
		ag, err := scanAgentProfile(rows)
		if err != nil {
			return nil, fmt.Errorf("读取 Agent 蓝图记录失败: %w", err)
		}
		list = append(list, *ag)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历 Agent 蓝图列表失败: %w", err)
	}
	return list, nil
}

// DeleteAgentProfile 在单事务内删除 Agent 蓝图，并自动解除关联网关 Key 的默认 Agent 绑定。
func (s *SQLiteStore) DeleteAgentProfile(ctx context.Context, userID int64, agentID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("开启删除 Agent 蓝图事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		DELETE FROM agent_profiles
		WHERE id = ? AND user_id = ?
	`, agentID, userID)
	if err != nil {
		return fmt.Errorf("删除 Agent 蓝图失败: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("读取 Agent 蓝图删除行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE gateway_keys
		SET agent_id = ''
		WHERE user_id = ? AND agent_id = ?
	`, userID, agentID); err != nil {
		return fmt.Errorf("解除网关密钥 Agent 绑定失败: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("提交删除 Agent 蓝图事务失败: %w", err)
	}
	return nil
}

func scanUserFile(scanner rowScanner) (*model.UserFile, error) {
	var (
		f         model.UserFile
		createdNS int64
	)
	if err := scanner.Scan(
		&f.ID, &f.UserID, &f.Filename, &f.Purpose, &f.Bytes, &f.StoragePath, &createdNS,
	); err != nil {
		return nil, err
	}
	f.CreatedAt = unixNanoToTime(createdNS)
	return &f, nil
}

func scanSkill(scanner rowScanner) (*model.Skill, error) {
	var (
		sk        model.Skill
		enabled   int
		createdNS int64
		updatedNS int64
	)
	if err := scanner.Scan(
		&sk.ID, &sk.UserID, &sk.Name, &sk.Description, &sk.Content, &enabled, &createdNS, &updatedNS,
	); err != nil {
		return nil, err
	}
	sk.Enabled = enabled != 0
	sk.CreatedAt = unixNanoToTime(createdNS)
	sk.UpdatedAt = unixNanoToTime(updatedNS)
	return &sk, nil
}

func scanAgentProfile(scanner rowScanner) (*model.AgentProfile, error) {
	var (
		ag           model.AgentProfile
		skillIDsJSON string
		envKeysJSON  string
		createdNS    int64
		updatedNS    int64
	)
	if err := scanner.Scan(
		&ag.ID, &ag.UserID, &ag.Name, &ag.Description, &ag.Model, &ag.Instructions,
		&skillIDsJSON, &ag.EncryptedEnvJSON, &envKeysJSON, &createdNS, &updatedNS,
	); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(skillIDsJSON), &ag.SkillIDs); err != nil {
		return nil, fmt.Errorf("反序列化 Agent 关联技能 ID 失败: %w", err)
	}
	if ag.SkillIDs == nil {
		ag.SkillIDs = []string{}
	}
	if err := json.Unmarshal([]byte(envKeysJSON), &ag.EnvKeys); err != nil {
		return nil, fmt.Errorf("反序列化 Agent 环境变量键名失败: %w", err)
	}
	if ag.EnvKeys == nil {
		ag.EnvKeys = []string{}
	}
	ag.CreatedAt = unixNanoToTime(createdNS)
	ag.UpdatedAt = unixNanoToTime(updatedNS)
	return &ag, nil
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func normalizeStringSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}
