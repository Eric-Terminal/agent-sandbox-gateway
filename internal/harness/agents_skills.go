package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/envutil"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

const skillsCatalogPromptMarker = "[可用技能包 (Skills)]"

// resolvedAgentContext 保存解析后的 Agent 蓝图、有效模型、指令、解密环境变量与激活技能包。
type resolvedAgentContext struct {
	Agent          *model.AgentProfile
	EffectiveModel string
	Instructions   string
	AgentEnv       map[string]string
	Skills         []model.Skill
}

// validateSkillName 校验技能包名称适合作为 /workspace/.agents/skills/<name>/SKILL.md 目录名。
func validateSkillName(name string) (string, error) {
	clean := strings.TrimSpace(name)
	if clean == "" {
		return "", errors.New("技能包名称 name 不能为空")
	}
	if len(clean) > 64 {
		return "", errors.New("技能包名称长度不能超过 64 个字符")
	}
	if clean == "." || clean == ".." || strings.Contains(clean, "..") {
		return "", errors.New("技能包名称不能包含目录穿越字符")
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.'
		if !ok {
			return "", fmt.Errorf("技能包名称 %q 仅允许包含字母、数字、连字符、下划线与点号", clean)
		}
	}
	return clean, nil
}

// handleSkillsList 实现 GET /v1/skills。
func (s *Server) handleSkillsList(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	skills, err := s.repo.ListSkills(r.Context(), auth.User.ID)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "list_skills_failed", "查询技能包列表失败: "+err.Error())
		return
	}
	if skills == nil {
		skills = []model.Skill{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"object": "list",
		"data":   skills,
	})
}

// handleSkillsCreate 实现 POST /v1/skills。
func (s *Server) handleSkillsCreate(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Content     string `json:"content"`
		Enabled     *bool  `json:"enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_json", "请求体 JSON 格式错误: "+err.Error())
		return
	}
	cleanName, err := validateSkillName(req.Name)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_skill_name", err.Error())
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "missing_content", "技能包内容 content 不能为空")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	now := time.Now()
	created, err := s.repo.CreateSkill(r.Context(), &model.Skill{
		ID:          "skl_" + randomHex(8),
		UserID:      auth.User.ID,
		Name:        cleanName,
		Description: strings.TrimSpace(req.Description),
		Content:     req.Content,
		Enabled:     enabled,
		CreatedAt:   now,
		UpdatedAt:   now,
	})
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrAlreadyExists) {
			status = http.StatusConflict
		}
		writeOpenAIError(w, status, "invalid_request_error", "create_skill_failed", "创建技能包失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

// handleSkillsGet 实现 GET /v1/skills/{id}。
func (s *Server) handleSkillsGet(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	sk, err := s.repo.GetSkill(r.Context(), auth.User.ID, strings.TrimSpace(r.PathValue("id")))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "skill_not_found", "技能包不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "get_skill_failed", "查询技能包失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sk)
}

// handleSkillsUpdate 实现 PUT /v1/skills/{id}。
func (s *Server) handleSkillsUpdate(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	skillID := strings.TrimSpace(r.PathValue("id"))
	existing, err := s.repo.GetSkill(r.Context(), auth.User.ID, skillID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "skill_not_found", "技能包不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "get_skill_failed", "查询技能包失败: "+err.Error())
		return
	}

	var req struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
		Content     *string `json:"content"`
		Enabled     *bool   `json:"enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_json", "请求体 JSON 格式错误: "+err.Error())
		return
	}
	if req.Name != nil {
		cleanName, err := validateSkillName(*req.Name)
		if err != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_skill_name", err.Error())
			return
		}
		existing.Name = cleanName
	}
	if req.Description != nil {
		existing.Description = strings.TrimSpace(*req.Description)
	}
	if req.Content != nil {
		if strings.TrimSpace(*req.Content) == "" {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "missing_content", "技能包内容 content 不能为空")
			return
		}
		existing.Content = *req.Content
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	existing.UpdatedAt = time.Now()

	updated, err := s.repo.UpdateSkill(r.Context(), existing)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "update_skill_failed", "更新技能包失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

// handleSkillsDelete 实现 DELETE /v1/skills/{id}。
func (s *Server) handleSkillsDelete(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	skillID := strings.TrimSpace(r.PathValue("id"))
	if err := s.repo.DeleteSkill(r.Context(), auth.User.ID, skillID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "skill_not_found", "技能包不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "delete_skill_failed", "删除技能包失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":      skillID,
		"object":  "skill",
		"deleted": true,
	})
}

// encryptAgentEnv 校验并加密 Agent 蓝图的环境变量映射，返回密文与排序后的键名列表。
func (s *Server) encryptAgentEnv(rawEnv map[string]string) (encryptedJSON string, envKeys []string, err error) {
	if len(rawEnv) == 0 {
		return "", nil, nil
	}
	clean, err := envutil.ValidateMap(rawEnv)
	if err != nil {
		return "", nil, err
	}
	keys := make([]string, 0, len(clean))
	for k := range clean {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	encoded, err := json.Marshal(clean)
	if err != nil {
		return "", nil, err
	}
	encrypted, err := s.vault.EncryptString(string(encoded))
	if err != nil {
		return "", nil, fmt.Errorf("加密 Agent 环境变量失败: %w", err)
	}
	return encrypted, keys, nil
}

// decryptAgentEnv 解密 Agent 蓝图存储的加密环境变量 JSON。
func (s *Server) decryptAgentEnv(encrypted string) (map[string]string, error) {
	if strings.TrimSpace(encrypted) == "" {
		return nil, nil
	}
	plain, err := s.vault.DecryptString(encrypted)
	if err != nil {
		return nil, fmt.Errorf("解密 Agent 环境变量失败: %w", err)
	}
	var envMap map[string]string
	if err := json.Unmarshal([]byte(plain), &envMap); err != nil {
		return nil, fmt.Errorf("解析 Agent 环境变量 JSON 失败: %w", err)
	}
	return envMap, nil
}

// handleAgentsList 实现 GET /v1/agents。
func (s *Server) handleAgentsList(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	agents, err := s.repo.ListAgentProfiles(r.Context(), auth.User.ID)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "list_agents_failed", "查询 Agent 蓝图列表失败: "+err.Error())
		return
	}
	if agents == nil {
		agents = []model.AgentProfile{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"object": "list",
		"data":   agents,
	})
}

// handleAgentsCreate 实现 POST /v1/agents。
func (s *Server) handleAgentsCreate(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	var req struct {
		Name         string            `json:"name"`
		Description  string            `json:"description"`
		Model        string            `json:"model"`
		Instructions string            `json:"instructions"`
		SkillIDs     []string          `json:"skill_ids"`
		Env          map[string]string `json:"env"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_json", "请求体 JSON 格式错误: "+err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "missing_name", "Agent 名称 name 不能为空")
		return
	}

	encEnv, envKeys, err := s.encryptAgentEnv(req.Env)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_agent_env", err.Error())
		return
	}

	now := time.Now()
	created, err := s.repo.CreateAgentProfile(r.Context(), &model.AgentProfile{
		ID:               "agt_" + randomHex(8),
		UserID:           auth.User.ID,
		Name:             name,
		Description:      strings.TrimSpace(req.Description),
		Model:            strings.TrimSpace(req.Model),
		Instructions:     strings.TrimSpace(req.Instructions),
		SkillIDs:         dedupeNonEmptyStrings(req.SkillIDs),
		EncryptedEnvJSON: encEnv,
		EnvKeys:          envKeys,
		CreatedAt:        now,
		UpdatedAt:        now,
	})
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "create_agent_failed", "创建 Agent 蓝图失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

// handleAgentsGet 实现 GET /v1/agents/{id}。
func (s *Server) handleAgentsGet(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	ag, err := s.repo.GetAgentProfile(r.Context(), auth.User.ID, strings.TrimSpace(r.PathValue("id")))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "agent_not_found", "Agent 蓝图不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "get_agent_failed", "查询 Agent 蓝图失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ag)
}

// handleAgentsUpdate 实现 PUT /v1/agents/{id}。
func (s *Server) handleAgentsUpdate(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	agentID := strings.TrimSpace(r.PathValue("id"))
	existing, err := s.repo.GetAgentProfile(r.Context(), auth.User.ID, agentID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "agent_not_found", "Agent 蓝图不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "get_agent_failed", "查询 Agent 蓝图失败: "+err.Error())
		return
	}

	var req struct {
		Name         *string           `json:"name"`
		Description  *string           `json:"description"`
		Model        *string           `json:"model"`
		Instructions *string           `json:"instructions"`
		SkillIDs     *[]string         `json:"skill_ids"`
		Env          map[string]string `json:"env"`
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "read_body_failed", "读取请求体失败: "+err.Error())
		return
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_json", "请求体 JSON 格式错误: "+err.Error())
		return
	}
	var rawFields map[string]json.RawMessage
	_ = json.Unmarshal(rawBody, &rawFields)

	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "missing_name", "Agent 名称 name 不能为空")
			return
		}
		existing.Name = name
	}
	if req.Description != nil {
		existing.Description = strings.TrimSpace(*req.Description)
	}
	if req.Model != nil {
		existing.Model = strings.TrimSpace(*req.Model)
	}
	if req.Instructions != nil {
		existing.Instructions = strings.TrimSpace(*req.Instructions)
	}
	if req.SkillIDs != nil {
		existing.SkillIDs = dedupeNonEmptyStrings(*req.SkillIDs)
	}
	if _, hasEnv := rawFields["env"]; hasEnv {
		encEnv, envKeys, encErr := s.encryptAgentEnv(req.Env)
		if encErr != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_agent_env", encErr.Error())
			return
		}
		existing.EncryptedEnvJSON = encEnv
		existing.EnvKeys = envKeys
	}
	existing.UpdatedAt = time.Now()

	updated, err := s.repo.UpdateAgentProfile(r.Context(), existing)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "update_agent_failed", "更新 Agent 蓝图失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

// handleAgentsDelete 实现 DELETE /v1/agents/{id}。
func (s *Server) handleAgentsDelete(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	agentID := strings.TrimSpace(r.PathValue("id"))
	if err := s.repo.DeleteAgentProfile(r.Context(), auth.User.ID, agentID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "agent_not_found", "Agent 蓝图不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "delete_agent_failed", "删除 Agent 蓝图失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":      agentID,
		"object":  "agent",
		"deleted": true,
	})
}

// resolveAgentContext 按「请求显式 agent_id > model 字段匹配 agt_* > 网关 Key 默认 DefaultAgentID」解析 Agent 蓝图与激活 Skills。
func (s *Server) resolveAgentContext(
	ctx context.Context,
	auth *model.ResolvedAuth,
	explicitAgentID string,
	requestedModel string,
) (*resolvedAgentContext, error) {
	res := &resolvedAgentContext{
		EffectiveModel: strings.TrimSpace(requestedModel),
	}

	candidateID := strings.TrimSpace(explicitAgentID)
	modelAsAgent := false
	if candidateID == "" && strings.HasPrefix(res.EffectiveModel, "agt_") {
		candidateID = res.EffectiveModel
		modelAsAgent = true
	}
	if candidateID == "" {
		candidateID = strings.TrimSpace(auth.DefaultAgentID)
	}

	if candidateID != "" {
		ag, err := s.repo.GetAgentProfile(ctx, auth.User.ID, candidateID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				// 若用户显式指定了不存在的 agent_id 或 model=agt_xxx，返回明确错误；若是默认绑定失效则温和降级
				if strings.TrimSpace(explicitAgentID) != "" || modelAsAgent {
					return nil, fmt.Errorf("未找到指定的 Agent 蓝图 %q", candidateID)
				}
			} else {
				return nil, fmt.Errorf("查询 Agent 蓝图失败: %w", err)
			}
		} else if ag != nil {
			res.Agent = ag
			res.Instructions = strings.TrimSpace(ag.Instructions)
			if strings.TrimSpace(ag.Model) != "" {
				res.EffectiveModel = strings.TrimSpace(ag.Model)
			} else if modelAsAgent {
				res.EffectiveModel = strings.TrimSpace(auth.Channel.DefaultModel)
			}
			envMap, decErr := s.decryptAgentEnv(ag.EncryptedEnvJSON)
			if decErr != nil {
				return nil, decErr
			}
			res.AgentEnv = envMap
		}
	}

	if res.EffectiveModel == "" {
		res.EffectiveModel = strings.TrimSpace(auth.Channel.DefaultModel)
	}

	skills, err := s.loadActiveSkills(ctx, auth.User.ID, res.Agent)
	if err != nil {
		return nil, err
	}
	res.Skills = skills
	return res, nil
}

// loadActiveSkills 决定本次请求挂载的技能包列表：
// 若命中 Agent 且其 SkillIDs 非空则仅加载指定的技能包；否则加载当前用户所有 Enabled==true 的全局技能包。
func (s *Server) loadActiveSkills(ctx context.Context, userID int64, agent *model.AgentProfile) ([]model.Skill, error) {
	if agent != nil && len(agent.SkillIDs) > 0 {
		out := make([]model.Skill, 0, len(agent.SkillIDs))
		for _, sid := range agent.SkillIDs {
			sk, err := s.repo.GetSkill(ctx, userID, sid)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					continue
				}
				return nil, fmt.Errorf("加载 Agent 关联技能包失败: %w", err)
			}
			if sk != nil {
				out = append(out, *sk)
			}
		}
		return out, nil
	}

	allSkills, err := s.repo.ListSkills(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("加载用户全局技能包失败: %w", err)
	}
	out := make([]model.Skill, 0, len(allSkills))
	for _, sk := range allSkills {
		if sk.Enabled {
			out = append(out, sk)
		}
	}
	return out, nil
}

// mountSkillsToSandbox 在沙箱就绪时将每个激活技能包写入 /workspace/.agents/skills/<name>/SKILL.md。
func (s *Server) mountSkillsToSandbox(ctx context.Context, sandboxID string, skills []model.Skill) {
	for _, sk := range skills {
		cleanName, err := validateSkillName(sk.Name)
		if err != nil {
			continue
		}
		relPath := ".agents/skills/" + cleanName + "/SKILL.md"
		_ = s.sbx.WriteFile(ctx, sandboxID, relPath, sk.Content)
	}
}

// injectSkillsCatalogPrompt 向系统提示中仅注入紧凑的技能包目录清单（绝不把 SKILL.md 全文硬塞进 Prompt）。
func injectSkillsCatalogPrompt(msgs []model.ChatMessage, skills []model.Skill) []model.ChatMessage {
	if len(skills) == 0 {
		return msgs
	}
	var sb strings.Builder
	sb.WriteString(skillsCatalogPromptMarker)
	sb.WriteString("\n以下技能包已挂载至沙箱工作区，仅在任务确实相关时使用 sandbox_read_file 按需读取详细指引：")
	for _, sk := range skills {
		cleanName, err := validateSkillName(sk.Name)
		if err != nil {
			continue
		}
		desc := strings.TrimSpace(sk.Description)
		if desc == "" {
			desc = "按需查阅该技能包说明"
		}
		sb.WriteString(fmt.Sprintf("\n- %s (/workspace/.agents/skills/%s/SKILL.md): %s", cleanName, cleanName, desc))
	}
	catalog := sb.String()

	out := make([]model.ChatMessage, len(msgs))
	copy(out, msgs)
	for i := range out {
		if out[i].Role == "system" || out[i].Role == "developer" {
			existing := extractCanonicalText(out[i].Content)
			if strings.Contains(existing, skillsCatalogPromptMarker) {
				return out
			}
			out[i].Content = appendTextToRawContent(out[i].Content, "\n\n"+catalog)
			return out
		}
	}
	return append([]model.ChatMessage{{
		Role:    "system",
		Content: mustJSONString(catalog),
	}}, out...)
}

// buildAgentModelEntries 将用户创建的 AgentProfile 转为 OpenAI /v1/models 条目格式。
func buildAgentModelEntries(agents []model.AgentProfile) []map[string]any {
	out := make([]map[string]any, 0, len(agents))
	for _, ag := range agents {
		out = append(out, map[string]any{
			"id":          ag.ID,
			"object":      "model",
			"created":     ag.CreatedAt.Unix(),
			"owned_by":    "agent-profile",
			"name":        ag.Name,
			"description": ag.Description,
		})
	}
	return out
}

// mergeModelsWithAgents 合并上游 /models 列表与当前用户的 Agent 蓝图（即使上游暂不可达，仍返回 Agent 列表）。
func (s *Server) serveModelsWithAgents(w http.ResponseWriter, r *http.Request, auth *model.ResolvedAuth) {
	agents, _ := s.repo.ListAgentProfiles(r.Context(), auth.User.ID)
	agentEntries := buildAgentModelEntries(agents)

	targetURL := buildUpstreamURL(auth.Channel.BaseURL, "/models")
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, targetURL, nil)
	if err != nil {
		if len(agentEntries) > 0 {
			writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": agentEntries})
			return
		}
		writeOpenAIError(w, http.StatusBadGateway, "upstream_error", "invalid_upstream_url", "构造上游模型列表请求失败: "+err.Error())
		return
	}
	upReq.Header.Set("Authorization", "Bearer "+auth.PlainUpstreamAPIKey)
	upReq.Header.Set("Accept", "application/json")

	client := s.netRouter.NewSafeHTTPClient(30 * time.Second)
	resp, err := client.Do(upReq)
	if err != nil {
		if len(agentEntries) > 0 {
			writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": agentEntries})
			return
		}
		writeOpenAIError(w, http.StatusBadGateway, "upstream_error", "upstream_unreachable", "请求上游模型列表失败: "+err.Error())
		return
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if readErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if len(agentEntries) > 0 {
			writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": agentEntries})
			return
		}
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		} else {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body)
		return
	}

	if len(agentEntries) == 0 {
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		} else {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body)
		return
	}

	var parsed map[string]any
	if err := json.Unmarshal(body, &parsed); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": agentEntries})
		return
	}
	existingIDs := make(map[string]struct{})
	var mergedData []any
	if rawList, ok := parsed["data"].([]any); ok {
		for _, item := range rawList {
			if m, ok := item.(map[string]any); ok {
				if id, ok := m["id"].(string); ok {
					existingIDs[id] = struct{}{}
				}
			}
			mergedData = append(mergedData, item)
		}
	}
	for _, ae := range agentEntries {
		if id, _ := ae["id"].(string); id != "" {
			if _, dup := existingIDs[id]; dup {
				continue
			}
			existingIDs[id] = struct{}{}
		}
		mergedData = append(mergedData, ae)
	}
	if _, ok := parsed["object"]; !ok {
		parsed["object"] = "list"
	}
	parsed["data"] = mergedData
	writeJSON(w, http.StatusOK, parsed)
}
