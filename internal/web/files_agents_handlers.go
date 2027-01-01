package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/envutil"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

const (
	maxSandboxUploadBytes      = 50 << 20 // 单文件上传上限 50 MiB
	maxMultipartOverheadBytes  = 1 << 20  // multipart 边界与表单字段预留空间
	maxSkillContentBytes       = 128 * 1024
	maxSkillDescriptionRunes   = 512
	maxAgentNameRunes          = 64
	maxAgentDescriptionRunes   = 512
	maxAgentModelRunes         = 128
	maxAgentInstructionsBytes  = 128 * 1024
)

// skillSlugPattern 约束技能包标识为 2~64 位小写字母、数字与连字符，且首尾为字母或数字。
var skillSlugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$`)

type createSkillPayload struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Content     string `json:"content"`
	Enabled     *bool  `json:"enabled"`
}

type updateSkillPayload struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
	Content     *string `json:"content"`
	Enabled     *bool   `json:"enabled"`
}

type agentProfilePayload struct {
	Name         string            `json:"name"`
	Description  string            `json:"description"`
	Model        string            `json:"model"`
	Instructions string            `json:"instructions"`
	SkillIDs     []string          `json:"skill_ids"`
	Env          map[string]string `json:"env"`
	PreserveEnv  bool              `json:"preserve_env"`
}

func generatePrefixedID(prefix string) (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buf), nil
}

// ensureSandboxOwned 校验指定沙箱存在且归属当前用户，防止越权读取或修改他人工作区文件。
func (s *ConsoleServer) ensureSandboxOwned(ctx context.Context, userID int64, sandboxID string) error {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return sandbox.ErrSandboxNotFound
	}
	info, err := s.repo.GetSandbox(ctx, sandboxID)
	if err == nil && info != nil {
		if info.UserID != userID {
			return sandbox.ErrSandboxNotFound
		}
		return nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	list, listErr := s.sbx.ListByUser(ctx, userID)
	if listErr != nil {
		return listErr
	}
	for _, item := range list {
		if item.ID == sandboxID && item.UserID == userID {
			return nil
		}
	}
	return sandbox.ErrSandboxNotFound
}

func writeSandboxFileError(w http.ResponseWriter, err error, fallbackMsg string) {
	switch {
	case errors.Is(err, sandbox.ErrSandboxNotFound):
		writeError(w, http.StatusNotFound, "沙箱不存在或无权访问")
	case errors.Is(err, sandbox.ErrPathEscape):
		writeError(w, http.StatusBadRequest, "禁止访问工作区 (/workspace) 以外的路径")
	case errors.Is(err, os.ErrNotExist):
		writeError(w, http.StatusNotFound, "目标文件或目录不存在")
	default:
		writeError(w, http.StatusInternalServerError, fallbackMsg+": "+err.Error())
	}
}

func sanitizeUploadFilename(raw string) (string, error) {
	replaced := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	base := path.Base(replaced)
	if base == "" || base == "." || base == ".." || base == "/" {
		return "", errors.New("上传文件名不合法")
	}
	if strings.ContainsAny(base, "\x00\r\n") {
		return "", errors.New("上传文件名包含非法控制字符")
	}
	return base, nil
}

func resolveUploadTargetPath(rawPath, cleanFilename string) (string, error) {
	rawPath = strings.TrimSpace(strings.ReplaceAll(rawPath, "\\", "/"))
	if rawPath == "" {
		return path.Join("uploads", cleanFilename), nil
	}
	if rawPath == "." || rawPath == "/" {
		return cleanFilename, nil
	}
	isDirHint := strings.HasSuffix(rawPath, "/")
	trimmed := strings.TrimPrefix(rawPath, "/")
	if trimmed == "" || trimmed == "." {
		return cleanFilename, nil
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", sandbox.ErrPathEscape
		}
	}
	if isDirHint {
		return path.Clean(path.Join(trimmed, cleanFilename)), nil
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", sandbox.ErrPathEscape
	}
	return cleaned, nil
}

func formatAttachmentDisposition(filename string) string {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 || r == '/' || r == '\\' {
			return '_'
		}
		return r
	}, strings.TrimSpace(filename))
	if clean == "" {
		clean = "download"
	}

	isPureASCII := true
	var fallback strings.Builder
	for _, r := range clean {
		if r >= 0x20 && r <= 0x7e && r != '"' {
			fallback.WriteRune(r)
		} else {
			isPureASCII = false
			if r == '"' {
				fallback.WriteByte('_')
			}
		}
	}
	asciiName := strings.TrimSpace(fallback.String())
	if asciiName == "" {
		asciiName = "download"
	}
	if isPureASCII {
		return fmt.Sprintf(`attachment; filename="%s"`, asciiName)
	}
	return fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, asciiName, url.PathEscape(clean))
}

func (s *ConsoleServer) handleListSandboxFiles(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	sandboxID := strings.TrimSpace(r.PathValue("id"))
	if err := s.ensureSandboxOwned(r.Context(), user.ID, sandboxID); err != nil {
		writeSandboxFileError(w, err, "校验沙箱权限失败")
		return
	}

	dir := strings.TrimSpace(r.URL.Query().Get("dir"))
	entries, err := s.sbx.ListFiles(r.Context(), sandboxID, dir)
	if err != nil {
		writeSandboxFileError(w, err, "读取沙箱目录失败")
		return
	}
	if entries == nil {
		entries = []model.ContainerFileEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"dir":   strings.Trim(strings.ReplaceAll(dir, "\\", "/"), "/"),
		"files": entries,
	})
}

func (s *ConsoleServer) handleUploadSandboxFile(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	sandboxID := strings.TrimSpace(r.PathValue("id"))
	if err := s.ensureSandboxOwned(r.Context(), user.ID, sandboxID); err != nil {
		writeSandboxFileError(w, err, "校验沙箱权限失败")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxSandboxUploadBytes+maxMultipartOverheadBytes)
	if err := r.ParseMultipartForm(4 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "上传文件超过 50 MiB 上限")
			return
		}
		writeError(w, http.StatusBadRequest, "解析上传表单失败，请使用 multipart/form-data 格式")
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}

	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "缺少必需的文件字段 file")
		return
	}
	defer file.Close()

	if header.Size > maxSandboxUploadBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "单文件大小不能超过 50 MiB")
		return
	}

	cleanFilename, err := sanitizeUploadFilename(header.Filename)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	targetPath, err := resolveUploadTargetPath(r.FormValue("path"), cleanFilename)
	if err != nil {
		writeSandboxFileError(w, err, "目标路径无效")
		return
	}

	written, cleanPath, err := s.sbx.WriteStreamFile(r.Context(), sandboxID, targetPath, file, maxSandboxUploadBytes)
	if err != nil {
		if strings.Contains(err.Error(), "上限") || strings.Contains(strings.ToLower(err.Error()), "too large") {
			writeError(w, http.StatusRequestEntityTooLarge, err.Error())
			return
		}
		writeSandboxFileError(w, err, "写入沙箱文件失败")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"path": cleanPath,
		"size": written,
	})
}

func (s *ConsoleServer) handleDownloadSandboxFile(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	sandboxID := strings.TrimSpace(r.PathValue("id"))
	if err := s.ensureSandboxOwned(r.Context(), user.ID, sandboxID); err != nil {
		writeSandboxFileError(w, err, "校验沙箱权限失败")
		return
	}

	relPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if relPath == "" {
		writeError(w, http.StatusBadRequest, "缺少要下载的文件路径 path")
		return
	}

	hostPath, _, err := s.sbx.ResolveSafeArtifactPath(r.Context(), sandboxID, relPath)
	if err != nil {
		writeSandboxFileError(w, err, "解析沙箱文件失败")
		return
	}

	f, err := os.Open(hostPath)
	if err != nil {
		writeSandboxFileError(w, err, "打开沙箱文件失败")
		return
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取文件信息失败")
		return
	}
	if stat.IsDir() {
		writeError(w, http.StatusBadRequest, "不支持直接下载目录")
		return
	}

	filename := filepath.Base(hostPath)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", formatAttachmentDisposition(filename))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, filename, stat.ModTime(), f)
}

func (s *ConsoleServer) handleCreateSandboxFilePreview(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	sandboxID := strings.TrimSpace(r.PathValue("id"))
	if err := s.ensureSandboxOwned(r.Context(), user.ID, sandboxID); err != nil {
		writeSandboxFileError(w, err, "校验沙箱权限失败")
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	relPath := strings.TrimSpace(req.Path)
	if relPath == "" {
		writeError(w, http.StatusBadRequest, "缺少要预览的文件路径 path")
		return
	}
	hostPath, _, err := s.sbx.ResolveSafeArtifactPath(r.Context(), sandboxID, relPath)
	if err != nil {
		writeSandboxFileError(w, err, "解析沙箱文件失败")
		return
	}
	stat, err := os.Stat(hostPath)
	if err != nil {
		writeSandboxFileError(w, err, "读取文件信息失败")
		return
	}
	if stat.IsDir() {
		writeError(w, http.StatusBadRequest, "不支持在线预览目录")
		return
	}
	cleanRel := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(relPath, "\\", "/")), "/")
	if cleanRel == "" || cleanRel == "." || strings.HasPrefix(cleanRel, "..") {
		writeError(w, http.StatusBadRequest, "文件路径无效")
		return
	}
	ttlSec := s.cfg.Harness.ArtifactTTLSeconds
	if ttlSec <= 0 {
		ttlSec = 3600
	}
	token := s.vault.SignArtifact(sandboxID, cleanRel, time.Now().Add(time.Duration(ttlSec)*time.Second))
	segs := strings.Split(cleanRel, "/")
	for i := range segs {
		segs[i] = url.PathEscape(segs[i])
	}
	previewPath := "/preview/" + token + "/" + strings.Join(segs, "/")
	resp := map[string]any{"preview_url": previewPath}
	if base := s.resolvePublicBaseURL(r); base != "" {
		resp["full_url"] = base + previewPath
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *ConsoleServer) handleDeleteSandboxFile(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	sandboxID := strings.TrimSpace(r.PathValue("id"))
	if err := s.ensureSandboxOwned(r.Context(), user.ID, sandboxID); err != nil {
		writeSandboxFileError(w, err, "校验沙箱权限失败")
		return
	}

	relPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if relPath == "" {
		writeError(w, http.StatusBadRequest, "缺少要删除的路径 path")
		return
	}

	if err := s.sbx.DeleteFile(r.Context(), sandboxID, relPath); err != nil {
		writeSandboxFileError(w, err, "删除沙箱文件失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ===== 技能包 (SKILL.md) 管理接口 =====

func validateSkillFields(name, description, content string) error {
	if !skillSlugPattern.MatchString(name) {
		return errors.New("技能包标识需为 2~64 位小写字母、数字或连字符（如 data-analyst）")
	}
	if description == "" || len([]rune(description)) > maxSkillDescriptionRunes {
		return fmt.Errorf("技能包描述不能为空且不超过 %d 个字符", maxSkillDescriptionRunes)
	}
	if strings.TrimSpace(content) == "" {
		return errors.New("技能包内容 (SKILL.md) 不能为空")
	}
	if len(content) > maxSkillContentBytes {
		return errors.New("技能包内容不能超过 128 KB")
	}
	return nil
}

func (s *ConsoleServer) handleListSkills(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	skills, err := s.repo.ListSkills(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询技能包列表失败")
		return
	}
	if skills == nil {
		skills = []model.Skill{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"skills": skills})
}

func (s *ConsoleServer) handleCreateSkill(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	var req createSkillPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	desc := strings.TrimSpace(req.Description)
	if err := validateSkillFields(name, desc, req.Content); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	id, err := generatePrefixedID("skill_")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成技能包标识失败")
		return
	}

	created, err := s.repo.CreateSkill(r.Context(), &model.Skill{
		ID:          id,
		UserID:      user.ID,
		Name:        name,
		Description: desc,
		Content:     req.Content,
		Enabled:     enabled,
	})
	if err != nil {
		if errors.Is(err, store.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "同名技能包已存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "创建技能包失败")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{"skill": created})
}

func (s *ConsoleServer) handleUpdateSkill(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	skillID := strings.TrimSpace(r.PathValue("id"))
	if skillID == "" {
		writeError(w, http.StatusBadRequest, "技能包 ID 不能为空")
		return
	}

	existing, err := s.repo.GetSkill(r.Context(), user.ID, skillID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "技能包不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "读取技能包失败")
		return
	}

	var req updateSkillPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.Name != nil {
		existing.Name = strings.TrimSpace(*req.Name)
	}
	if req.Description != nil {
		existing.Description = strings.TrimSpace(*req.Description)
	}
	if req.Content != nil {
		existing.Content = *req.Content
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}

	if err := validateSkillFields(existing.Name, existing.Description, existing.Content); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	updated, err := s.repo.UpdateSkill(r.Context(), existing)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "技能包不存在")
			return
		}
		if errors.Is(err, store.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "同名技能包已存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "更新技能包失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"skill": updated})
}

func (s *ConsoleServer) handleDeleteSkill(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	skillID := strings.TrimSpace(r.PathValue("id"))
	if skillID == "" {
		writeError(w, http.StatusBadRequest, "技能包 ID 不能为空")
		return
	}

	if err := s.repo.DeleteSkill(r.Context(), user.ID, skillID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "技能包不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "删除技能包失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ===== Agent 预设模板管理接口 =====

func normalizeAgentProfile(ag *model.AgentProfile) {
	if ag.SkillIDs == nil {
		ag.SkillIDs = []string{}
	}
	if ag.EnvKeys == nil {
		ag.EnvKeys = []string{}
	}
}

func (s *ConsoleServer) validateAgentSkillIDs(ctx context.Context, userID int64, rawIDs []string) ([]string, error) {
	seen := make(map[string]struct{}, len(rawIDs))
	clean := make([]string, 0, len(rawIDs))
	for _, raw := range rawIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		clean = append(clean, id)
	}
	if len(clean) == 0 {
		return []string{}, nil
	}

	owned, err := s.repo.ListSkills(ctx, userID)
	if err != nil {
		return nil, err
	}
	ownedSet := make(map[string]struct{}, len(owned))
	for _, sk := range owned {
		ownedSet[sk.ID] = struct{}{}
	}
	for _, id := range clean {
		if _, ok := ownedSet[id]; !ok {
			return nil, fmt.Errorf("引用的技能包 %s 不存在或无权使用", id)
		}
	}
	return clean, nil
}

func (s *ConsoleServer) encryptAgentEnv(rawEnv map[string]string) (encrypted string, keys []string, err error) {
	if len(rawEnv) == 0 {
		return "", []string{}, nil
	}
	cleanEnv, err := envutil.ValidateMap(rawEnv)
	if err != nil {
		return "", nil, err
	}
	rawJSON, err := json.Marshal(cleanEnv)
	if err != nil {
		return "", nil, errors.New("序列化 Agent 环境变量失败")
	}
	encrypted, err = s.vault.EncryptString(string(rawJSON))
	if err != nil {
		return "", nil, errors.New("加密 Agent 环境变量失败")
	}
	keys = make([]string, 0, len(cleanEnv))
	for k := range cleanEnv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return encrypted, keys, nil
}

func validateAgentBaseFields(name, desc, modelName, instructions string) error {
	if name == "" || len([]rune(name)) > maxAgentNameRunes {
		return fmt.Errorf("Agent 名称不能为空且不超过 %d 个字符", maxAgentNameRunes)
	}
	if len([]rune(desc)) > maxAgentDescriptionRunes {
		return fmt.Errorf("Agent 说明不能超过 %d 个字符", maxAgentDescriptionRunes)
	}
	if len([]rune(modelName)) > maxAgentModelRunes {
		return fmt.Errorf("底层模型名不能超过 %d 个字符", maxAgentModelRunes)
	}
	if len(instructions) > maxAgentInstructionsBytes {
		return errors.New("系统提示词长度不能超过 128 KB")
	}
	return nil
}

func (s *ConsoleServer) handleListAgents(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	agents, err := s.repo.ListAgentProfiles(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询 Agent 列表失败")
		return
	}
	if agents == nil {
		agents = []model.AgentProfile{}
	}
	for i := range agents {
		normalizeAgentProfile(&agents[i])
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": agents})
}

func (s *ConsoleServer) handleCreateAgent(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	var req agentProfilePayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	desc := strings.TrimSpace(req.Description)
	modelName := strings.TrimSpace(req.Model)
	if err := validateAgentBaseFields(name, desc, modelName, req.Instructions); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	skillIDs, err := s.validateAgentSkillIDs(r.Context(), user.ID, req.SkillIDs)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	encEnv, envKeys, err := s.encryptAgentEnv(req.Env)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	id, err := generatePrefixedID("agt_")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成 Agent 标识失败")
		return
	}

	created, err := s.repo.CreateAgentProfile(r.Context(), &model.AgentProfile{
		ID:               id,
		UserID:           user.ID,
		Name:             name,
		Description:      desc,
		Model:            modelName,
		Instructions:     req.Instructions,
		SkillIDs:         skillIDs,
		EncryptedEnvJSON: encEnv,
		EnvKeys:          envKeys,
	})
	if err != nil {
		if errors.Is(err, store.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "同名 Agent 已存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "创建 Agent 失败")
		return
	}
	normalizeAgentProfile(created)
	writeJSON(w, http.StatusCreated, map[string]any{"agent": created})
}

func (s *ConsoleServer) handleUpdateAgent(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	agentID := strings.TrimSpace(r.PathValue("id"))
	if agentID == "" {
		writeError(w, http.StatusBadRequest, "Agent ID 不能为空")
		return
	}

	existing, err := s.repo.GetAgentProfile(r.Context(), user.ID, agentID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Agent 角色不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "读取 Agent 失败")
		return
	}

	var req agentProfilePayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	desc := strings.TrimSpace(req.Description)
	modelName := strings.TrimSpace(req.Model)
	if err := validateAgentBaseFields(name, desc, modelName, req.Instructions); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	skillIDs, err := s.validateAgentSkillIDs(r.Context(), user.ID, req.SkillIDs)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	existing.Name = name
	existing.Description = desc
	existing.Model = modelName
	existing.Instructions = req.Instructions
	existing.SkillIDs = skillIDs

	if len(req.Env) > 0 {
		encEnv, envKeys, err := s.encryptAgentEnv(req.Env)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		existing.EncryptedEnvJSON = encEnv
		existing.EnvKeys = envKeys
	} else if !req.PreserveEnv {
		existing.EncryptedEnvJSON = ""
		existing.EnvKeys = []string{}
	}

	updated, err := s.repo.UpdateAgentProfile(r.Context(), existing)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Agent 角色不存在")
			return
		}
		if errors.Is(err, store.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "同名 Agent 已存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "更新 Agent 失败")
		return
	}
	normalizeAgentProfile(updated)
	writeJSON(w, http.StatusOK, map[string]any{"agent": updated})
}

func (s *ConsoleServer) handleDeleteAgent(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	agentID := strings.TrimSpace(r.PathValue("id"))
	if agentID == "" {
		writeError(w, http.StatusBadRequest, "Agent ID 不能为空")
		return
	}

	if err := s.repo.DeleteAgentProfile(r.Context(), user.ID, agentID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Agent 角色不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "删除 Agent 失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
