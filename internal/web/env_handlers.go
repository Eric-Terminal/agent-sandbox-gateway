package web

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/envutil"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

const maxEnvDescriptionRunes = 256

type upsertSandboxEnvPayload struct {
	Key         string `json:"key"`
	Value       string `json:"value"`
	Description string `json:"description"`
}

// sandboxEnvResponse 为控制台 API 返回的脱敏环境变量视图，显式剔除密文与内部关联字段。
type sandboxEnvResponse struct {
	ID          int64     `json:"id"`
	Key         string    `json:"key"`
	MaskedValue string    `json:"masked_value"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func toSandboxEnvResponse(env model.SandboxEnvVar) sandboxEnvResponse {
	return sandboxEnvResponse{
		ID:          env.ID,
		Key:         env.Key,
		MaskedValue: env.MaskedValue,
		Description: env.Description,
		CreatedAt:   env.CreatedAt,
		UpdatedAt:   env.UpdatedAt,
	}
}

func (s *ConsoleServer) handleListSandboxEnvs(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	envs, err := s.repo.ListUserSandboxEnvs(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询沙箱环境变量失败")
		return
	}

	sort.Slice(envs, func(i, j int) bool {
		return envs[i].Key < envs[j].Key
	})

	resp := make([]sandboxEnvResponse, 0, len(envs))
	for _, item := range envs {
		resp = append(resp, toSandboxEnvResponse(item))
	}
	writeJSON(w, http.StatusOK, map[string]any{"envs": resp})
}

func (s *ConsoleServer) handleUpsertSandboxEnv(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	var req upsertSandboxEnvPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	key := strings.TrimSpace(req.Key)
	if err := envutil.ValidateKey(key); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := envutil.ValidateValue(req.Value); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	description := strings.TrimSpace(req.Description)
	if len([]rune(description)) > maxEnvDescriptionRunes {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("备注说明不能超过 %d 个字符", maxEnvDescriptionRunes))
		return
	}

	// 在新增键名前校验当前用户变量总数，覆盖已有同名键时不受新增配额拦截。
	existing, err := s.repo.ListUserSandboxEnvs(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "校验沙箱环境变量配额失败")
		return
	}
	keyExists := false
	for _, item := range existing {
		if item.Key == key {
			keyExists = true
			break
		}
	}
	if !keyExists && len(existing) >= envutil.MaxEnvVarsPerSandbox {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("沙箱环境变量数量已达上限（最多 %d 个）", envutil.MaxEnvVarsPerSandbox))
		return
	}

	encrypted, err := s.vault.EncryptString(req.Value)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "加密保存环境变量失败")
		return
	}

	saved, err := s.repo.UpsertUserSandboxEnv(r.Context(), &model.SandboxEnvVar{
		UserID:         user.ID,
		Key:            key,
		EncryptedValue: encrypted,
		MaskedValue:    envutil.MaskValue(req.Value),
		Description:    description,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存沙箱环境变量失败")
		return
	}

	status := http.StatusCreated
	if keyExists {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{"env": toSandboxEnvResponse(*saved)})
}

func (s *ConsoleServer) handleDeleteSandboxEnv(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	id, err := parsePathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.repo.DeleteUserSandboxEnv(r.Context(), user.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "环境变量不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "删除环境变量失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
