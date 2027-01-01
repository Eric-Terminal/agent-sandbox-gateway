package harness

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

func (s *Server) registerBackgroundCancel(id string, cancel context.CancelFunc) {
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	if s.bgCancels == nil {
		s.bgCancels = make(map[string]context.CancelFunc)
	}
	s.bgCancels[id] = cancel
}

func (s *Server) unregisterBackgroundCancel(id string) {
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	delete(s.bgCancels, id)
}

func (s *Server) cancelBackgroundTask(id string) bool {
	s.bgMu.Lock()
	cancel, ok := s.bgCancels[id]
	s.bgMu.Unlock()
	if ok && cancel != nil {
		cancel()
		return true
	}
	return false
}

// serveResponsesBackground 处理 /v1/responses 的 background=true 异步长任务请求：
// 先落库一条 in_progress 记录并立刻返回 HTTP 200，再在独立于 HTTP 连接的后台协程中跑完工具循环并更新终态。
func (s *Server) serveResponsesBackground(
	w http.ResponseWriter,
	r *http.Request,
	auth *model.ResolvedAuth,
	req responsesRequest,
	respID string,
	rawExtra map[string]json.RawMessage,
	historyMsgs []model.ChatMessage,
	upstreamMsgs []model.ChatMessage,
	mergedTools []model.ToolDefinition,
	sbxSess *sandboxSession,
	sandboxEnv []string,
) {
	createdAt := time.Now()
	initialObj := responseObject{
		ID:                 respID,
		Object:             "response",
		CreatedAt:          createdAt.Unix(),
		Status:             "in_progress",
		Model:              req.Model,
		PreviousResponseID: req.PreviousResponseID,
		Output:             []responseItem{},
		OutputText:         "",
		SandboxID:          sbxSess.BoundSandboxID(),
	}
	initialJSON, _ := json.Marshal(initialObj)

	if err := s.repo.SaveResponseRecord(r.Context(), &model.ResponseRecord{
		ResponseID:         respID,
		PreviousResponseID: req.PreviousResponseID,
		UserID:             auth.User.ID,
		ChannelID:          auth.Channel.ID,
		SandboxID:          sbxSess.BoundSandboxID(),
		Model:              req.Model,
		Status:             "in_progress",
		HistoryMessages:    historyMsgs,
		ResponseJSON:       initialJSON,
		CreatedAt:          createdAt,
	}); err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "save_response_failed", "创建后台响应记录失败: "+err.Error())
		return
	}

	publicBaseURL := s.resolvePublicBaseURL(r)
	bgCtx, cancel := context.WithCancel(context.Background())
	s.registerBackgroundCancel(respID, cancel)

	// 深拷贝切片与 map，避免后台协程与主请求共享底层内存
	histCopy := append([]model.ChatMessage(nil), historyMsgs...)
	upCopy := append([]model.ChatMessage(nil), upstreamMsgs...)
	toolsCopy := append([]model.ToolDefinition(nil), mergedTools...)
	envCopy := append([]string(nil), sandboxEnv...)
	extraCopy := make(map[string]json.RawMessage, len(rawExtra))
	for k, v := range rawExtra {
		extraCopy[k] = v
	}
	authCopy := *auth

	bgCtx, trk := s.beginTrackedCall(bgCtx, &authCopy, "responses", req.Model, false, sbxSess)

	s.bgWg.Add(1)
	go func() {
		defer s.bgWg.Done()
		defer s.unregisterBackgroundCancel(respID)
		defer cancel()

		s.runResponsesBackgroundWorker(
			bgCtx,
			&authCopy,
			req,
			respID,
			createdAt,
			publicBaseURL,
			extraCopy,
			histCopy,
			upCopy,
			toolsCopy,
			sbxSess,
			envCopy,
			trk,
		)
	}()

	if initialObj.SandboxID != "" {
		w.Header().Set("X-Sandbox-ID", initialObj.SandboxID)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(initialJSON)
}

func (s *Server) runResponsesBackgroundWorker(
	ctx context.Context,
	auth *model.ResolvedAuth,
	req responsesRequest,
	respID string,
	createdAt time.Time,
	publicBaseURL string,
	rawExtra map[string]json.RawMessage,
	historyMsgs []model.ChatMessage,
	upstreamMsgs []model.ChatMessage,
	mergedTools []model.ToolDefinition,
	sbxSess *sandboxSession,
	sandboxEnv []string,
	trk *callTracker,
) {
	defer trk.Finish(ctx)
	currentTools := mergedTools
	maxSteps := s.cfg.Harness.MaxToolSteps
	finalModel := req.Model
	var outputText string
	var externalCalls []model.ToolCall

	saveTerminal := func(status, errText string, respObj responseObject) {
		trk.SetModel(finalModel)
		switch status {
		case "failed":
			trk.MarkError()
		case "cancelled":
			trk.MarkCanceled()
		}
		respObj.ID = respID
		respObj.Object = "response"
		respObj.CreatedAt = createdAt.Unix()
		respObj.Status = status
		respObj.Model = finalModel
		respObj.PreviousResponseID = req.PreviousResponseID
		respObj.SandboxID = sbxSess.BoundSandboxID()
		encoded, _ := json.Marshal(respObj)

		saveCtx, saveCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer saveCancel()
		_ = s.repo.SaveResponseRecord(saveCtx, &model.ResponseRecord{
			ResponseID:         respID,
			PreviousResponseID: req.PreviousResponseID,
			UserID:             auth.User.ID,
			ChannelID:          auth.Channel.ID,
			SandboxID:          sbxSess.BoundSandboxID(),
			Model:              finalModel,
			Status:             status,
			ErrorText:          errText,
			HistoryMessages:    historyMsgs,
			ResponseJSON:       encoded,
			CreatedAt:          createdAt,
		})
	}

	for stepIdx := 0; stepIdx <= maxSteps; stepIdx++ {
		if ctx.Err() != nil {
			saveTerminal("cancelled", "后台任务已取消", responseObject{Output: []responseItem{}})
			return
		}

		payload, err := buildUpstreamPayload(rawExtra, req.Model, upstreamMsgs, currentTools, false)
		if err != nil {
			saveTerminal("failed", "构造上游请求失败: "+err.Error(), responseObject{Output: []responseItem{}})
			return
		}

		stepRes, err := s.callUpstreamNonStream(ctx, auth, payload)
		if err != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				saveTerminal("cancelled", "后台任务已取消", responseObject{Output: []responseItem{}})
				return
			}
			saveTerminal("failed", err.Error(), responseObject{Output: []responseItem{}})
			return
		}
		if stepRes.Model != "" {
			finalModel = stepRes.Model
		}

		if len(stepRes.ToolCalls) == 0 {
			outputText = stepRes.Content
			historyMsgs = append(historyMsgs, model.ChatMessage{
				Role:    "assistant",
				Content: mustJSONString(outputText),
			})
			break
		}

		builtinCalls, extCalls := splitToolCalls(stepRes.ToolCalls)
		if len(builtinCalls) == 0 {
			outputText = stepRes.Content
			externalCalls = extCalls
			historyMsgs = append(historyMsgs, model.ChatMessage{
				Role:      "assistant",
				Content:   optionalJSONString(stepRes.Content),
				ToolCalls: extCalls,
			})
			break
		}

		if stepIdx >= maxSteps {
			assistantMsg := model.ChatMessage{
				Role:      "assistant",
				Content:   optionalJSONString(stepRes.Content),
				ToolCalls: builtinCalls,
			}
			upstreamMsgs = append(upstreamMsgs, assistantMsg)
			historyMsgs = append(historyMsgs, assistantMsg)
			for _, tc := range builtinCalls {
				limitMsg := model.ChatMessage{
					Role:       "tool",
					ToolCallID: tc.ID,
					Name:       tc.Function.Name,
					Content:    mustJSONString(toolErrorJSON("已达到单轮最大工具调用步数上限，请立即停止调用工具并总结当前结果")),
				}
				upstreamMsgs = append(upstreamMsgs, limitMsg)
				historyMsgs = append(historyMsgs, limitMsg)
			}
			currentTools = nil
			continue
		}

		sandboxID, err := s.ensureSandboxForBuiltinCalls(ctx, sbxSess, builtinCalls)
		if err != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				saveTerminal("cancelled", "后台任务已取消", responseObject{Output: []responseItem{}})
				return
			}
			saveTerminal("failed", "获取或启动沙箱失败: "+err.Error(), responseObject{Output: []responseItem{}})
			return
		}

		assistantMsg := model.ChatMessage{
			Role:      "assistant",
			Content:   optionalJSONString(stepRes.Content),
			ToolCalls: builtinCalls,
		}
		upstreamMsgs = append(upstreamMsgs, assistantMsg)
		historyMsgs = append(historyMsgs, assistantMsg)

		for _, tc := range builtinCalls {
			if ctx.Err() != nil {
				saveTerminal("cancelled", "后台任务已取消", responseObject{Output: []responseItem{}})
				return
			}
			toolOutput, _ := s.execBuiltinToolTracked(ctx, sbxSess, sandboxID, publicBaseURL, sandboxEnv, tc)
			toolMsg := model.ChatMessage{
				Role:       "tool",
				ToolCallID: tc.ID,
				Name:       tc.Function.Name,
				Content:    mustJSONString(toolOutput),
			}
			upstreamMsgs = append(upstreamMsgs, toolMsg)
			historyMsgs = append(historyMsgs, toolMsg)
		}

		if len(extCalls) > 0 {
			outputText = stepRes.Content
			externalCalls = extCalls
			historyMsgs = append(historyMsgs, model.ChatMessage{
				Role:      "assistant",
				ToolCalls: extCalls,
			})
			break
		}
	}

	if ctx.Err() != nil {
		saveTerminal("cancelled", "后台任务已取消", responseObject{Output: []responseItem{}})
		return
	}

	respObj := buildResponseObject(respID, finalModel, req.PreviousResponseID, outputText, externalCalls, sbxSess.BoundSandboxID())
	saveTerminal("completed", "", respObj)
}

// handleResponsesGet 实现 GET /v1/responses/{id}，用于轮询 background 异步响应状态与结果。
func (s *Server) handleResponsesGet(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	respID := strings.TrimSpace(r.PathValue("id"))
	rec, err := s.repo.GetResponseRecord(r.Context(), auth.User.ID, respID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "response_not_found", "未找到指定的响应记录")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "get_response_failed", "查询响应记录失败: "+err.Error())
		return
	}

	if rec.SandboxID != "" {
		w.Header().Set("X-Sandbox-ID", rec.SandboxID)
	}
	if len(rec.ResponseJSON) > 0 {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(rec.ResponseJSON)
		return
	}

	status := rec.Status
	if status == "" {
		status = "completed"
	}
	writeJSON(w, http.StatusOK, responseObject{
		ID:                 rec.ResponseID,
		Object:             "response",
		CreatedAt:          rec.CreatedAt.Unix(),
		Status:             status,
		Model:              rec.Model,
		PreviousResponseID: rec.PreviousResponseID,
		Output:             []responseItem{},
		SandboxID:          rec.SandboxID,
	})
}

// handleResponsesCancel 实现 POST /v1/responses/{id}/cancel，立即取消运行中的后台响应任务。
func (s *Server) handleResponsesCancel(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	respID := strings.TrimSpace(r.PathValue("id"))
	rec, err := s.repo.GetResponseRecord(r.Context(), auth.User.ID, respID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "response_not_found", "未找到指定的响应记录")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "get_response_failed", "查询响应记录失败: "+err.Error())
		return
	}

	s.cancelBackgroundTask(respID)

	if rec.Status == "" || rec.Status == "in_progress" {
		cancelledObj := responseObject{
			ID:                 rec.ResponseID,
			Object:             "response",
			CreatedAt:          rec.CreatedAt.Unix(),
			Status:             "cancelled",
			Model:              rec.Model,
			PreviousResponseID: rec.PreviousResponseID,
			Output:             []responseItem{},
			SandboxID:          rec.SandboxID,
		}
		encoded, _ := json.Marshal(cancelledObj)
		rec.Status = "cancelled"
		rec.ErrorText = "已由客户端主动取消"
		rec.ResponseJSON = encoded
		_ = s.repo.SaveResponseRecord(r.Context(), rec)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(encoded)
		return
	}

	if len(rec.ResponseJSON) > 0 {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(rec.ResponseJSON)
		return
	}
	writeJSON(w, http.StatusOK, responseObject{
		ID:                 rec.ResponseID,
		Object:             "response",
		CreatedAt:          rec.CreatedAt.Unix(),
		Status:             rec.Status,
		Model:              rec.Model,
		PreviousResponseID: rec.PreviousResponseID,
		Output:             []responseItem{},
		SandboxID:          rec.SandboxID,
	})
}
