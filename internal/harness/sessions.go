package harness

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

// handleAgentSessionsCreate 实现 POST /v1/agents/sessions，创建持久化有状态异步会话并按需自动启动首轮 Turn。
func (s *Server) handleAgentSessionsCreate(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "read_body_failed", "读取请求体失败: "+err.Error())
		return
	}

	var req struct {
		AgentID      string          `json:"agent_id"`
		Model        string          `json:"model"`
		Instructions string          `json:"instructions"`
		Title        string          `json:"title"`
		SandboxID    string          `json:"sandbox_id"`
		FileIDs      []string        `json:"file_ids"`
		Input        json.RawMessage `json:"input"`
	}
	var rawMap map[string]json.RawMessage
	if len(strings.TrimSpace(string(rawBody))) > 0 {
		if err := json.Unmarshal(rawBody, &req); err != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_json", "请求体 JSON 格式错误: "+err.Error())
			return
		}
		_ = json.Unmarshal(rawBody, &rawMap)
	}

	agentCtx, err := s.resolveAgentContext(r.Context(), auth, req.AgentID, req.Model)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_agent", err.Error())
		return
	}
	if agentCtx.EffectiveModel == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "missing_model", "缺少 model 参数且渠道未配置默认模型")
		return
	}

	resolvedEnv, envErr := s.resolveRequestSandboxEnvWithAgent(r.Context(), auth.User.ID, r, rawMap, agentCtx.AgentEnv)
	if envErr != nil {
		writeOpenAIError(w, envErr.Status, envErr.Type, envErr.Code, envErr.Message)
		return
	}

	instructions := strings.TrimSpace(req.Instructions)
	if agentCtx.Instructions != "" {
		if instructions != "" {
			instructions = agentCtx.Instructions + "\n\n" + instructions
		} else {
			instructions = agentCtx.Instructions
		}
	}

	var initialMsgs []model.ChatMessage
	hasInitialInput := len(strings.TrimSpace(string(req.Input))) > 0 && strings.TrimSpace(string(req.Input)) != "null"
	if hasInitialInput {
		initialMsgs, err = parseResponsesInput(req.Input)
		if err != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_input", err.Error())
			return
		}
	}

	agentID := ""
	if agentCtx.Agent != nil {
		agentID = agentCtx.Agent.ID
	}
	sandboxID := strings.TrimSpace(req.SandboxID)
	if sandboxID == "" {
		sandboxID = strings.TrimSpace(r.Header.Get("X-Sandbox-ID"))
	}

	now := time.Now()
	sess, err := s.repo.CreateAgentSession(r.Context(), &model.AgentSession{
		ID:           "sess_" + randomHex(12),
		UserID:       auth.User.ID,
		ChannelID:    auth.Channel.ID,
		AgentID:      agentID,
		SandboxID:    sandboxID,
		Model:        agentCtx.EffectiveModel,
		Instructions: instructions,
		Title:        strings.TrimSpace(req.Title),
		Status:       model.SessionIdle,
		Messages:     []model.ChatMessage{},
		LastSeq:      0,
		CreatedAt:    now,
		UpdatedAt:    now,
	})
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "create_session_failed", "创建异步会话失败: "+err.Error())
		return
	}

	if hasInitialInput {
		if _, startErr := s.startAgentSessionTurn(
			sess,
			auth,
			initialMsgs,
			dedupeNonEmptyStrings(req.FileIDs),
			resolvedEnv,
			agentCtx.Skills,
			s.resolvePublicBaseURL(r),
		); startErr != nil {
			writeOpenAIError(w, http.StatusConflict, "invalid_request_error", "start_turn_failed", startErr.Error())
			return
		}
		sess.Status = model.SessionRunning
	}

	writeJSON(w, http.StatusCreated, sess)
}

// handleAgentSessionsList 实现 GET /v1/agents/sessions。
func (s *Server) handleAgentSessionsList(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	list, err := s.repo.ListAgentSessions(r.Context(), auth.User.ID)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "list_sessions_failed", "查询异步会话列表失败: "+err.Error())
		return
	}
	if list == nil {
		list = []model.AgentSession{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"object": "list",
		"data":   list,
	})
}

// handleAgentSessionsGet 实现 GET /v1/agents/sessions/{id}。
func (s *Server) handleAgentSessionsGet(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	sess, err := s.repo.GetAgentSession(r.Context(), auth.User.ID, strings.TrimSpace(r.PathValue("id")))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "session_not_found", "会话不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "get_session_failed", "查询异步会话失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

// handleAgentSessionsDelete 实现 DELETE /v1/agents/sessions/{id}。
func (s *Server) handleAgentSessionsDelete(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	sessionID := strings.TrimSpace(r.PathValue("id"))
	s.sessions.remove(sessionID)
	if err := s.repo.DeleteAgentSession(r.Context(), auth.User.ID, sessionID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "session_not_found", "会话不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "delete_session_failed", "删除异步会话失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":      sessionID,
		"object":  "agent.session",
		"deleted": true,
	})
}

// handleAgentSessionEventsPost 实现 POST /v1/agents/sessions/{id}/events，支持 input、steering 与 cancel 三种事件。
func (s *Server) handleAgentSessionEventsPost(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	sessionID := strings.TrimSpace(r.PathValue("id"))
	sess, err := s.repo.GetAgentSession(r.Context(), auth.User.ID, sessionID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "session_not_found", "会话不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "get_session_failed", "查询异步会话失败: "+err.Error())
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "read_body_failed", "读取请求体失败: "+err.Error())
		return
	}
	var req struct {
		Type    string          `json:"type"`
		Content string          `json:"content"`
		Input   json.RawMessage `json:"input"`
		FileIDs []string        `json:"file_ids"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_json", "请求体 JSON 格式错误: "+err.Error())
		return
	}
	var rawMap map[string]json.RawMessage
	_ = json.Unmarshal(rawBody, &rawMap)

	rt := s.sessions.getOrCreate(sessionID)

	switch strings.ToLower(strings.TrimSpace(req.Type)) {
	case "input":
		if rt.isRunning() || sess.Status == model.SessionRunning {
			writeOpenAIError(w, http.StatusConflict, "invalid_request_error", "session_running", "当前会话正在运行中，请使用 steering 中途插话或使用 cancel 取消当前任务")
			return
		}
		var inputMsgs []model.ChatMessage
		if len(strings.TrimSpace(string(req.Input))) > 0 && strings.TrimSpace(string(req.Input)) != "null" {
			inputMsgs, err = parseResponsesInput(req.Input)
			if err != nil {
				writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_input", err.Error())
				return
			}
		} else if strings.TrimSpace(req.Content) != "" {
			inputMsgs = []model.ChatMessage{{Role: "user", Content: mustJSONString(req.Content)}}
		} else {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "missing_content", "input 事件必须提供 content 或 input 字段")
			return
		}

		agentCtx, err := s.resolveAgentContext(r.Context(), auth, sess.AgentID, sess.Model)
		if err != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_agent", err.Error())
			return
		}
		resolvedEnv, envErr := s.resolveRequestSandboxEnvWithAgent(r.Context(), auth.User.ID, r, rawMap, agentCtx.AgentEnv)
		if envErr != nil {
			writeOpenAIError(w, envErr.Status, envErr.Type, envErr.Code, envErr.Message)
			return
		}

		turnID, startErr := s.startAgentSessionTurn(
			sess,
			auth,
			inputMsgs,
			dedupeNonEmptyStrings(req.FileIDs),
			resolvedEnv,
			agentCtx.Skills,
			s.resolvePublicBaseURL(r),
		)
		if startErr != nil {
			writeOpenAIError(w, http.StatusConflict, "invalid_request_error", "session_running", startErr.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"status":     "accepted",
			"session_id": sessionID,
			"turn_id":    turnID,
		})

	case "steering":
		text := strings.TrimSpace(req.Content)
		if text == "" && len(req.Input) > 0 {
			text = strings.TrimSpace(extractJSONStringOrText(req.Input))
		}
		if text == "" {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "missing_content", "steering 事件必须提供非空的插话内容")
			return
		}
		turnID, ok := rt.enqueueSteering(text)
		if !ok {
			writeOpenAIError(w, http.StatusConflict, "invalid_request_error", "session_not_running", "当前会话未在运行中，请直接发送 input 事件启动新一轮执行")
			return
		}
		ev, err := s.emitSessionEvent(rt, sessionID, turnID, "steering.queued", map[string]any{
			"content": text,
		})
		if err != nil {
			writeOpenAIError(w, http.StatusInternalServerError, "server_error", "append_event_failed", "记录插话事件失败: "+err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"status":     "queued",
			"session_id": sessionID,
			"turn_id":    turnID,
			"seq":        ev.Seq,
		})

	case "cancel":
		wasRunning := rt.cancelTurn()
		writeJSON(w, http.StatusOK, map[string]any{
			"status":     "cancelling",
			"session_id": sessionID,
			"cancelled":  wasRunning,
		})

	default:
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_event_type", "不支持的事件类型，仅支持 input、steering、cancel")
	}
}

// handleAgentSessionEventsGet 实现 GET /v1/agents/sessions/{id}/events，支持游标分页查询与 SSE 断线无损续传。
func (s *Server) handleAgentSessionEventsGet(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	sessionID := strings.TrimSpace(r.PathValue("id"))
	sess, err := s.repo.GetAgentSession(r.Context(), auth.User.ID, sessionID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "session_not_found", "会话不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "get_session_failed", "查询异步会话失败: "+err.Error())
		return
	}

	afterSeq := int64(0)
	if rawAfter := strings.TrimSpace(r.URL.Query().Get("after_seq")); rawAfter != "" {
		if v, pErr := strconv.ParseInt(rawAfter, 10, 64); pErr == nil && v >= 0 {
			afterSeq = v
		}
	} else if rawLastID := strings.TrimSpace(r.Header.Get("Last-Event-ID")); rawLastID != "" {
		if v, pErr := strconv.ParseInt(rawLastID, 10, 64); pErr == nil && v >= 0 {
			afterSeq = v
		}
	}

	streamParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("stream")))
	wantsStream := streamParam == "true" ||
		(streamParam != "false" && strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream"))
	follow := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("follow")), "true")

	if !wantsStream {
		events, err := s.repo.ListAgentSessionEventsAfter(r.Context(), sessionID, afterSeq, 1000)
		if err != nil {
			writeOpenAIError(w, http.StatusInternalServerError, "server_error", "list_events_failed", "查询会话事件失败: "+err.Error())
			return
		}
		if events == nil {
			events = []model.AgentSessionEvent{}
		}
		lastSeq := sess.LastSeq
		if len(events) > 0 && events[len(events)-1].Seq > lastSeq {
			lastSeq = events[len(events)-1].Seq
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"object":     "list",
			"session_id": sessionID,
			"data":       events,
			"last_seq":   lastSeq,
		})
		return
	}

	// SSE 流式断线续传：先订阅内存广播再查询 DB 历史，彻底消除历史与实时切换窗口的漏事件竞态
	rt := s.sessions.getOrCreate(sessionID)
	subID, subCh := rt.subscribe()
	defer rt.unsubscribe(subID)

	sw := newSSEWriter(w)
	stopHeartbeat := sw.StartHeartbeat(r.Context(), time.Duration(s.cfg.Harness.SSEHeartbeatSeconds)*time.Second)
	defer stopHeartbeat()

	writeSessionSSE := func(ev model.AgentSessionEvent) error {
		b, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		sw.mu.Lock()
		defer sw.mu.Unlock()
		if sw.closed {
			return io.EOF
		}
		if _, err := fmt.Fprintf(sw.w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, ev.Type, b); err != nil {
			return err
		}
		if sw.flusher != nil {
			sw.flusher.Flush()
		}
		return nil
	}

	lastSentSeq := afterSeq
	history, err := s.repo.ListAgentSessionEventsAfter(r.Context(), sessionID, lastSentSeq, 2000)
	if err != nil {
		return
	}
	for _, ev := range history {
		if ev.Seq <= lastSentSeq {
			continue
		}
		if err := writeSessionSSE(ev); err != nil {
			return
		}
		lastSentSeq = ev.Seq
	}

	if !follow && !rt.isRunning() {
		return
	}

	// 定时兜底检查，防止极少数边界下终态刚落盘而订阅通道未收到时长期挂起
	pollTicker := time.NewTicker(200 * time.Millisecond)
	defer pollTicker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev := <-subCh:
			if ev.Seq <= lastSentSeq {
				continue
			}
			// 若检测到序号间隙（例如慢消费者丢包），立刻从 DB 补齐缺失事件
			if ev.Seq > lastSentSeq+1 {
				gap, gErr := s.repo.ListAgentSessionEventsAfter(r.Context(), sessionID, lastSentSeq, 1000)
				if gErr == nil {
					for _, gev := range gap {
						if gev.Seq <= lastSentSeq {
							continue
						}
						if err := writeSessionSSE(gev); err != nil {
							return
						}
						lastSentSeq = gev.Seq
						if isTerminalSessionEvent(gev.Type) && !follow {
							return
						}
					}
					continue
				}
			}
			if err := writeSessionSSE(ev); err != nil {
				return
			}
			lastSentSeq = ev.Seq
			if isTerminalSessionEvent(ev.Type) && !follow {
				return
			}
		case <-pollTicker.C:
			if !follow && !rt.isRunning() {
				// 退出前再从数据库捞一次尾部事件，保证最后的 turn.completed / turn.cancelled 绝不遗漏
				tail, tErr := s.repo.ListAgentSessionEventsAfter(r.Context(), sessionID, lastSentSeq, 1000)
				if tErr == nil {
					for _, tev := range tail {
						if tev.Seq <= lastSentSeq {
							continue
						}
						if err := writeSessionSSE(tev); err != nil {
							return
						}
						lastSentSeq = tev.Seq
					}
				}
				return
			}
		}
	}
}
