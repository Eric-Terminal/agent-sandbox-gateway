package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

const (
	// maxUploadFileBytes 限制单次文件上传体积上限为 50MB。
	maxUploadFileBytes = 50 * 1024 * 1024
)

type openAIFileObject struct {
	ID        string `json:"id"`
	Object    string `json:"object"`
	Bytes     int64  `json:"bytes"`
	CreatedAt int64  `json:"created_at"`
	Filename  string `json:"filename"`
	Purpose   string `json:"purpose"`
}

func toOpenAIFileObject(f model.UserFile) openAIFileObject {
	return openAIFileObject{
		ID:        f.ID,
		Object:    "file",
		Bytes:     f.Bytes,
		CreatedAt: f.CreatedAt.Unix(),
		Filename:  f.Filename,
		Purpose:   f.Purpose,
	}
}

type openAIContainerObject struct {
	ID        string `json:"id"`
	Object    string `json:"object"`
	Name      string `json:"name,omitempty"`
	Status    string `json:"status"`
	CreatedAt int64  `json:"created_at"`
}

func toOpenAIContainerObject(info model.SandboxInfo, name string) openAIContainerObject {
	if name == "" {
		name = info.ContainerName
	}
	return openAIContainerObject{
		ID:        info.ID,
		Object:    "container",
		Name:      name,
		Status:    string(info.State),
		CreatedAt: info.CreatedAt.Unix(),
	}
}

// sanitizeUploadFilename 清洗客户端传入的上传文件名，消除路径分隔符、目录穿越与控制字符。
func sanitizeUploadFilename(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.ReplaceAll(raw, "\\", "/")
	raw = strings.ReplaceAll(raw, "\x00", "")
	base := path.Base(raw)
	base = strings.TrimSpace(base)
	if base == "" || base == "." || base == ".." || base == "/" {
		return "upload_" + randomHex(4) + ".bin"
	}
	// 防止前导点隐藏系统文件或出现奇怪的控制字符
	var b strings.Builder
	b.Grow(len(base))
	for _, r := range base {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			b.WriteByte('_')
			continue
		}
		b.WriteRune(r)
	}
	clean := strings.TrimSpace(b.String())
	if clean == "" || clean == "." || clean == ".." {
		return "upload_" + randomHex(4) + ".bin"
	}
	return clean
}

// handleFilesUpload 实现 OpenAI POST /v1/files，将用户上传文件安全落盘并登记至数据库。
func (s *Server) handleFilesUpload(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxUploadFileBytes+2*1024*1024)
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_multipart", "解析上传表单失败: "+err.Error())
		return
	}

	srcFile, header, err := r.FormFile("file")
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "missing_file", "缺少 multipart 字段 file")
		return
	}
	defer srcFile.Close()

	purpose := strings.TrimSpace(r.FormValue("purpose"))
	if purpose == "" {
		purpose = "assistants"
	}
	filename := sanitizeUploadFilename(header.Filename)
	fileID := "file_" + randomHex(12)

	baseDir := strings.TrimSpace(s.cfg.DataDir)
	if baseDir == "" {
		baseDir = "./data"
	}
	userDir := filepath.Join(baseDir, "files", strconv.FormatInt(auth.User.ID, 10))
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "mkdir_failed", "创建用户文件目录失败: "+err.Error())
		return
	}
	storagePath := filepath.Join(userDir, fileID)

	dst, err := os.OpenFile(storagePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "create_file_failed", "创建持久化文件失败: "+err.Error())
		return
	}

	written, copyErr := io.Copy(dst, io.LimitReader(srcFile, maxUploadFileBytes+1))
	closeErr := dst.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(storagePath)
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "write_file_failed", "写入上传文件失败")
		return
	}
	if written > maxUploadFileBytes {
		_ = os.Remove(storagePath)
		writeOpenAIError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "file_too_large", "上传文件体积超过 50MB 上限")
		return
	}

	rec, err := s.repo.CreateUserFile(r.Context(), &model.UserFile{
		ID:          fileID,
		UserID:      auth.User.ID,
		Filename:    filename,
		Purpose:     purpose,
		Bytes:       written,
		StoragePath: storagePath,
		CreatedAt:   time.Now(),
	})
	if err != nil {
		_ = os.Remove(storagePath)
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "save_file_record_failed", "保存文件元数据失败: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, toOpenAIFileObject(*rec))
}

// handleFilesList 实现 GET /v1/files，返回当前用户的文件列表。
func (s *Server) handleFilesList(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	files, err := s.repo.ListUserFiles(r.Context(), auth.User.ID)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "list_files_failed", "查询文件列表失败: "+err.Error())
		return
	}
	data := make([]openAIFileObject, 0, len(files))
	for _, f := range files {
		data = append(data, toOpenAIFileObject(f))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"object": "list",
		"data":   data,
	})
}

// handleFilesGet 实现 GET /v1/files/{id}，查询单个文件元数据。
func (s *Server) handleFilesGet(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	fileID := strings.TrimSpace(r.PathValue("id"))
	f, err := s.repo.GetUserFile(r.Context(), auth.User.ID, fileID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "file_not_found", "文件不存在或无权访问")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "get_file_failed", "查询文件信息失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, toOpenAIFileObject(*f))
}

// handleFilesContent 实现 GET /v1/files/{id}/content，流式下载用户文件原始内容。
func (s *Server) handleFilesContent(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	fileID := strings.TrimSpace(r.PathValue("id"))
	fMeta, err := s.repo.GetUserFile(r.Context(), auth.User.ID, fileID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "file_not_found", "文件不存在或无权访问")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "get_file_failed", "查询文件信息失败: "+err.Error())
		return
	}

	f, err := os.Open(fMeta.StoragePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "file_content_missing", "磁盘上的文件内容已不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "open_file_failed", "打开文件失败: "+err.Error())
		return
	}
	defer f.Close()

	ct := detectArtifactContentType(fMeta.Filename, f)
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if disp := mime.FormatMediaType("attachment", map[string]string{"filename": fMeta.Filename}); disp != "" {
		w.Header().Set("Content-Disposition", disp)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

// handleFilesDelete 实现 DELETE /v1/files/{id}，删除数据库记录并清理宿主机磁盘文件。
func (s *Server) handleFilesDelete(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	fileID := strings.TrimSpace(r.PathValue("id"))
	deleted, err := s.repo.DeleteUserFile(r.Context(), auth.User.ID, fileID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "file_not_found", "文件不存在或无权删除")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "delete_file_failed", "删除文件记录失败: "+err.Error())
		return
	}
	if deleted != nil && strings.TrimSpace(deleted.StoragePath) != "" {
		_ = os.Remove(deleted.StoragePath)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":      fileID,
		"object":  "file",
		"deleted": true,
	})
}

// copyUserFileToSandbox 将用户文件库中的指定文件流式安全拷贝至沙箱 /workspace 相对路径。
func (s *Server) copyUserFileToSandbox(
	ctx context.Context,
	userID int64,
	sandboxID string,
	fileID string,
	customRelPath string,
) (cleanPath string, written int64, err error) {
	fMeta, err := s.repo.GetUserFile(ctx, userID, strings.TrimSpace(fileID))
	if err != nil {
		return "", 0, err
	}
	f, err := os.Open(fMeta.StoragePath)
	if err != nil {
		return "", 0, fmt.Errorf("打开用户文件 %s 失败: %w", fileID, err)
	}
	defer f.Close()

	relPath := strings.TrimSpace(customRelPath)
	if relPath == "" {
		relPath = "uploads/" + sanitizeUploadFilename(fMeta.Filename)
	}
	written, cleanPath, err = s.sbx.WriteStreamFile(ctx, sandboxID, relPath, f, maxUploadFileBytes)
	if err != nil {
		return "", 0, err
	}
	return cleanPath, written, nil
}

// ensureUserOwnsSandbox 校验指定沙箱（容器）是否存在且归属当前用户。
func (s *Server) ensureUserOwnsSandbox(ctx context.Context, userID int64, containerID string) (*model.SandboxInfo, error) {
	containerID = strings.TrimSpace(containerID)
	if containerID == "" {
		return nil, sandbox.ErrSandboxNotFound
	}
	if list, err := s.sbx.ListByUser(ctx, userID); err == nil {
		for i := range list {
			if list[i].ID == containerID {
				info := list[i]
				return &info, nil
			}
		}
	}
	if info, err := s.repo.GetSandbox(ctx, containerID); err == nil && info != nil && info.UserID == userID {
		return info, nil
	}
	return nil, sandbox.ErrSandboxNotFound
}

// handleContainersCreate 实现 OpenAI POST /v1/containers，创建隔离沙箱并按需导入初始 file_ids。
func (s *Server) handleContainersCreate(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}

	var req struct {
		Name    string   `json:"name"`
		FileIDs []string `json:"file_ids"`
	}
	if r.Body != nil {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "read_body_failed", "读取请求体失败: "+err.Error())
			return
		}
		if len(strings.TrimSpace(string(body))) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_json", "请求体 JSON 格式错误: "+err.Error())
				return
			}
		}
	}

	info, err := s.sbx.Acquire(r.Context(), auth.User.ID, auth.User.MaxConcurrentSandboxes, "")
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, sandbox.ErrQuotaExceeded) {
			status = http.StatusTooManyRequests
		}
		writeOpenAIError(w, status, "sandbox_error", "container_create_failed", "创建沙箱容器失败: "+err.Error())
		return
	}

	for _, fid := range req.FileIDs {
		fid = strings.TrimSpace(fid)
		if fid == "" {
			continue
		}
		if _, _, err := s.copyUserFileToSandbox(r.Context(), auth.User.ID, info.ID, fid, ""); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrNotFound) {
				status = http.StatusNotFound
			}
			writeOpenAIError(w, status, "invalid_request_error", "copy_file_failed", fmt.Sprintf("导入文件 %s 至容器失败: %v", fid, err))
			return
		}
	}

	writeJSON(w, http.StatusOK, toOpenAIContainerObject(*info, strings.TrimSpace(req.Name)))
}

// handleContainersList 实现 GET /v1/containers，返回当前用户的沙箱列表。
func (s *Server) handleContainersList(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	list, err := s.sbx.ListByUser(r.Context(), auth.User.ID)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "list_containers_failed", "查询容器列表失败: "+err.Error())
		return
	}
	data := make([]openAIContainerObject, 0, len(list))
	for _, info := range list {
		data = append(data, toOpenAIContainerObject(info, ""))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"object": "list",
		"data":   data,
	})
}

// handleContainersGet 实现 GET /v1/containers/{id}。
func (s *Server) handleContainersGet(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	containerID := strings.TrimSpace(r.PathValue("id"))
	info, err := s.ensureUserOwnsSandbox(r.Context(), auth.User.ID, containerID)
	if err != nil {
		writeOpenAIError(w, http.StatusNotFound, "not_found_error", "container_not_found", "容器不存在或无权访问")
		return
	}
	writeJSON(w, http.StatusOK, toOpenAIContainerObject(*info, ""))
}

// handleContainersDelete 实现 DELETE /v1/containers/{id}，物理销毁指定沙箱容器。
func (s *Server) handleContainersDelete(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	containerID := strings.TrimSpace(r.PathValue("id"))
	if _, err := s.ensureUserOwnsSandbox(r.Context(), auth.User.ID, containerID); err != nil {
		writeOpenAIError(w, http.StatusNotFound, "not_found_error", "container_not_found", "容器不存在或无权访问")
		return
	}
	if err := s.sbx.Destroy(r.Context(), auth.User.ID, containerID); err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "delete_container_failed", "销毁容器失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":      containerID,
		"object":  "container",
		"deleted": true,
	})
}

// handleContainerFilesUpload 实现 POST /v1/containers/{id}/files，同时兼容 multipart 直接上传与 JSON file_id 导入。
func (s *Server) handleContainerFilesUpload(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	containerID := strings.TrimSpace(r.PathValue("id"))
	if _, err := s.ensureUserOwnsSandbox(r.Context(), auth.User.ID, containerID); err != nil {
		writeOpenAIError(w, http.StatusNotFound, "not_found_error", "container_not_found", "容器不存在或无权访问")
		return
	}

	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, maxUploadFileBytes+2*1024*1024)
		if err := r.ParseMultipartForm(16 << 20); err != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_multipart", "解析上传表单失败: "+err.Error())
			return
		}
		src, header, err := r.FormFile("file")
		if err != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "missing_file", "缺少 multipart 字段 file")
			return
		}
		defer src.Close()

		relPath := strings.TrimSpace(r.FormValue("path"))
		if relPath == "" {
			relPath = "uploads/" + sanitizeUploadFilename(header.Filename)
		}
		written, cleanPath, err := s.sbx.WriteStreamFile(r.Context(), containerID, relPath, src, maxUploadFileBytes)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, sandbox.ErrPathEscape) {
				status = http.StatusBadRequest
			}
			writeOpenAIError(w, status, "invalid_request_error", "write_container_file_failed", "写入容器文件失败: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id":           cleanPath,
			"object":       "container.file",
			"container_id": containerID,
			"path":         cleanPath,
			"bytes":        written,
			"created_at":   time.Now().Unix(),
		})
		return
	}

	var req struct {
		FileID string `json:"file_id"`
		Path   string `json:"path"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_json", "请求体必须为 JSON 或 multipart/form-data: "+err.Error())
		return
	}
	if strings.TrimSpace(req.FileID) == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "missing_file_id", "缺少 file_id 参数")
		return
	}
	cleanPath, written, err := s.copyUserFileToSandbox(r.Context(), auth.User.ID, containerID, req.FileID, req.Path)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, sandbox.ErrPathEscape) {
			status = http.StatusBadRequest
		}
		writeOpenAIError(w, status, "invalid_request_error", "copy_container_file_failed", "导入文件到容器失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":           cleanPath,
		"object":       "container.file",
		"container_id": containerID,
		"path":         cleanPath,
		"bytes":        written,
		"created_at":   time.Now().Unix(),
	})
}

// handleContainerFilesList 实现 GET /v1/containers/{id}/files，列出容器工作区文件。
func (s *Server) handleContainerFilesList(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	containerID := strings.TrimSpace(r.PathValue("id"))
	if _, err := s.ensureUserOwnsSandbox(r.Context(), auth.User.ID, containerID); err != nil {
		writeOpenAIError(w, http.StatusNotFound, "not_found_error", "container_not_found", "容器不存在或无权访问")
		return
	}
	subDir := strings.TrimSpace(r.URL.Query().Get("path"))
	if subDir == "" {
		subDir = strings.TrimSpace(r.URL.Query().Get("dir"))
	}
	entries, err := s.sbx.ListFiles(r.Context(), containerID, subDir)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, sandbox.ErrPathEscape) {
			status = http.StatusBadRequest
		}
		writeOpenAIError(w, status, "invalid_request_error", "list_container_files_failed", "列出容器文件失败: "+err.Error())
		return
	}

	type containerFileItem struct {
		ID          string    `json:"id"`
		Object      string    `json:"object"`
		ContainerID string    `json:"container_id"`
		Path        string    `json:"path"`
		Bytes       int64     `json:"bytes"`
		Size        int64     `json:"size"`
		IsDir       bool      `json:"is_dir"`
		CreatedAt   int64     `json:"created_at"`
		ModifiedAt  time.Time `json:"modified_at"`
	}
	data := make([]containerFileItem, 0, len(entries))
	for _, e := range entries {
		data = append(data, containerFileItem{
			ID:          e.Path,
			Object:      "container.file",
			ContainerID: containerID,
			Path:        e.Path,
			Bytes:       e.Size,
			Size:        e.Size,
			IsDir:       e.IsDir,
			CreatedAt:   e.ModifiedAt.Unix(),
			ModifiedAt:  e.ModifiedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"object": "list",
		"data":   data,
	})
}

// handleContainerFilesContent 实现 GET /v1/containers/{id}/files/content?path=...，流式下载容器内文件。
func (s *Server) handleContainerFilesContent(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	containerID := strings.TrimSpace(r.PathValue("id"))
	if _, err := s.ensureUserOwnsSandbox(r.Context(), auth.User.ID, containerID); err != nil {
		writeOpenAIError(w, http.StatusNotFound, "not_found_error", "container_not_found", "容器不存在或无权访问")
		return
	}
	cleanPath, err := normalizeArtifactRelPath(r.URL.Query().Get("path"))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_path", err.Error())
		return
	}
	hostPath, _, err := s.sbx.ResolveSafeArtifactPath(r.Context(), containerID, cleanPath)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, sandbox.ErrPathEscape) {
			status = http.StatusForbidden
		} else if errors.Is(err, os.ErrNotExist) || errors.Is(err, sandbox.ErrSandboxNotFound) {
			status = http.StatusNotFound
		}
		writeOpenAIError(w, status, "invalid_request_error", "resolve_container_file_failed", "读取容器文件失败: "+err.Error())
		return
	}

	f, err := os.Open(hostPath)
	if err != nil {
		writeOpenAIError(w, http.StatusNotFound, "not_found_error", "file_not_found", "目标文件不存在")
		return
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "not_a_file", "目标路径不是普通文件")
		return
	}

	fileName := filepath.Base(cleanPath)
	ct := detectArtifactContentType(fileName, f)
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if isActiveWebContent(fileName, ct) {
		w.Header().Set("Content-Security-Policy", "sandbox")
	}
	if disp := mime.FormatMediaType("attachment", map[string]string{"filename": fileName}); disp != "" {
		w.Header().Set("Content-Disposition", disp)
	}
	http.ServeContent(w, r, fileName, fi.ModTime(), f)
}

// handleContainerFilesDelete 实现 DELETE /v1/containers/{id}/files?path=...，删除容器内文件或目录。
func (s *Server) handleContainerFilesDelete(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	containerID := strings.TrimSpace(r.PathValue("id"))
	if _, err := s.ensureUserOwnsSandbox(r.Context(), auth.User.ID, containerID); err != nil {
		writeOpenAIError(w, http.StatusNotFound, "not_found_error", "container_not_found", "容器不存在或无权访问")
		return
	}
	cleanPath, err := normalizeArtifactRelPath(r.URL.Query().Get("path"))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_path", err.Error())
		return
	}
	if err := s.sbx.DeleteFile(r.Context(), containerID, cleanPath); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, sandbox.ErrPathEscape) {
			status = http.StatusForbidden
		} else if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
		}
		writeOpenAIError(w, status, "invalid_request_error", "delete_container_file_failed", "删除容器文件失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":    cleanPath,
		"object":  "container.file",
		"deleted": true,
	})
}
