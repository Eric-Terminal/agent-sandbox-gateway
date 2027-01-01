package harness

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
)

// handleArtifactDownload 校验短效 HMAC-SHA256 签名并安全流式输出沙箱工作区内的导出产物。
// 对可能携带脚本的 HTML/SVG 等格式强制以附件下载，防范网关域名下的存储型 XSS。
func (s *Server) handleArtifactDownload(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.PathValue("token"))
	rawRelPath := r.PathValue("path")
	if token == "" || strings.TrimSpace(rawRelPath) == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_artifact_url", "产物下载链接缺少签名或文件路径")
		return
	}

	cleanRelPath, err := normalizeArtifactRelPath(rawRelPath)
	if err != nil {
		writeOpenAIError(w, http.StatusForbidden, "permission_error", "invalid_artifact_path", "非法的文件路径")
		return
	}

	sandboxID, err := s.vault.VerifyArtifact(token, cleanRelPath, time.Now())
	if err != nil {
		writeOpenAIError(w, http.StatusForbidden, "permission_error", "invalid_or_expired_signature", "产物下载签名无效或已过期")
		return
	}

	hostPath, _, err := s.sbx.ResolveSafeArtifactPath(r.Context(), sandboxID, cleanRelPath)
	if err != nil {
		switch {
		case errors.Is(err, sandbox.ErrPathEscape):
			writeOpenAIError(w, http.StatusForbidden, "permission_error", "path_escape", err.Error())
		case errors.Is(err, sandbox.ErrSandboxNotFound), errors.Is(err, os.ErrNotExist):
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "artifact_not_found", "导出产物不存在或沙箱已清理")
		default:
			writeOpenAIError(w, http.StatusInternalServerError, "server_error", "resolve_artifact_failed", "定位产物文件失败: "+err.Error())
		}
		return
	}

	f, err := os.Open(hostPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "artifact_not_found", "导出产物文件不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "open_artifact_failed", "读取产物文件失败: "+err.Error())
		return
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		writeOpenAIError(w, http.StatusNotFound, "not_found_error", "artifact_not_file", "目标路径不是可下载的普通文件")
		return
	}

	fileName := filepath.Base(cleanRelPath)
	contentType := detectArtifactContentType(fileName, f)

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "private, max-age=300")

	forceDownload := r.URL.Query().Get("download") == "1"
	dispositionType := "inline"
	if forceDownload {
		dispositionType = "attachment"
	}
	if isActiveWebContent(fileName, contentType) {
		dispositionType = "attachment"
		w.Header().Set("Content-Security-Policy", "sandbox")
	}
	disposition := mime.FormatMediaType(dispositionType, map[string]string{"filename": fileName})
	if disposition != "" {
		w.Header().Set("Content-Disposition", disposition)
	}

	http.ServeContent(w, r, fileName, fi.ModTime(), f)
}

func detectArtifactContentType(fileName string, f *os.File) string {
	ext := strings.ToLower(filepath.Ext(fileName))
	if ext != "" {
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
	}
	buf := make([]byte, 512)
	n, _ := f.Read(buf)
	_, _ = f.Seek(0, io.SeekStart)
	if n > 0 {
		return http.DetectContentType(buf[:n])
	}
	return "application/octet-stream"
}

// isActiveWebContent 判定文件类型是否可能在浏览器内联渲染时执行脚本（HTML/SVG/XML/JS），需要强制附件下载。
func isActiveWebContent(fileName, contentType string) bool {
	ext := strings.ToLower(filepath.Ext(fileName))
	switch ext {
	case ".html", ".htm", ".xhtml", ".svg", ".svgz", ".xml", ".js", ".mjs", ".swf":
		return true
	}
	ct := strings.ToLower(contentType)
	return strings.Contains(ct, "text/html") ||
		strings.Contains(ct, "image/svg") ||
		strings.Contains(ct, "application/xhtml") ||
		strings.Contains(ct, "javascript") ||
		strings.Contains(ct, "application/xml") ||
		strings.Contains(ct, "text/xml")
}
