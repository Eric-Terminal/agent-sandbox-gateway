package harness

import (
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
)

const (
	// maxMarkdownPreviewBytes 限制服务端 Markdown 转 HTML 预览的最大文件体积，防止超大文本占用过多内存。
	maxMarkdownPreviewBytes = 4 * 1024 * 1024
	// previewHTMLSandboxCSP 强沙箱策略：不携带 allow-same-origin，将页面置入不透明唯一源 (Origin: null)，
	// 既允许 ECharts / Plotly / Canvas / SVG 交互脚本正常运行，又从浏览器内核层面彻底隔离网关 Cookie 与控制面权限。
	previewHTMLSandboxCSP = "sandbox allow-scripts allow-forms allow-popups allow-modals; base-uri 'none'"
	// previewMarkdownSandboxCSP Markdown 服务端渲染页只读隔离策略：禁用脚本且隔离 Origin。
	previewMarkdownSandboxCSP = "sandbox; default-src 'none'; img-src * data:; style-src 'unsafe-inline'; base-uri 'none'"
	// previewStaticSandboxCSP 图片、PDF 与纯文本/代码预览隔离策略。
	previewStaticSandboxCSP = "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'"
)

// handleArtifactPreview 提供 HTML、SVG、Markdown、图片、PDF 与代码文件的安全隔离在线预览。
func (s *Server) handleArtifactPreview(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.PathValue("token"))
	rawRelPath := r.PathValue("path")
	if token == "" || strings.TrimSpace(rawRelPath) == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_artifact_url", "产物预览链接缺少签名或文件路径")
		return
	}

	cleanRelPath, err := normalizeArtifactRelPath(rawRelPath)
	if err != nil {
		writeOpenAIError(w, http.StatusForbidden, "permission_error", "invalid_artifact_path", "非法的文件路径")
		return
	}

	sandboxID, err := s.vault.VerifyArtifact(token, cleanRelPath, time.Now())
	if err != nil {
		writeOpenAIError(w, http.StatusForbidden, "permission_error", "invalid_or_expired_signature", "产物预览签名无效或已过期")
		return
	}

	hostPath, _, err := s.sbx.ResolveSafeArtifactPath(r.Context(), sandboxID, cleanRelPath)
	if err != nil {
		switch {
		case errors.Is(err, sandbox.ErrPathEscape):
			writeOpenAIError(w, http.StatusForbidden, "permission_error", "path_escape", err.Error())
		case errors.Is(err, sandbox.ErrSandboxNotFound), errors.Is(err, os.ErrNotExist):
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "artifact_not_found", "预览产物不存在或沙箱已清理")
		default:
			writeOpenAIError(w, http.StatusInternalServerError, "server_error", "resolve_artifact_failed", "定位产物文件失败: "+err.Error())
		}
		return
	}

	f, err := os.Open(hostPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "artifact_not_found", "预览产物文件不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "open_artifact_failed", "读取产物文件失败: "+err.Error())
		return
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		writeOpenAIError(w, http.StatusNotFound, "not_found_error", "artifact_not_file", "目标路径不是可预览的普通文件")
		return
	}

	fileName := filepath.Base(cleanRelPath)
	ext := strings.ToLower(filepath.Ext(fileName))
	contentType := detectArtifactContentType(fileName, f)

	// 公共安全响应头：禁止 MIME 嗅探、禁止泄漏 Referrer 中的签名 Token、私有短缓存。
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "private, max-age=300")

	if disposition := mime.FormatMediaType("inline", map[string]string{"filename": fileName}); disposition != "" {
		w.Header().Set("Content-Disposition", disposition)
	}

	// 1. Markdown 文件（未带 ?raw=1）：纯服务端转义渲染为自适应深浅色只读 HTML 页面。
	if (ext == ".md" || ext == ".markdown") && r.URL.Query().Get("raw") != "1" && fi.Size() <= maxMarkdownPreviewBytes {
		rawBytes, readErr := io.ReadAll(io.LimitReader(f, maxMarkdownPreviewBytes+1))
		if readErr == nil && len(rawBytes) <= maxMarkdownPreviewBytes {
			downloadURL := buildArtifactDownloadURL("", token, cleanRelPath) + "?download=1"
			rendered := renderMarkdownPreviewHTML(fileName, string(rawBytes), downloadURL)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", previewMarkdownSandboxCSP)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, rendered)
			return
		}
		_, _ = f.Seek(0, io.SeekStart)
	}

	// 2. HTML / SVG 等网页与交互式图表：强沙箱内联渲染（不含 allow-same-origin）。
	if isInteractiveWebPreview(ext, contentType) {
		switch ext {
		case ".svg":
			w.Header().Set("Content-Type", "image/svg+xml")
		case ".xhtml":
			w.Header().Set("Content-Type", "application/xhtml+xml; charset=utf-8")
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
		w.Header().Set("Content-Security-Policy", previewHTMLSandboxCSP)
		http.ServeContent(w, r, fileName, fi.ModTime(), f)
		return
	}

	// 3. 图片与 PDF：保留原 MIME 类型直接在线内联查看。
	if isInlineMediaPreview(ext, contentType) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Security-Policy", previewStaticSandboxCSP)
		http.ServeContent(w, r, fileName, fi.ModTime(), f)
		return
	}

	// 4. 代码、JSON、CSV、纯文本及 ?raw=1 的 Markdown：统一作为 text/plain; charset=utf-8 内联预览。
	if isPlainTextPreview(ext, contentType) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Security-Policy", previewStaticSandboxCSP)
		http.ServeContent(w, r, fileName, fi.ModTime(), f)
		return
	}

	// 5. 其他未知二进制类型：保持原 MIME 与只读沙箱策略。
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	http.ServeContent(w, r, fileName, fi.ModTime(), f)
}

func isInteractiveWebPreview(ext, contentType string) bool {
	switch ext {
	case ".html", ".htm", ".xhtml", ".svg":
		return true
	}
	ct := strings.ToLower(contentType)
	return strings.Contains(ct, "text/html") ||
		strings.Contains(ct, "application/xhtml") ||
		strings.Contains(ct, "image/svg")
}

func isInlineMediaPreview(ext, contentType string) bool {
	switch ext {
	case ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".ico", ".avif", ".pdf":
		return true
	}
	ct := strings.ToLower(contentType)
	return (strings.HasPrefix(ct, "image/") && !strings.Contains(ct, "svg")) ||
		strings.Contains(ct, "application/pdf")
}

func isPlainTextPreview(ext, contentType string) bool {
	switch ext {
	case ".txt", ".md", ".markdown", ".json", ".jsonl", ".csv", ".tsv", ".xml", ".yaml", ".yml",
		".toml", ".ini", ".cfg", ".conf", ".env", ".log", ".sql", ".sh", ".bash", ".zsh",
		".py", ".go", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".css", ".scss", ".less",
		".java", ".kt", ".c", ".h", ".cpp", ".hpp", ".rs", ".rb", ".php", ".swift", ".r", ".lua",
		".dockerfile", ".makefile", ".gitignore":
		return true
	}
	ct := strings.ToLower(contentType)
	return strings.HasPrefix(ct, "text/") ||
		strings.Contains(ct, "json") ||
		strings.Contains(ct, "xml") ||
		strings.Contains(ct, "javascript") ||
		strings.Contains(ct, "yaml")
}

// renderMarkdownPreviewHTML 使用纯服务端安全转义将 Markdown 渲染为自适应深浅色、零外部依赖的只读 HTML 页面。
func renderMarkdownPreviewHTML(fileName, mdText, downloadURL string) string {
	escapedTitle := html.EscapeString(fileName)
	escapedDownload := html.EscapeString(downloadURL)
	bodyHTML := renderMarkdownBody(mdText)

	var b strings.Builder
	b.Grow(len(bodyHTML) + 2048)
	b.WriteString(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>`)
	b.WriteString(escapedTitle)
	b.WriteString(`</title><style>
:root{color-scheme:light dark;--bg:#ffffff;--fg:#1f2328;--muted:#656d76;--border:#d0d7de;--code-bg:#f6f8fa;--bar-bg:#f6f8fa;--accent:#0969da}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#8b949e;--border:#30363d;--code-bg:#161b22;--bar-bg:#161b22;--accent:#58a6ff}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.68 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif}
.topbar{position:sticky;top:0;display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 24px;background:var(--bar-bg);border-bottom:1px solid var(--border)}
.topbar .name{font-weight:600;font-size:14px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.topbar a.btn{flex-shrink:0;text-decoration:none;font-size:13px;padding:6px 12px;border-radius:6px;border:1px solid var(--border);color:var(--fg);background:var(--bg)}
.topbar a.btn:hover{border-color:var(--accent);color:var(--accent)}
main{max-width:900px;margin:0 auto;padding:28px 24px 64px}
h1,h2,h3,h4,h5,h6{margin:1.4em 0 .6em;line-height:1.3;font-weight:600}
h1{font-size:1.9em;padding-bottom:.3em;border-bottom:1px solid var(--border)}
h2{font-size:1.45em;padding-bottom:.25em;border-bottom:1px solid var(--border)}
p{margin:.75em 0}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
img{max-width:100%;height:auto;border-radius:6px}
pre{background:var(--code-bg);border:1px solid var(--border);border-radius:8px;padding:14px 16px;overflow-x:auto;font:13.5px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
code{background:var(--code-bg);padding:2px 6px;border-radius:4px;font:13.5px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
pre code{background:transparent;padding:0}
blockquote{margin:1em 0;padding:4px 16px;border-left:4px solid var(--border);color:var(--muted)}
ul,ol{padding-left:1.6em;margin:.6em 0}
li{margin:.25em 0}
hr{border:none;border-top:1px solid var(--border);margin:1.6em 0}
table{width:100%;border-collapse:collapse;margin:1em 0;display:block;overflow-x:auto}
th,td{border:1px solid var(--border);padding:8px 12px;text-align:left}
th{background:var(--code-bg);font-weight:600}
</style></head><body><header class="topbar"><div class="name">`)
	b.WriteString(escapedTitle)
	b.WriteString(`</div><a class="btn" href="`)
	b.WriteString(escapedDownload)
	b.WriteString(`" download>下载原文件</a></header><main>`)
	b.WriteString(bodyHTML)
	b.WriteString(`</main></body></html>`)
	return b.String()
}

var (
	reOrderedList   = regexp.MustCompile(`^\s*\d+\.\s+(.*)$`)
	reUnorderedList = regexp.MustCompile(`^\s*[-*+]\s+(.*)$`)
	reTableSepCell  = regexp.MustCompile(`^:?-{3,}:?$`)
	reInlineCode    = regexp.MustCompile("`([^`]+)`")
	reInlineImg     = regexp.MustCompile(`!\[([^\]]*)\]\(([^)\s]+)\)`)
	reInlineLink    = regexp.MustCompile(`\[([^\]]+)\]\(([^)\s]+)\)`)
	reInlineBold    = regexp.MustCompile(`\*\*([^*]+)\*\*`)
	reInlineStrike  = regexp.MustCompile(`~~([^~]+)~~`)
	reInlineItalic  = regexp.MustCompile(`\*([^*]+)\*`)
)

func renderMarkdownBody(md string) string {
	md = strings.ReplaceAll(md, "\r\n", "\n")
	md = strings.ReplaceAll(md, "\r", "\n")
	lines := strings.Split(md, "\n")

	var out strings.Builder
	var paraLines []string
	flushPara := func() {
		if len(paraLines) == 0 {
			return
		}
		out.WriteString("<p>")
		for i, pl := range paraLines {
			if i > 0 {
				out.WriteString("<br>")
			}
			out.WriteString(renderInlineMarkdown(pl))
		}
		out.WriteString("</p>\n")
		paraLines = paraLines[:0]
	}

	i := 0
	for i < len(lines) {
		line := lines[i]
		trimmed := strings.TrimSpace(line)

		if trimmed == "" {
			flushPara()
			i++
			continue
		}

		// 围栏代码块
		if strings.HasPrefix(trimmed, "```") {
			flushPara()
			lang := strings.TrimSpace(strings.TrimPrefix(trimmed, "```"))
			var codeBuf strings.Builder
			i++
			for i < len(lines) {
				if strings.HasPrefix(strings.TrimSpace(lines[i]), "```") {
					i++
					break
				}
				codeBuf.WriteString(lines[i])
				codeBuf.WriteByte('\n')
				i++
			}
			if lang != "" {
				out.WriteString(fmt.Sprintf(`<pre><code class="language-%s">`, html.EscapeString(lang)))
			} else {
				out.WriteString("<pre><code>")
			}
			out.WriteString(html.EscapeString(codeBuf.String()))
			out.WriteString("</code></pre>\n")
			continue
		}

		// 标题 (# ~ ######)
		if level, text, ok := parseMarkdownHeading(trimmed); ok {
			flushPara()
			out.WriteString(fmt.Sprintf("<h%d>%s</h%d>\n", level, renderInlineMarkdown(text), level))
			i++
			continue
		}

		// 水平分割线
		if trimmed == "---" || trimmed == "***" || trimmed == "___" {
			flushPara()
			out.WriteString("<hr>\n")
			i++
			continue
		}

		// 表格（表头 + 分隔行）
		if i+1 < len(lines) && isMarkdownTableRow(trimmed) && isMarkdownTableSeparator(strings.TrimSpace(lines[i+1])) {
			flushPara()
			headers := splitTableCells(trimmed)
			out.WriteString("<table><thead><tr>")
			for _, h := range headers {
				out.WriteString("<th>")
				out.WriteString(renderInlineMarkdown(h))
				out.WriteString("</th>")
			}
			out.WriteString("</tr></thead><tbody>")
			i += 2
			for i < len(lines) {
				rowTrim := strings.TrimSpace(lines[i])
				if rowTrim == "" || !isMarkdownTableRow(rowTrim) {
					break
				}
				cells := splitTableCells(rowTrim)
				out.WriteString("<tr>")
				for _, c := range cells {
					out.WriteString("<td>")
					out.WriteString(renderInlineMarkdown(c))
					out.WriteString("</td>")
				}
				out.WriteString("</tr>")
				i++
			}
			out.WriteString("</tbody></table>\n")
			continue
		}

		// 引用块
		if strings.HasPrefix(trimmed, ">") {
			flushPara()
			var qLines []string
			for i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), ">") {
				q := strings.TrimSpace(lines[i])
				q = strings.TrimSpace(strings.TrimPrefix(q, ">"))
				qLines = append(qLines, renderInlineMarkdown(q))
				i++
			}
			out.WriteString("<blockquote><p>")
			out.WriteString(strings.Join(qLines, "<br>"))
			out.WriteString("</p></blockquote>\n")
			continue
		}

		// 无序列表
		if m := reUnorderedList.FindStringSubmatch(line); m != nil {
			flushPara()
			out.WriteString("<ul>")
			for i < len(lines) {
				sub := reUnorderedList.FindStringSubmatch(lines[i])
				if sub == nil {
					break
				}
				out.WriteString("<li>")
				out.WriteString(renderInlineMarkdown(sub[1]))
				out.WriteString("</li>")
				i++
			}
			out.WriteString("</ul>\n")
			continue
		}

		// 有序列表
		if m := reOrderedList.FindStringSubmatch(line); m != nil {
			flushPara()
			out.WriteString("<ol>")
			for i < len(lines) {
				sub := reOrderedList.FindStringSubmatch(lines[i])
				if sub == nil {
					break
				}
				out.WriteString("<li>")
				out.WriteString(renderInlineMarkdown(sub[1]))
				out.WriteString("</li>")
				i++
			}
			out.WriteString("</ol>\n")
			continue
		}

		paraLines = append(paraLines, line)
		i++
	}
	flushPara()
	return out.String()
}

func parseMarkdownHeading(trimmed string) (int, string, bool) {
	level := 0
	for level < len(trimmed) && level < 6 && trimmed[level] == '#' {
		level++
	}
	if level == 0 || level >= len(trimmed) || trimmed[level] != ' ' {
		return 0, "", false
	}
	return level, strings.TrimSpace(trimmed[level+1:]), true
}

func isMarkdownTableRow(s string) bool {
	return strings.Contains(s, "|")
}

func isMarkdownTableSeparator(s string) bool {
	if !strings.Contains(s, "|") && !strings.Contains(s, "-") {
		return false
	}
	cells := splitTableCells(s)
	if len(cells) == 0 {
		return false
	}
	for _, c := range cells {
		if !reTableSepCell.MatchString(strings.TrimSpace(c)) {
			return false
		}
	}
	return true
}

func splitTableCells(row string) []string {
	s := strings.TrimSpace(row)
	s = strings.TrimPrefix(s, "|")
	s = strings.TrimSuffix(s, "|")
	parts := strings.Split(s, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func renderInlineMarkdown(raw string) string {
	// 先提取行内代码占位，避免代码块内部的 *、[] 等字符被后续正则误匹配。
	var codeHolders []string
	protected := reInlineCode.ReplaceAllStringFunc(raw, func(match string) string {
		sub := reInlineCode.FindStringSubmatch(match)
		idx := len(codeHolders)
		codeHolders = append(codeHolders, "<code>"+html.EscapeString(sub[1])+"</code>")
		return fmt.Sprintf("\x00CODE%d\x00", idx)
	})

	escaped := html.EscapeString(protected)

	// 图片与超链接均经过安全协议校验，彻底拒绝 javascript:/vbscript: 等危险协议。
	escaped = reInlineImg.ReplaceAllStringFunc(escaped, func(match string) string {
		sub := reInlineImg.FindStringSubmatch(match)
		src := html.UnescapeString(sub[2])
		if !isSafeMarkdownURL(src, true) {
			return match
		}
		return fmt.Sprintf(`<img alt="%s" src="%s">`, sub[1], html.EscapeString(src))
	})
	escaped = reInlineLink.ReplaceAllStringFunc(escaped, func(match string) string {
		sub := reInlineLink.FindStringSubmatch(match)
		href := html.UnescapeString(sub[2])
		if !isSafeMarkdownURL(href, false) {
			return sub[1]
		}
		return fmt.Sprintf(`<a href="%s" target="_blank" rel="noopener noreferrer">%s</a>`, html.EscapeString(href), sub[1])
	})

	escaped = reInlineBold.ReplaceAllString(escaped, "<strong>$1</strong>")
	escaped = reInlineStrike.ReplaceAllString(escaped, "<del>$1</del>")
	escaped = reInlineItalic.ReplaceAllString(escaped, "<em>$1</em>")

	for idx, snippet := range codeHolders {
		escaped = strings.ReplaceAll(escaped, fmt.Sprintf("\x00CODE%d\x00", idx), snippet)
	}
	return escaped
}

func isSafeMarkdownURL(rawURL string, allowDataImage bool) bool {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return false
	}
	lower := strings.ToLower(u)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "/") || strings.HasPrefix(lower, "./") ||
		strings.HasPrefix(lower, "../") || strings.HasPrefix(lower, "#") {
		return true
	}
	if allowDataImage && strings.HasPrefix(lower, "data:image/") {
		return true
	}
	return false
}
