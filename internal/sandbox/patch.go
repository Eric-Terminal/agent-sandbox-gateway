// Package sandbox 提供兼容 Codex V4A Patch 与标准 Unified Diff 的结构化补丁引擎。
package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

type patchOpKind int

const (
	patchOpAdd patchOpKind = iota + 1
	patchOpUpdate
	patchOpDelete
)

type patchChunk struct {
	contextHint string
	oldLines    []string
	newLines    []string
	endOfFile   bool
	oldStart    int // 仅 Unified Diff 使用（1-indexed），0 表示未指定
	noEOFNL     bool
}

type filePatchOp struct {
	kind       patchOpKind
	path       string
	moveTo     string
	addContent string
	chunks     []patchChunk
}

type plannedWrite struct {
	hostPath string
	content  string
	isDelete bool
	moveFrom string
	relLabel string
	kind     patchOpKind
}

// ApplyPatchToDir 在指定工作区目录内解析并原子化应用 V4A Patch 或 Unified Diff。
// 所有目标路径均强制经过 ResolveSafeHostPath 校验，杜绝路径穿越与软链接逃逸。
func ApplyPatchToDir(workspaceDir, patchText string) (string, error) {
	normalized := strings.ReplaceAll(patchText, "\r\n", "\n")
	if strings.TrimSpace(normalized) == "" {
		return "", errors.New("补丁内容不能为空")
	}

	var ops []filePatchOp
	var err error
	if isV4APatch(normalized) {
		ops, err = parseV4APatch(normalized)
	} else {
		ops, err = parseUnifiedDiff(normalized)
	}
	if err != nil {
		return "", err
	}
	if len(ops) == 0 {
		return "", errors.New("未在补丁中解析出任何有效的文件变更")
	}

	// 第一阶段：全部完成路径安全校验与内存补丁演算，任何一步失败都不会污染磁盘。
	plans := make([]plannedWrite, 0, len(ops))
	virtualFiles := make(map[string]string) // 支持同一补丁中对同文件的连续操作
	deletedFiles := make(map[string]bool)

	for _, op := range ops {
		srcHost, err := ResolveSafeHostPath(workspaceDir, op.path)
		if err != nil {
			return "", fmt.Errorf("补丁路径校验失败 (%s): %w", op.path, err)
		}

		switch op.kind {
		case patchOpAdd:
			plans = append(plans, plannedWrite{
				hostPath: srcHost,
				content:  op.addContent,
				relLabel: op.path,
				kind:     patchOpAdd,
			})
			virtualFiles[srcHost] = op.addContent
			delete(deletedFiles, srcHost)

		case patchOpDelete:
			if _, ok := virtualFiles[srcHost]; !ok {
				if _, statErr := os.Stat(srcHost); statErr != nil {
					return "", fmt.Errorf("待删除文件不存在 (%s): %w", op.path, statErr)
				}
			}
			plans = append(plans, plannedWrite{
				hostPath: srcHost,
				isDelete: true,
				relLabel: op.path,
				kind:     patchOpDelete,
			})
			delete(virtualFiles, srcHost)
			deletedFiles[srcHost] = true

		case patchOpUpdate:
			origContent, ok := virtualFiles[srcHost]
			if !ok {
				if deletedFiles[srcHost] {
					return "", fmt.Errorf("文件 %s 已被前置操作删除，无法继续更新", op.path)
				}
				raw, readErr := os.ReadFile(srcHost)
				if readErr != nil {
					return "", fmt.Errorf("读取待更新文件失败 (%s): %w", op.path, readErr)
				}
				origContent = strings.ReplaceAll(string(raw), "\r\n", "\n")
			}

			updatedContent, applyErr := applyChunksToContent(op.path, origContent, op.chunks)
			if applyErr != nil {
				return "", applyErr
			}

			dstHost := srcHost
			relLabel := op.path
			moveFrom := ""
			if op.moveTo != "" && op.moveTo != op.path {
				dstHost, err = ResolveSafeHostPath(workspaceDir, op.moveTo)
				if err != nil {
					return "", fmt.Errorf("补丁移动目标路径校验失败 (%s): %w", op.moveTo, err)
				}
				moveFrom = srcHost
				relLabel = fmt.Sprintf("%s -> %s", op.path, op.moveTo)
				delete(virtualFiles, srcHost)
				deletedFiles[srcHost] = true
			}

			plans = append(plans, plannedWrite{
				hostPath: dstHost,
				content:  updatedContent,
				moveFrom: moveFrom,
				relLabel: relLabel,
				kind:     patchOpUpdate,
			})
			virtualFiles[dstHost] = updatedContent
			delete(deletedFiles, dstHost)
		}
	}

	// 第二阶段：全部演算通过后再落盘执行。
	var added, updated, deleted int
	details := make([]string, 0, len(plans))
	for _, p := range plans {
		if p.isDelete {
			if err := os.Remove(p.hostPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return "", fmt.Errorf("删除文件失败 (%s): %w", p.relLabel, err)
			}
			deleted++
			details = append(details, "D "+p.relLabel)
			continue
		}

		if err := os.MkdirAll(filepath.Dir(p.hostPath), 0o755); err != nil {
			return "", fmt.Errorf("创建父目录失败 (%s): %w", p.relLabel, err)
		}
		if err := os.WriteFile(p.hostPath, []byte(p.content), 0o644); err != nil {
			return "", fmt.Errorf("写入文件失败 (%s): %w", p.relLabel, err)
		}
		chownForSandbox(p.hostPath)

		if p.moveFrom != "" && p.moveFrom != p.hostPath {
			if err := os.Remove(p.moveFrom); err != nil && !errors.Is(err, os.ErrNotExist) {
				return "", fmt.Errorf("清理移动源文件失败 (%s): %w", p.relLabel, err)
			}
		}

		if p.kind == patchOpAdd {
			added++
			details = append(details, "A "+p.relLabel)
		} else {
			updated++
			details = append(details, "M "+p.relLabel)
		}
	}

	return fmt.Sprintf("补丁应用成功（新增 %d，修改 %d，删除 %d）：%s", added, updated, deleted, strings.Join(details, ", ")), nil
}

func isV4APatch(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "*** Begin Patch" {
			return true
		}
	}
	return false
}

func parseV4APatch(text string) ([]filePatchOp, error) {
	lines := strings.Split(text, "\n")
	startIdx := -1
	endIdx := -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "*** Begin Patch" && startIdx == -1 {
			startIdx = i + 1
		} else if trimmed == "*** End Patch" && startIdx != -1 {
			endIdx = i
			break
		}
	}
	if startIdx == -1 {
		return nil, errors.New("V4A 补丁缺少 *** Begin Patch 起始标记")
	}
	if endIdx == -1 {
		endIdx = len(lines)
	}

	var ops []filePatchOp
	i := startIdx
	for i < endIdx {
		line := lines[i]
		switch {
		case strings.TrimSpace(line) == "":
			i++
		case strings.HasPrefix(line, "*** Add File: "):
			relPath := strings.TrimSpace(strings.TrimPrefix(line, "*** Add File: "))
			if relPath == "" {
				return nil, errors.New("V4A 补丁中 *** Add File 缺少文件路径")
			}
			i++
			var contentLines []string
			for i < endIdx && !isV4ADirective(lines[i]) {
				l := lines[i]
				if strings.HasPrefix(l, "+") {
					contentLines = append(contentLines, l[1:])
				} else if l == "" && i == endIdx-1 {
					// 忽略文件末尾多余空行
				} else {
					return nil, fmt.Errorf("V4A 新增文件 %s 的内容行必须以 '+' 开头: %q", relPath, l)
				}
				i++
			}
			content := strings.Join(contentLines, "\n")
			if len(contentLines) > 0 {
				content += "\n"
			}
			ops = append(ops, filePatchOp{
				kind:       patchOpAdd,
				path:       relPath,
				addContent: content,
			})

		case strings.HasPrefix(line, "*** Delete File: "):
			relPath := strings.TrimSpace(strings.TrimPrefix(line, "*** Delete File: "))
			if relPath == "" {
				return nil, errors.New("V4A 补丁中 *** Delete File 缺少文件路径")
			}
			ops = append(ops, filePatchOp{
				kind: patchOpDelete,
				path: relPath,
			})
			i++

		case strings.HasPrefix(line, "*** Update File: "):
			relPath := strings.TrimSpace(strings.TrimPrefix(line, "*** Update File: "))
			if relPath == "" {
				return nil, errors.New("V4A 补丁中 *** Update File 缺少文件路径")
			}
			i++
			op := filePatchOp{
				kind: patchOpUpdate,
				path: relPath,
			}
			if i < endIdx && strings.HasPrefix(lines[i], "*** Move to: ") {
				op.moveTo = strings.TrimSpace(strings.TrimPrefix(lines[i], "*** Move to: "))
				i++
			}

			var currentChunk *patchChunk
			flushChunk := func() {
				if currentChunk != nil && (len(currentChunk.oldLines) > 0 || len(currentChunk.newLines) > 0) {
					op.chunks = append(op.chunks, *currentChunk)
				}
				currentChunk = nil
			}

			for i < endIdx && !isV4ADirective(lines[i]) {
				l := lines[i]
				if l == "*** End of File" {
					if currentChunk != nil {
						currentChunk.endOfFile = true
					}
					i++
					continue
				}
				if strings.HasPrefix(l, "@@") {
					flushChunk()
					hint := strings.TrimSpace(strings.TrimPrefix(l, "@@"))
					currentChunk = &patchChunk{contextHint: hint}
					i++
					continue
				}
				if currentChunk == nil {
					currentChunk = &patchChunk{}
				}
				switch {
				case strings.HasPrefix(l, " "):
					currentChunk.oldLines = append(currentChunk.oldLines, l[1:])
					currentChunk.newLines = append(currentChunk.newLines, l[1:])
				case strings.HasPrefix(l, "-"):
					currentChunk.oldLines = append(currentChunk.oldLines, l[1:])
				case strings.HasPrefix(l, "+"):
					currentChunk.newLines = append(currentChunk.newLines, l[1:])
				case l == "":
					// 容错处理空上下文行（部分模型会省略空行前导空格）
					currentChunk.oldLines = append(currentChunk.oldLines, "")
					currentChunk.newLines = append(currentChunk.newLines, "")
				default:
					return nil, fmt.Errorf("V4A 更新文件 %s 存在非法差异行前缀: %q", relPath, l)
				}
				i++
			}
			flushChunk()
			if len(op.chunks) == 0 && op.moveTo == "" {
				return nil, fmt.Errorf("V4A 更新文件 %s 未包含任何变更块", relPath)
			}
			ops = append(ops, op)

		default:
			return nil, fmt.Errorf("V4A 补丁中存在无法识别的指令行: %q", line)
		}
	}
	return ops, nil
}

func isV4ADirective(line string) bool {
	return strings.HasPrefix(line, "*** Add File: ") ||
		strings.HasPrefix(line, "*** Delete File: ") ||
		strings.HasPrefix(line, "*** Update File: ") ||
		strings.TrimSpace(line) == "*** End Patch"
}

func parseUnifiedDiff(text string) ([]filePatchOp, error) {
	lines := strings.Split(text, "\n")
	var ops []filePatchOp

	i := 0
	for i < len(lines) {
		line := lines[i]
		if !strings.HasPrefix(line, "--- ") {
			i++
			continue
		}
		if i+1 >= len(lines) || !strings.HasPrefix(lines[i+1], "+++ ") {
			return nil, fmt.Errorf("Unified Diff 格式错误：第 %d 行 '---' 后缺少 '+++' 文件头", i+1)
		}

		oldPath := parseUnifiedHeaderPath(strings.TrimPrefix(lines[i], "--- "))
		newPath := parseUnifiedHeaderPath(strings.TrimPrefix(lines[i+1], "+++ "))
		i += 2

		var chunks []patchChunk
		for i < len(lines) {
			if strings.HasPrefix(lines[i], "diff --git ") || strings.HasPrefix(lines[i], "--- ") {
				break
			}
			if !strings.HasPrefix(lines[i], "@@ ") {
				i++
				continue
			}

			oldStart, oldCount, newCount, parseErr := parseUnifiedHunkHeader(lines[i])
			if parseErr != nil {
				return nil, parseErr
			}
			i++

			chunk := patchChunk{oldStart: oldStart}
			seenOld, seenNew := 0, 0
			for i < len(lines) && (seenOld < oldCount || seenNew < newCount) {
				hl := lines[i]
				if strings.HasPrefix(hl, "@@ ") || strings.HasPrefix(hl, "diff --git ") || strings.HasPrefix(hl, "--- ") {
					break
				}
				if strings.HasPrefix(hl, `\ No newline at end of file`) {
					chunk.noEOFNL = true
					i++
					continue
				}
				switch {
				case strings.HasPrefix(hl, " "):
					chunk.oldLines = append(chunk.oldLines, hl[1:])
					chunk.newLines = append(chunk.newLines, hl[1:])
					seenOld++
					seenNew++
				case strings.HasPrefix(hl, "-"):
					chunk.oldLines = append(chunk.oldLines, hl[1:])
					seenOld++
				case strings.HasPrefix(hl, "+"):
					chunk.newLines = append(chunk.newLines, hl[1:])
					seenNew++
				case hl == "":
					chunk.oldLines = append(chunk.oldLines, "")
					chunk.newLines = append(chunk.newLines, "")
					seenOld++
					seenNew++
				default:
					return nil, fmt.Errorf("Unified Diff hunk 包含非法前缀行: %q", hl)
				}
				i++
			}
			// 消费紧跟 hunk 末尾的 "\ No newline at end of file"
			if i < len(lines) && strings.HasPrefix(lines[i], `\ No newline at end of file`) {
				chunk.noEOFNL = true
				i++
			}
			chunks = append(chunks, chunk)
		}

		switch {
		case oldPath == "/dev/null" && newPath != "/dev/null":
			var addedLines []string
			noNL := false
			for _, ch := range chunks {
				addedLines = append(addedLines, ch.newLines...)
				noNL = ch.noEOFNL
			}
			content := strings.Join(addedLines, "\n")
			if len(addedLines) > 0 && !noNL {
				content += "\n"
			}
			ops = append(ops, filePatchOp{
				kind:       patchOpAdd,
				path:       newPath,
				addContent: content,
			})
		case newPath == "/dev/null" && oldPath != "/dev/null":
			ops = append(ops, filePatchOp{
				kind: patchOpDelete,
				path: oldPath,
			})
		default:
			op := filePatchOp{
				kind:   patchOpUpdate,
				path:   oldPath,
				chunks: chunks,
			}
			if newPath != "" && newPath != oldPath {
				op.moveTo = newPath
			}
			ops = append(ops, op)
		}
	}
	return ops, nil
}

func parseUnifiedHeaderPath(raw string) string {
	// 去除标准 diff 头中路径后附带的制表符时间戳
	if tabIdx := strings.IndexByte(raw, '\t'); tabIdx != -1 {
		raw = raw[:tabIdx]
	}
	p := strings.TrimSpace(raw)
	if p == "/dev/null" {
		return p
	}
	if strings.HasPrefix(p, "a/") || strings.HasPrefix(p, "b/") {
		return p[2:]
	}
	return p
}

func parseUnifiedHunkHeader(header string) (oldStart, oldCount, newCount int, err error) {
	// 形如: @@ -10,7 +10,9 @@ optional context
	rest := strings.TrimPrefix(header, "@@ ")
	endIdx := strings.Index(rest, " @@")
	if endIdx == -1 {
		return 0, 0, 0, fmt.Errorf("Unified Diff hunk 头格式非法: %q", header)
	}
	ranges := strings.Fields(rest[:endIdx])
	if len(ranges) < 2 || !strings.HasPrefix(ranges[0], "-") || !strings.HasPrefix(ranges[1], "+") {
		return 0, 0, 0, fmt.Errorf("Unified Diff hunk 行号范围非法: %q", header)
	}

	oldStart, oldCount, err = parseRangeToken(ranges[0][1:])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("解析 Unified Diff 旧范围失败 (%s): %w", header, err)
	}
	_, newCount, err = parseRangeToken(ranges[1][1:])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("解析 Unified Diff 新范围失败 (%s): %w", header, err)
	}
	return oldStart, oldCount, newCount, nil
}

func parseRangeToken(tok string) (start, count int, err error) {
	if idx := strings.IndexByte(tok, ','); idx != -1 {
		start, err = strconv.Atoi(tok[:idx])
		if err != nil {
			return 0, 0, err
		}
		count, err = strconv.Atoi(tok[idx+1:])
		return start, count, err
	}
	start, err = strconv.Atoi(tok)
	return start, 1, err
}

func applyChunksToContent(relPath, content string, chunks []patchChunk) (string, error) {
	if len(chunks) == 0 {
		return content, nil
	}

	hadTrailingNL := strings.HasSuffix(content, "\n")
	var lines []string
	if content != "" {
		trimmed := strings.TrimSuffix(content, "\n")
		lines = strings.Split(trimmed, "\n")
	}

	searchCursor := 0
	for idx, ch := range chunks {
		if len(ch.oldLines) == 0 {
			// 纯追加块
			insertAt := len(lines)
			if ch.oldStart > 0 && ch.oldStart-1 <= len(lines) {
				insertAt = ch.oldStart - 1
			}
			lines = replaceLineSlice(lines, insertAt, 0, ch.newLines)
			searchCursor = insertAt + len(ch.newLines)
			continue
		}

		hintStart := searchCursor
		if ch.contextHint != "" {
			if pos := findContextHintLine(lines, ch.contextHint, searchCursor); pos >= 0 {
				hintStart = pos
			}
		} else if ch.oldStart > 0 {
			guess := ch.oldStart - 1
			if guess < 0 {
				guess = 0
			}
			if guess <= len(lines) {
				hintStart = guess
			}
		}

		matchPos := locateChunk(lines, ch.oldLines, hintStart, ch.endOfFile)
		if matchPos < 0 && hintStart > 0 {
			// 若提示行漂移，回退从头搜索确保稳健性
			matchPos = locateChunk(lines, ch.oldLines, 0, ch.endOfFile)
		}
		if matchPos < 0 {
			preview := strings.Join(ch.oldLines, "\n")
			if len(preview) > 240 {
				preview = preview[:240] + "..."
			}
			return "", fmt.Errorf("文件 %s 的第 %d 个补丁块未能匹配目标上下文:\n%s", relPath, idx+1, preview)
		}

		lines = replaceLineSlice(lines, matchPos, len(ch.oldLines), ch.newLines)
		searchCursor = matchPos + len(ch.newLines)
		if ch.noEOFNL {
			hadTrailingNL = false
		}
	}

	if len(lines) == 0 {
		return "", nil
	}
	result := strings.Join(lines, "\n")
	if hadTrailingNL || content == "" {
		result += "\n"
	}
	return result, nil
}

func findContextHintLine(lines []string, hint string, start int) int {
	trimmedHint := strings.TrimSpace(hint)
	for i := start; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == trimmedHint || strings.Contains(lines[i], trimmedHint) {
			return i
		}
	}
	return -1
}

// locateChunk 按三层递进策略定位补丁上下文：精确匹配 -> 忽略行尾空白 -> 忽略首尾空白。
func locateChunk(lines, pattern []string, start int, preferEOF bool) int {
	if len(pattern) > len(lines) {
		return -1
	}
	if start < 0 {
		start = 0
	}

	matchers := []func(a, b string) bool{
		func(a, b string) bool { return a == b },
		func(a, b string) bool { return strings.TrimRight(a, " \t") == strings.TrimRight(b, " \t") },
		func(a, b string) bool { return strings.TrimSpace(a) == strings.TrimSpace(b) },
	}

	for _, eq := range matchers {
		if preferEOF {
			eofPos := len(lines) - len(pattern)
			if eofPos >= start && matchAt(lines, pattern, eofPos, eq) {
				return eofPos
			}
		}
		for i := start; i <= len(lines)-len(pattern); i++ {
			if matchAt(lines, pattern, i, eq) {
				return i
			}
		}
	}
	return -1
}

func matchAt(lines, pattern []string, offset int, eq func(a, b string) bool) bool {
	for j := range pattern {
		if !eq(lines[offset+j], pattern[j]) {
			return false
		}
	}
	return true
}

func replaceLineSlice(lines []string, start, removeCount int, insert []string) []string {
	out := make([]string, 0, len(lines)-removeCount+len(insert))
	out = append(out, lines[:start]...)
	out = append(out, insert...)
	out = append(out, lines[start+removeCount:]...)
	return out
}

func chownForSandbox(path string) {
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		_ = os.Chown(path, 1000, 1000)
	}
}
