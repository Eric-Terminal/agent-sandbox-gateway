// Package sandbox 实现沙箱工作区 /workspace 内的流式安全文件写入、目录遍历与删除能力。
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

const (
	// maxListFilesEntries 限制单次 ListFiles 最多返回的文件与目录条目数，防止超大工作区拖垮响应。
	maxListFilesEntries = 500
	// streamUploadTmpPrefix 为 WriteStreamFile 写入阶段使用的同目录临时文件前缀，遍历列表时自动忽略。
	streamUploadTmpPrefix = ".asg-upload-"
)

var errListFilesLimitReached = errors.New("已达到目录遍历条目上限")

// WriteStreamFile 流式将二进制内容安全写入沙箱 /workspace 相对路径，严格执行字节上限、原子替换与软链接逃逸防护。
func (m *DockerManager) WriteStreamFile(ctx context.Context, sandboxID string, relPath string, src io.Reader, maxBytes int64) (int64, string, error) {
	if src == nil {
		return 0, "", errors.New("上传文件内容流不能为空")
	}

	info, err := m.ensureWorkspaceReadyForFiles(ctx, sandboxID)
	if err != nil {
		return 0, "", err
	}

	normRel, err := normalizeWorkspaceRelPath(relPath)
	if err != nil {
		return 0, "", err
	}
	if normRel == "" || normRel == "." {
		return 0, "", fmt.Errorf("%w: 目标路径不能为空或指向工作区根目录", ErrPathEscape)
	}

	realRoot, err := filepath.EvalSymlinks(info.WorkspaceDir)
	if err != nil {
		return 0, "", fmt.Errorf("解析工作区真实根目录失败: %w", err)
	}
	realRoot = filepath.Clean(realRoot)

	hostPath, err := ResolveSafeHostPath(info.WorkspaceDir, normRel)
	if err != nil {
		return 0, "", err
	}
	if filepath.Clean(hostPath) == realRoot {
		return 0, "", fmt.Errorf("%w: 禁止覆盖工作区根目录", ErrPathEscape)
	}
	if fi, statErr := os.Stat(hostPath); statErr == nil && fi.IsDir() {
		return 0, "", fmt.Errorf("无法覆盖已存在的目录路径: %s", normRel)
	}

	parentDir := filepath.Dir(hostPath)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return 0, "", fmt.Errorf("创建父目录失败: %w", err)
	}
	chownForSandbox(parentDir)

	tmpFile, err := os.CreateTemp(parentDir, streamUploadTmpPrefix+"*")
	if err != nil {
		return 0, "", fmt.Errorf("创建临时上传文件失败: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	var reader io.Reader = src
	if maxBytes > 0 {
		reader = io.LimitReader(src, maxBytes+1)
	}
	written, copyErr := io.Copy(tmpFile, reader)
	closeErr := tmpFile.Close()
	if copyErr != nil {
		return 0, "", fmt.Errorf("流式写入文件失败: %w", copyErr)
	}
	if closeErr != nil {
		return 0, "", fmt.Errorf("关闭临时文件失败: %w", closeErr)
	}
	if maxBytes > 0 && written > maxBytes {
		return 0, "", fmt.Errorf("文件大小超过允许上限 (%d 字节)", maxBytes)
	}

	if err := os.Chmod(tmpPath, 0o644); err != nil {
		return 0, "", fmt.Errorf("设置文件权限失败: %w", err)
	}
	chownForSandbox(tmpPath)

	if err := os.Rename(tmpPath, hostPath); err != nil {
		return 0, "", fmt.Errorf("原子替换目标文件失败: %w", err)
	}
	cleanupTmp = false

	m.touchSandbox(ctx, info.ID)
	return written, filepath.ToSlash(normRel), nil
}

// ListFiles 安全遍历沙箱 /workspace 指定子目录下的文件与子目录（最多返回 500 条，跳过 .agents 内部技能目录）。
func (m *DockerManager) ListFiles(ctx context.Context, sandboxID string, subDir string) ([]model.ContainerFileEntry, error) {
	info, err := m.ensureWorkspaceReadyForFiles(ctx, sandboxID)
	if err != nil {
		return nil, err
	}

	trimmedSub := strings.TrimSpace(subDir)
	if trimmedSub == "" || trimmedSub == "." || trimmedSub == "/" {
		trimmedSub = "."
	}

	realRoot, err := filepath.EvalSymlinks(info.WorkspaceDir)
	if err != nil {
		return nil, fmt.Errorf("解析工作区真实根目录失败: %w", err)
	}
	realRoot = filepath.Clean(realRoot)

	targetDir, err := ResolveSafeHostPath(info.WorkspaceDir, trimmedSub)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(targetDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("目录不存在: %w", os.ErrNotExist)
		}
		return nil, fmt.Errorf("检查目录状态失败: %w", err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("目标路径不是目录: %s", subDir)
	}

	entries := make([]model.ContainerFileEntry, 0, 32)
	walkErr := filepath.WalkDir(targetDir, func(curPath string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if curPath == targetDir {
			return nil
		}

		name := d.Name()
		if d.IsDir() && name == ".agents" {
			return filepath.SkipDir
		}
		if strings.HasPrefix(name, streamUploadTmpPrefix) {
			return nil
		}

		rel, relErr := filepath.Rel(realRoot, curPath)
		if relErr != nil || rel == "." || strings.HasPrefix(rel, "..") {
			return nil
		}

		entryInfo, infoErr := d.Info()
		if infoErr != nil {
			if errors.Is(infoErr, os.ErrNotExist) {
				return nil
			}
			return infoErr
		}

		size := entryInfo.Size()
		if d.IsDir() {
			size = 0
		}
		entries = append(entries, model.ContainerFileEntry{
			Path:       filepath.ToSlash(rel),
			Size:       size,
			IsDir:      d.IsDir(),
			ModifiedAt: entryInfo.ModTime().UTC(),
		})
		if len(entries) >= maxListFilesEntries {
			return errListFilesLimitReached
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, errListFilesLimitReached) {
		return nil, fmt.Errorf("遍历工作区目录失败: %w", walkErr)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	m.touchSandbox(ctx, info.ID)
	return entries, nil
}

// DeleteFile 安全删除沙箱 /workspace 内的指定文件或子目录，严防根目录误删与软链接逃逸。
func (m *DockerManager) DeleteFile(ctx context.Context, sandboxID string, relPath string) error {
	info, err := m.ensureWorkspaceReadyForFiles(ctx, sandboxID)
	if err != nil {
		return err
	}

	trimmed := strings.TrimSpace(relPath)
	if trimmed == "" || trimmed == "." || trimmed == "/" || trimmed == "/workspace" {
		return fmt.Errorf("%w: 禁止删除工作区根目录或空路径", ErrPathEscape)
	}

	normRel, err := normalizeWorkspaceRelPath(trimmed)
	if err != nil {
		return err
	}
	if normRel == "" || normRel == "." {
		return fmt.Errorf("%w: 禁止删除工作区根目录", ErrPathEscape)
	}

	realRoot, err := filepath.EvalSymlinks(info.WorkspaceDir)
	if err != nil {
		return fmt.Errorf("解析工作区真实根目录失败: %w", err)
	}
	realRoot = filepath.Clean(realRoot)

	hostPath, err := ResolveSafeHostPath(info.WorkspaceDir, normRel)
	if err != nil {
		return err
	}
	if filepath.Clean(hostPath) == realRoot {
		return fmt.Errorf("%w: 禁止删除工作区根目录", ErrPathEscape)
	}

	if _, err := os.Lstat(hostPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("目标路径不存在: %w", os.ErrNotExist)
		}
		return fmt.Errorf("检查待删除路径失败: %w", err)
	}

	if err := os.RemoveAll(hostPath); err != nil {
		return fmt.Errorf("删除工作区路径失败: %w", err)
	}

	m.touchSandbox(ctx, info.ID)
	return nil
}

// ensureWorkspaceReadyForFiles 在确保归档解档恢复后，额外兜底检查工作区物理目录是否存在（防宿主机空目录丢失导致写入失败）。
func (m *DockerManager) ensureWorkspaceReadyForFiles(ctx context.Context, sandboxID string) (*model.SandboxInfo, error) {
	info, err := m.ensureWorkspaceReady(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	if _, statErr := os.Stat(info.WorkspaceDir); errors.Is(statErr, os.ErrNotExist) {
		if mkErr := os.MkdirAll(info.WorkspaceDir, 0o755); mkErr != nil {
			return nil, fmt.Errorf("重建缺失的工作区目录失败: %w", mkErr)
		}
		chownForSandbox(info.WorkspaceDir)
	}
	return info, nil
}
