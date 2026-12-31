// Package sandbox 提供防炸盘稀疏盘管理、归档恢复与防软链接逃逸的安全路径解析。
package sandbox

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// WorkspaceManager 管理各沙箱的宿主机工作区目录、Linux ext4 稀疏盘挂载与冷态归档。
type WorkspaceManager struct {
	rootDir          string
	degradeLogOnce   sync.Once
	zstdAvailable    bool
	tarAvailable     bool
	loopToolsPresent bool
}

// NewWorkspaceManager 在 dataDir/workspaces 下初始化工作区管理器。
func NewWorkspaceManager(dataDir string) (*WorkspaceManager, error) {
	rootDir := filepath.Join(dataDir, "workspaces")
	if err := os.MkdirAll(rootDir, 0o755); err != nil {
		return nil, fmt.Errorf("创建工作区根目录失败: %w", err)
	}
	_, zstdErr := exec.LookPath("zstd")
	_, tarErr := exec.LookPath("tar")
	_, mkfsErr := exec.LookPath("mkfs.ext4")
	_, mountErr := exec.LookPath("mount")
	_, umountErr := exec.LookPath("umount")

	return &WorkspaceManager{
		rootDir:          rootDir,
		zstdAvailable:    zstdErr == nil,
		tarAvailable:     tarErr == nil,
		loopToolsPresent: mkfsErr == nil && mountErr == nil && umountErr == nil,
	}, nil
}

// SandboxBaseDir 返回单个沙箱在宿主机上的独立目录。
func (w *WorkspaceManager) SandboxBaseDir(sandboxID string) string {
	return filepath.Join(w.rootDir, sandboxID)
}

// Prepare 准备并挂载沙箱工作区；当非 Linux、非 root 或宿主机不支持 loop 时优雅降级为普通目录。
func (w *WorkspaceManager) Prepare(ctx context.Context, sandboxID string, quotaMB int64, useLoopDisk bool) (workspaceDir string, loopImgPath string, err error) {
	baseDir := w.SandboxBaseDir(sandboxID)
	mountDir := filepath.Join(baseDir, "fs")
	if err := os.MkdirAll(mountDir, 0o755); err != nil {
		return "", "", fmt.Errorf("创建工作区目录失败: %w", err)
	}

	if !useLoopDisk || runtime.GOOS != "linux" || os.Geteuid() != 0 || !w.loopToolsPresent {
		if useLoopDisk {
			w.degradeLogOnce.Do(func() {
				log.Printf("[sandbox] 当前运行环境(%s, uid=%d)不支持或未启用 root loop 稀疏盘，自动降级为宿主机独立目录工作区", runtime.GOOS, os.Geteuid())
			})
		}
		return mountDir, "", nil
	}

	if quotaMB <= 0 {
		quotaMB = 2048
	}
	imgPath := filepath.Join(baseDir, "disk.img")
	if _, statErr := os.Stat(imgPath); errors.Is(statErr, os.ErrNotExist) {
		if err := createSparseExt4Image(ctx, imgPath, quotaMB*1024*1024); err != nil {
			_ = os.Remove(imgPath)
			log.Printf("[sandbox] 创建稀疏 ext4 镜像失败(%v)，沙箱 %s 优雅降级为普通目录工作区", err, sandboxID)
			return mountDir, "", nil
		}
	}

	if !isMountPoint(mountDir) {
		mountCmd := exec.CommandContext(ctx, "mount", "-o", "loop,rw,nosuid,nodev,noatime", imgPath, mountDir)
		if out, mErr := mountCmd.CombinedOutput(); mErr != nil {
			log.Printf("[sandbox] 挂载稀疏镜像失败(%v: %s)，沙箱 %s 优雅降级为普通目录工作区", mErr, strings.TrimSpace(string(out)), sandboxID)
			return mountDir, "", nil
		}
	}

	// 确保容器内 UID/GID 1000 用户拥有工作区读写权限
	_ = os.Chown(mountDir, 1000, 1000)
	_ = os.Chmod(mountDir, 0o755)
	return mountDir, imgPath, nil
}

// Unmount 卸载已挂载的稀疏盘（普通目录模式直接无操作返回）。
func (w *WorkspaceManager) Unmount(ctx context.Context, workspaceDir, loopImgPath string) error {
	if loopImgPath == "" || workspaceDir == "" || runtime.GOOS != "linux" {
		return nil
	}
	if !isMountPoint(workspaceDir) {
		return nil
	}
	cmd := exec.CommandContext(ctx, "umount", "-l", workspaceDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("卸载工作区稀疏盘失败: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Archive 将停止态工作区归档为压缩包以节约磁盘空间；优先使用 zstd，不存在时使用纯 Go tar+gzip 兜底。
func (w *WorkspaceManager) Archive(ctx context.Context, sandboxID, workspaceDir, loopImgPath string) (string, error) {
	baseDir := w.SandboxBaseDir(sandboxID)
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return "", fmt.Errorf("准备归档目录失败: %w", err)
	}

	// 先确保稀疏盘已卸载，防止归档脏文件系统镜像
	if err := w.Unmount(ctx, workspaceDir, loopImgPath); err != nil {
		return "", err
	}

	// 分支一：存在稀疏 ext4 镜像，直接压缩镜像本身（zstd --sparse 可高效跳过空洞）
	if loopImgPath != "" {
		if _, err := os.Stat(loopImgPath); err == nil {
			if w.zstdAvailable {
				archivePath := filepath.Join(baseDir, "archive.img.zst")
				cmd := exec.CommandContext(ctx, "zstd", "-q", "-f", "--sparse", "-o", archivePath, loopImgPath)
				if out, err := cmd.CombinedOutput(); err != nil {
					return "", fmt.Errorf("zstd 归档稀疏镜像失败: %w (%s)", err, strings.TrimSpace(string(out)))
				}
				_ = os.Remove(loopImgPath)
				return archivePath, nil
			}
			archivePath := filepath.Join(baseDir, "archive.img.gz")
			if err := gzipCompressFile(loopImgPath, archivePath); err != nil {
				return "", fmt.Errorf("gzip 归档稀疏镜像失败: %w", err)
			}
			_ = os.Remove(loopImgPath)
			return archivePath, nil
		}
	}

	// 分支二：普通目录工作区归档
	if w.zstdAvailable && w.tarAvailable {
		archivePath := filepath.Join(baseDir, "archive.tar.zst")
		if err := archiveDirTarZstd(ctx, workspaceDir, archivePath); err == nil {
			_ = clearDirContents(workspaceDir)
			return archivePath, nil
		}
	}

	archivePath := filepath.Join(baseDir, "archive.tar.gz")
	if err := archiveDirTarGz(workspaceDir, archivePath); err != nil {
		return "", fmt.Errorf("归档工作区目录失败: %w", err)
	}
	_ = clearDirContents(workspaceDir)
	return archivePath, nil
}

// Restore 将已归档的工作区无损恢复并重新准备就绪。
func (w *WorkspaceManager) Restore(ctx context.Context, sandboxID, workspaceDir, loopImgPath, archivePath string, quotaMB int64, useLoopDisk bool) (string, string, error) {
	if archivePath == "" {
		return w.Prepare(ctx, sandboxID, quotaMB, useLoopDisk)
	}
	if _, err := os.Stat(archivePath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return w.Prepare(ctx, sandboxID, quotaMB, useLoopDisk)
		}
		return "", "", fmt.Errorf("检查归档文件失败: %w", err)
	}

	baseDir := w.SandboxBaseDir(sandboxID)
	mountDir := workspaceDir
	if mountDir == "" {
		mountDir = filepath.Join(baseDir, "fs")
	}
	if err := os.MkdirAll(mountDir, 0o755); err != nil {
		return "", "", fmt.Errorf("创建恢复工作区目录失败: %w", err)
	}

	switch {
	case strings.HasSuffix(archivePath, ".img.zst"):
		targetImg := loopImgPath
		if targetImg == "" {
			targetImg = filepath.Join(baseDir, "disk.img")
		}
		cmd := exec.CommandContext(ctx, "zstd", "-q", "-d", "-f", "--sparse", "-o", targetImg, archivePath)
		if out, err := cmd.CombinedOutput(); err != nil {
			return "", "", fmt.Errorf("解压 zstd 稀疏镜像失败: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		_ = os.Remove(archivePath)
		return w.Prepare(ctx, sandboxID, quotaMB, true)

	case strings.HasSuffix(archivePath, ".img.gz"):
		targetImg := loopImgPath
		if targetImg == "" {
			targetImg = filepath.Join(baseDir, "disk.img")
		}
		if err := gzipDecompressFile(archivePath, targetImg); err != nil {
			return "", "", fmt.Errorf("解压 gzip 稀疏镜像失败: %w", err)
		}
		_ = os.Remove(archivePath)
		return w.Prepare(ctx, sandboxID, quotaMB, true)

	case strings.HasSuffix(archivePath, ".tar.zst"):
		wsDir, newLoop, err := w.Prepare(ctx, sandboxID, quotaMB, useLoopDisk)
		if err != nil {
			return "", "", err
		}
		if err := restoreDirTarZstd(ctx, archivePath, wsDir); err != nil {
			return "", "", fmt.Errorf("解档 tar.zst 工作区失败: %w", err)
		}
		_ = os.Remove(archivePath)
		return wsDir, newLoop, nil

	case strings.HasSuffix(archivePath, ".tar.gz"):
		wsDir, newLoop, err := w.Prepare(ctx, sandboxID, quotaMB, useLoopDisk)
		if err != nil {
			return "", "", err
		}
		if err := restoreDirTarGz(archivePath, wsDir); err != nil {
			return "", "", fmt.Errorf("解档 tar.gz 工作区失败: %w", err)
		}
		_ = os.Remove(archivePath)
		return wsDir, newLoop, nil

	default:
		return "", "", fmt.Errorf("不支持的归档格式: %s", filepath.Base(archivePath))
	}
}

// Wipe 卸载并彻底删除沙箱工作区、稀疏盘与归档包。
func (w *WorkspaceManager) Wipe(ctx context.Context, sandboxID, workspaceDir, loopImgPath, archivePath string) error {
	return w.Destroy(ctx, sandboxID, workspaceDir, loopImgPath, archivePath)
}

// Destroy 强制卸载该沙箱可能存在的全部 loop 挂载点，并彻底物理删除其宿主机目录、稀疏镜像及归档文件。
func (w *WorkspaceManager) Destroy(ctx context.Context, sandboxID, workspaceDir, loopImgPath, archivePath string) error {
	cleanID := strings.TrimSpace(sandboxID)
	if cleanID == "" || strings.ContainsAny(cleanID, `/\`) || cleanID == "." || cleanID == ".." {
		return fmt.Errorf("非法沙箱标识，拒绝删除工作区: %q", sandboxID)
	}

	baseDir := w.SandboxBaseDir(cleanID)
	if !isWithinDir(w.rootDir, baseDir) || filepath.Clean(baseDir) == filepath.Clean(w.rootDir) {
		return fmt.Errorf("沙箱目录越界，拒绝物理删除: %s", baseDir)
	}

	// 无论数据库是否记录 loopImgPath，均检查已知挂载目录并在 Linux 下卸载，防止残留 loop 设备占用。
	defaultMountDir := filepath.Join(baseDir, "fs")
	mountCandidates := []string{defaultMountDir}
	if workspaceDir != "" && filepath.Clean(workspaceDir) != filepath.Clean(defaultMountDir) {
		mountCandidates = append(mountCandidates, workspaceDir)
	}
	for _, dir := range mountCandidates {
		if err := w.unmountIfMounted(ctx, dir); err != nil {
			return err
		}
	}

	// 删除可能位于独立路径的稀疏镜像与压缩归档包（.img / .tar.zst / .tar.gz / .img.zst / .img.gz）。
	for _, extraPath := range []string{loopImgPath, archivePath} {
		if strings.TrimSpace(extraPath) == "" {
			continue
		}
		if err := os.Remove(extraPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("删除沙箱磁盘文件 %s 失败: %w", filepath.Base(extraPath), err)
		}
	}

	if err := os.RemoveAll(baseDir); err != nil {
		return fmt.Errorf("物理删除沙箱工作区目录失败: %w", err)
	}
	return nil
}

// unmountIfMounted 在 Linux 下检测目标目录是否为挂载点并执行惰性卸载。
func (w *WorkspaceManager) unmountIfMounted(ctx context.Context, dir string) error {
	if dir == "" || runtime.GOOS != "linux" {
		return nil
	}
	if !isMountPoint(dir) {
		return nil
	}
	cmd := exec.CommandContext(ctx, "umount", "-l", dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("卸载工作区挂载点失败: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ResolveSafeHostPath 将沙箱内路径安全映射为宿主机真实路径，严格阻断 `../` 路径穿越与任意符号链接逃逸。
func ResolveSafeHostPath(workspaceDir, relPath string) (string, error) {
	if strings.TrimSpace(workspaceDir) == "" {
		return "", errors.New("工作区根目录不能为空")
	}
	if strings.ContainsRune(relPath, '\x00') {
		return "", ErrPathEscape
	}

	realRoot, err := filepath.EvalSymlinks(workspaceDir)
	if err != nil {
		return "", fmt.Errorf("解析工作区真实根目录失败: %w", err)
	}
	realRoot = filepath.Clean(realRoot)

	normalized, err := normalizeWorkspaceRelPath(relPath)
	if err != nil {
		return "", err
	}
	if normalized == "." || normalized == "" {
		return realRoot, nil
	}

	// 逐段 Lstat + EvalSymlinks 校验，同时防御已存在软链接、目录软链接与悬空软链接逃逸。
	parts := strings.Split(normalized, "/")
	cur := realRoot
	for idx, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return "", ErrPathEscape
		}
		next := filepath.Join(cur, part)
		if !isWithinDir(realRoot, next) {
			return "", ErrPathEscape
		}

		fi, lstatErr := os.Lstat(next)
		if errors.Is(lstatErr, os.ErrNotExist) {
			// 从当前段往后均为待创建的新路径，不存在已有符号链接，只需拼完后做最终边界确认。
			remaining := append([]string{next}, parts[idx+1:]...)
			finalPath := filepath.Clean(filepath.Join(remaining...))
			if !isWithinDir(realRoot, finalPath) {
				return "", ErrPathEscape
			}
			return finalPath, nil
		}
		if lstatErr != nil {
			return "", fmt.Errorf("检查路径权限失败: %w", lstatErr)
		}

		if fi.Mode()&os.ModeSymlink != 0 {
			resolved, evalErr := filepath.EvalSymlinks(next)
			if evalErr != nil {
				// 悬空符号链接或符号链接环：读取目标并做保守校验，只要可能逃逸或无法确认留在工作区内即一律拦截。
				target, readErr := os.Readlink(next)
				if readErr != nil {
					return "", ErrPathEscape
				}
				var candidateTarget string
				if filepath.IsAbs(target) {
					candidateTarget = filepath.Clean(target)
				} else {
					candidateTarget = filepath.Clean(filepath.Join(cur, target))
				}
				if !isWithinDir(realRoot, candidateTarget) {
					return "", ErrPathEscape
				}
				// 即使悬空链接指向工作区内部，也禁止跨越悬空链再继续拼接子路径
				if idx < len(parts)-1 {
					return "", ErrPathEscape
				}
				return candidateTarget, nil
			}
			resolved = filepath.Clean(resolved)
			if !isWithinDir(realRoot, resolved) {
				return "", ErrPathEscape
			}
			cur = resolved
			continue
		}

		cur = next
	}

	if !isWithinDir(realRoot, cur) {
		return "", ErrPathEscape
	}
	return cur, nil
}

// normalizeWorkspaceRelPath 将容器内相对路径或 /workspace/... 绝对路径规范为不含前导斜杠与越界段的相对路径。
func normalizeWorkspaceRelPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" || p == "." {
		return ".", nil
	}
	// 统一将 Windows 反斜杠拒绝或按 POSIX 检查（沙箱为 Linux 环境）
	if strings.Contains(p, "\\") {
		p = strings.ReplaceAll(p, "\\", "/")
	}

	if strings.HasPrefix(p, "/") {
		cleaned := path.Clean(p)
		if cleaned == "/workspace" {
			return ".", nil
		}
		if strings.HasPrefix(cleaned, "/workspace/") {
			p = strings.TrimPrefix(cleaned, "/workspace/")
		} else {
			return "", ErrPathEscape
		}
	}

	cleaned := path.Clean(p)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", ErrPathEscape
	}
	return cleaned, nil
}

// isWithinDir 判断 target 是否严格位于 root 目录之内（或等于 root 本身）。
func isWithinDir(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

func createSparseExt4Image(ctx context.Context, imgPath string, sizeBytes int64) error {
	f, err := os.OpenFile(imgPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Truncate(imgPath, sizeBytes); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "mkfs.ext4", "-F", "-m", "0", "-q", imgPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// isMountPoint 通过解析 /proc/self/mountinfo 判断目录是否已被挂载（仅 Linux 有效）。
func isMountPoint(dir string) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	cleanDir := filepath.Clean(dir)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 5 && fields[4] == cleanDir {
			return true
		}
	}
	return false
}

func archiveDirTarZstd(ctx context.Context, srcDir, archivePath string) error {
	tarCmd := exec.CommandContext(ctx, "tar", "-cf", "-", "-C", srcDir, ".")
	zstdCmd := exec.CommandContext(ctx, "zstd", "-q", "-f", "-o", archivePath)

	pipe, err := tarCmd.StdoutPipe()
	if err != nil {
		return err
	}
	zstdCmd.Stdin = pipe
	if err := zstdCmd.Start(); err != nil {
		return err
	}
	if err := tarCmd.Run(); err != nil {
		_ = zstdCmd.Wait()
		return err
	}
	return zstdCmd.Wait()
}

func restoreDirTarZstd(ctx context.Context, archivePath, dstDir string) error {
	zstdCmd := exec.CommandContext(ctx, "zstd", "-q", "-d", "-c", archivePath)
	tarCmd := exec.CommandContext(ctx, "tar", "-xf", "-", "-C", dstDir)

	pipe, err := zstdCmd.StdoutPipe()
	if err != nil {
		return err
	}
	tarCmd.Stdin = pipe
	if err := tarCmd.Start(); err != nil {
		return err
	}
	if err := zstdCmd.Run(); err != nil {
		_ = tarCmd.Wait()
		return err
	}
	return tarCmd.Wait()
}

func archiveDirTarGz(srcDir, archivePath string) error {
	outFile, err := os.Create(archivePath)
	if err != nil {
		return err
	}
	defer outFile.Close()

	gz := gzip.NewWriter(outFile)
	defer gz.Close()

	tw := tar.NewWriter(gz)
	defer tw.Close()

	return filepath.Walk(srcDir, func(filePath string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcDir, filePath)
		if err != nil || rel == "." {
			return err
		}

		var linkTarget string
		if info.Mode()&os.ModeSymlink != 0 {
			linkTarget, err = os.Readlink(filePath)
			if err != nil {
				return err
			}
		}
		hdr, err := tar.FileInfoHeader(info, linkTarget)
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)

		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		f, err := os.Open(filePath)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(tw, f)
		return err
	})
}

func restoreDirTarGz(archivePath, dstDir string) error {
	inFile, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer inFile.Close()

	gz, err := gzip.NewReader(inFile)
	if err != nil {
		return err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	realRoot, err := filepath.EvalSymlinks(dstDir)
	if err != nil {
		return err
	}

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}

		cleanName := path.Clean(strings.TrimPrefix(hdr.Name, "./"))
		if cleanName == "." || cleanName == "" {
			continue
		}
		if cleanName == ".." || strings.HasPrefix(cleanName, "../") || strings.HasPrefix(cleanName, "/") {
			return ErrPathEscape
		}
		targetPath := filepath.Join(realRoot, filepath.FromSlash(cleanName))
		if !isWithinDir(realRoot, targetPath) {
			return ErrPathEscape
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(targetPath, os.FileMode(hdr.Mode)&0o777); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
				return err
			}
			f, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&0o777)
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, tr); err != nil {
				_ = f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
				return err
			}
			_ = os.Remove(targetPath)
			if err := os.Symlink(hdr.Linkname, targetPath); err != nil {
				return err
			}
		}
	}
	return nil
}

func gzipCompressFile(srcPath, dstPath string) error {
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dstPath)
	if err != nil {
		return err
	}
	defer out.Close()

	gz := gzip.NewWriter(out)
	if _, err := io.Copy(gz, in); err != nil {
		_ = gz.Close()
		return err
	}
	return gz.Close()
}

func gzipDecompressFile(srcPath, dstPath string) error {
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	gz, err := gzip.NewReader(in)
	if err != nil {
		return err
	}
	defer gz.Close()

	out, err := os.Create(dstPath)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, gz)
	return err
}

func clearDirContents(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}
