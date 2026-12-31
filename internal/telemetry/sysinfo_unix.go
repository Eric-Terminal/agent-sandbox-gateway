//go:build linux || darwin

package telemetry

import (
	"os"
	"syscall"
)

func fillDiskUsage(path string, dst *HostStats) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return
	}
	bsize := uint64(st.Bsize)
	total := uint64(st.Blocks) * bsize
	avail := uint64(st.Bavail) * bsize
	free := uint64(st.Bfree) * bsize

	var used uint64
	if total >= free {
		used = total - free
	}
	dst.DiskTotalBytes = total
	dst.DiskUsedBytes = used
	dst.DiskAvailableBytes = avail
}

func allocatedFileBytes(fi os.FileInfo) int64 {
	if sys, ok := fi.Sys().(*syscall.Stat_t); ok && sys != nil {
		// POSIX st_blocks 固定以 512 字节为单位，可精确反映 ext4 稀疏文件的真实物理占盘大小。
		alloc := int64(sys.Blocks) * 512
		if alloc > 0 || fi.Size() == 0 {
			return alloc
		}
	}
	return fi.Size()
}
