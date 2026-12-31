//go:build !linux && !darwin

package telemetry

import "os"

func fillDiskUsage(_ string, _ *HostStats) {}

func allocatedFileBytes(fi os.FileInfo) int64 {
	return fi.Size()
}
