//go:build linux

package telemetry

import (
	"bufio"
	"bytes"
	"os"
	"strconv"
	"strings"
)

func fillOSMemoryAndLoad(dst *HostStats) {
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		var totalKB, availKB, freeKB, buffersKB, cachedKB uint64
		var hasAvail bool

		scanner := bufio.NewScanner(bytes.NewReader(data))
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 2 {
				continue
			}
			val, parseErr := strconv.ParseUint(fields[1], 10, 64)
			if parseErr != nil {
				continue
			}
			switch strings.TrimSuffix(fields[0], ":") {
			case "MemTotal":
				totalKB = val
			case "MemAvailable":
				availKB = val
				hasAvail = true
			case "MemFree":
				freeKB = val
			case "Buffers":
				buffersKB = val
			case "Cached":
				cachedKB = val
			}
		}

		if totalKB > 0 {
			if !hasAvail {
				availKB = freeKB + buffersKB + cachedKB
			}
			if availKB > totalKB {
				availKB = totalKB
			}
			dst.MemTotalBytes = totalKB * 1024
			dst.MemAvailableBytes = availKB * 1024
			dst.MemUsedBytes = (totalKB - availKB) * 1024
		}
	}

	if loadData, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(loadData))
		if len(fields) >= 3 {
			dst.LoadAvg1, _ = strconv.ParseFloat(fields[0], 64)
			dst.LoadAvg5, _ = strconv.ParseFloat(fields[1], 64)
			dst.LoadAvg15, _ = strconv.ParseFloat(fields[2], 64)
		}
	}
}
