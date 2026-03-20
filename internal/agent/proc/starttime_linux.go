//go:build linux

package proc

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// StartTime returns the process start time for pid.
func StartTime(pid int) (time.Time, error) {
	if pid <= 0 {
		return time.Time{}, fmt.Errorf("invalid pid: %d", pid)
	}
	statPath := fmt.Sprintf("/proc/%d/stat", pid)
	data, err := os.ReadFile(statPath)
	if err != nil {
		return time.Time{}, err
	}
	// Comm is in parentheses and may contain spaces; start after last ") ".
	idx := strings.LastIndexByte(string(data), ')')
	if idx < 0 || idx+2 >= len(data) {
		return time.Time{}, fmt.Errorf("parse %s: missing comm", statPath)
	}
	fields := strings.Fields(string(data[idx+2:]))
	if len(fields) < 20 {
		return time.Time{}, fmt.Errorf("parse %s: short stat", statPath)
	}
	startTicks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse %s starttime: %w", statPath, err)
	}
	hz, err := unix.Sysconf(unix.SC_CLK_TCK)
	if err != nil || hz <= 0 {
		hz = 100
	}
	boot, err := linuxBootTime()
	if err != nil {
		return time.Time{}, err
	}
	sec := int64(boot) + int64(startTicks)/hz
	return time.Unix(sec, 0), nil
}

func linuxBootTime() (int64, error) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "btime ") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				break
			}
			return strconv.ParseInt(fields[1], 10, 64)
		}
	}
	return 0, fmt.Errorf("btime not found in /proc/stat")
}
