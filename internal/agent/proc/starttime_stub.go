//go:build !linux && !windows && !darwin

package proc

import (
	"fmt"
	"time"
)

// StartTime returns the process start time for pid, or an error if unsupported on this platform.
func StartTime(pid int) (time.Time, error) {
	if pid <= 0 {
		return time.Time{}, fmt.Errorf("invalid pid: %d", pid)
	}
	return time.Time{}, fmt.Errorf("process start time not implemented on this platform")
}
