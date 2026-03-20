//go:build !linux && !windows && !darwin

package agent

import (
	"fmt"
	"time"
)

func processStartTime(pid int) (time.Time, error) {
	if pid <= 0 {
		return time.Time{}, fmt.Errorf("invalid pid: %d", pid)
	}
	return time.Time{}, fmt.Errorf("process start time not implemented on this platform")
}
