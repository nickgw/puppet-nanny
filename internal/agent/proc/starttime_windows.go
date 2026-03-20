//go:build windows

package proc

import (
	"fmt"
	"time"

	"golang.org/x/sys/windows"
)

// StartTime returns the process start time for pid.
func StartTime(pid int) (time.Time, error) {
	if pid <= 0 {
		return time.Time{}, fmt.Errorf("invalid pid: %d", pid)
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return time.Time{}, err
	}
	defer windows.CloseHandle(h)
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return time.Time{}, err
	}
	return filetimeToGoTime(creation), nil
}

// filetimeToGoTime converts Windows FILETIME (100ns since 1601-01-01 UTC) to time.Time.
func filetimeToGoTime(ft windows.Filetime) time.Time {
	const epochDiff = 116444736000000000 // 100-ns units between 1601 and 1970
	t := int64(ft.LowDateTime) | int64(ft.HighDateTime)<<32
	// #nosec G115 -- FILETIME arithmetic; values fit int64 for realistic process times.
	ns := (t - epochDiff) * 100
	return time.Unix(0, ns).UTC()
}
