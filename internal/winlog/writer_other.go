//go:build !windows

package winlog

import (
	"io"
	"os"
)

// NewWriter returns os.Stdout on non-Windows (event log not used).
func NewWriter() (io.Writer, error) {
	return os.Stdout, nil
}

// NewWriters returns os.Stdout and os.Stderr on non-Windows (warning uses stderr).
func NewWriters() (io.Writer, io.Writer, io.Writer, error) {
	return os.Stdout, os.Stderr, os.Stderr, nil
}
