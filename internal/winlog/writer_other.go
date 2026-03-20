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
