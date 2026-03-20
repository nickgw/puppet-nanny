//go:build windows

package winlog

import (
	"io"
	"os"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/eventlog"
)

const (
	eventSourceName = "Puppet Nanny"
	maxEventLen     = 32000

	// NeLogOemCode is the "generic OEM" event in netmsg.dll: message "%1 %2 ... %9".
	// See https://github.com/golang/go/issues/59780 — arbitrary IDs like 1 map to
	// unrelated system strings (e.g. event 1 → "Incorrect function.").
	neLogOemCode = uint32(3299)

	applicationEventLogKey = `SYSTEM\CurrentControlSet\Services\EventLog\Application`
)

// Writer implements io.Writer and sends each line to the Windows Event Log (Information).
type Writer struct {
	el  *eventlog.Log
	buf []byte
	mu  sync.Mutex
}

// NewWriter returns an io.Writer that writes to the Windows Event Log.
// Each line is logged as a separate Information event. If the event source
// cannot be opened, returns os.Stdout and nil so output still appears.
func NewWriter() (io.Writer, error) {
	// Register or refresh source to use netmsg.dll (same pattern as nginx/httpd).
	// Requires admin when the key is missing or needs correction; ignored otherwise.
	_ = ensureNetMsgSource(eventSourceName)
	el, err := eventlog.Open(eventSourceName)
	if err != nil {
		return os.Stdout, nil
	}
	return &Writer{el: el}, nil
}

func ensureNetMsgSource(name string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, applicationEventLogKey, registry.CREATE_SUB_KEY)
	if err != nil {
		return err
	}
	defer k.Close()
	sk, _, err := registry.CreateKey(k, name, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer sk.Close()
	if err := sk.SetExpandStringValue("EventMessageFile", `%SystemRoot%\System32\netmsg.dll`); err != nil {
		return err
	}
	types := uint32(eventlog.Info | eventlog.Warning | eventlog.Error)
	return sk.SetDWordValue("TypesSupported", types)
}

// reportOEMInfo uses ReportEvent with nine strings because netmsg.dll event 3299
// requires that; eventlog.Log.Info always passes a single string (numStrings=1).
func reportOEMInfo(l *eventlog.Log, msg string) error {
	pMsg, err := windows.UTF16PtrFromString(msg)
	if err != nil {
		return err
	}
	pEmpty, err := windows.UTF16PtrFromString("")
	if err != nil {
		return err
	}
	ss := []*uint16{pMsg, pEmpty, pEmpty, pEmpty, pEmpty, pEmpty, pEmpty, pEmpty, pEmpty}
	return windows.ReportEvent(l.Handle, windows.EVENTLOG_INFORMATION_TYPE, 0, neLogOemCode, 0, 9, 0, &ss[0], nil)
}

func (w *Writer) Write(p []byte) (n int, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		i := 0
		for i < len(w.buf) && w.buf[i] != '\n' && w.buf[i] != '\r' {
			i++
		}
		if i >= len(w.buf) {
			break
		}
		line := strings.TrimSpace(string(w.buf[:i]))
		w.buf = w.buf[i:]
		if len(w.buf) > 0 && (w.buf[0] == '\n' || w.buf[0] == '\r') {
			w.buf = w.buf[1:]
		}
		if line != "" {
			if len(line) > maxEventLen {
				line = line[:maxEventLen]
			}
			_ = reportOEMInfo(w.el, line)
		}
	}
	return len(p), nil
}

// Flush writes any remaining buffered line to the event log (e.g. before exit).
func (w *Writer) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.buf) > 0 {
		line := strings.TrimSpace(string(w.buf))
		w.buf = w.buf[:0]
		if line != "" {
			if len(line) > maxEventLen {
				line = line[:maxEventLen]
			}
			_ = reportOEMInfo(w.el, line)
		}
	}
}
