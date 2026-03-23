//go:build windows

package winlog

import (
	"io"
	"os"
	"regexp"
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

// SGR color/style sequences (e.g. \x1b[1;31m) — Event Log is plain text.
var ansiSGR = regexp.MustCompile("\x1b\\[[0-9;:]*m")

func stripANSI(s string) string {
	return ansiSGR.ReplaceAllString(s, "")
}

// sink holds the opened event log handle; Writers sharing a sink serialize ReportEvent.
type sink struct {
	el *eventlog.Log
	mu sync.Mutex
}

// Writer implements io.Writer and sends each line to the Windows Event Log at the
// configured severity (Information or Error).
type Writer struct {
	s   *sink
	typ uint16
	buf []byte
	mu  sync.Mutex
}

// NewWriter returns an io.Writer that writes Information events. If the event source
// cannot be opened, returns os.Stdout and nil so output still appears.
func NewWriter() (io.Writer, error) {
	s, err := openSink()
	if err != nil {
		return os.Stdout, nil
	}
	return &Writer{s: s, typ: windows.EVENTLOG_INFORMATION_TYPE}, nil
}

// NewWriters returns three io.Writers for Application log severity: Information, Warning,
// and Error. Puppet agent stdout/stderr should use the first and third; nanny summaries
// for partial catalog failures (exit 4 / 6) should use the Warning writer so Event Viewer
// can filter on level. If the event source cannot be opened, returns os.Stdout and
// os.Stderr (warning and error both stderr) with a nil error so output still appears.
func NewWriters() (info, warning, errOut io.Writer, _ error) {
	s, err := openSink()
	if err != nil {
		return os.Stdout, os.Stderr, os.Stderr, nil
	}
	return &Writer{s: s, typ: windows.EVENTLOG_INFORMATION_TYPE},
		&Writer{s: s, typ: windows.EVENTLOG_WARNING_TYPE},
		&Writer{s: s, typ: windows.EVENTLOG_ERROR_TYPE}, nil
}

func openSink() (*sink, error) {
	_ = ensureNetMsgSource(eventSourceName)
	el, err := eventlog.Open(eventSourceName)
	if err != nil {
		return nil, err
	}
	return &sink{el: el}, nil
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

// reportOEM uses ReportEvent with nine strings because netmsg.dll event 3299
// requires that; eventlog.Log.Info always passes a single string (numStrings=1).
func reportOEM(l *eventlog.Log, typ uint16, msg string) error {
	pMsg, err := windows.UTF16PtrFromString(msg)
	if err != nil {
		return err
	}
	pEmpty, err := windows.UTF16PtrFromString("")
	if err != nil {
		return err
	}
	ss := []*uint16{pMsg, pEmpty, pEmpty, pEmpty, pEmpty, pEmpty, pEmpty, pEmpty, pEmpty}
	return windows.ReportEvent(l.Handle, typ, 0, neLogOemCode, 0, 9, 0, &ss[0], nil)
}

func (w *Writer) emitLine(line string) {
	if len(line) > maxEventLen {
		line = line[:maxEventLen]
	}
	w.emitMessage(line)
}

func (w *Writer) emitMessage(msg string) {
	w.s.mu.Lock()
	_ = reportOEM(w.s.el, w.typ, msg)
	w.s.mu.Unlock()
}

// WriteBlock writes msg as a single event log entry, preserving embedded newlines.
// Use for multi-line summaries so Event Viewer shows one event per logical block.
func (w *Writer) WriteBlock(msg string) error {
	msg = stripANSI(msg)
	if len(msg) > maxEventLen {
		msg = msg[:maxEventLen]
	}
	w.emitMessage(msg)
	return nil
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
		line := stripANSI(strings.TrimSpace(string(w.buf[:i])))
		w.buf = w.buf[i:]
		if len(w.buf) > 0 && (w.buf[0] == '\n' || w.buf[0] == '\r') {
			w.buf = w.buf[1:]
		}
		if line != "" {
			w.emitLine(line)
		}
	}
	return len(p), nil
}

// Flush writes any remaining buffered line to the event log (e.g. before exit).
func (w *Writer) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.buf) > 0 {
		line := stripANSI(strings.TrimSpace(string(w.buf)))
		w.buf = w.buf[:0]
		if line != "" {
			w.emitLine(line)
		}
	}
}
