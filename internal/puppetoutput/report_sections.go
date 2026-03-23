package puppetoutput

import (
	"io"
	"strings"
	"sync"
)

// Puppet prints a final report with these section headers (exact line suffix ":").
var reportSectionOrder = []string{
	"Version",
	"Time",
	"Resources",
	"Events",
	"Changes",
	"Application",
}

var reportSectionHeaders map[string]string

func init() {
	reportSectionHeaders = make(map[string]string)
	for _, s := range reportSectionOrder {
		reportSectionHeaders[s+":"] = s
	}
}

func sectionNameForLine(line string) (name string, ok bool) {
	key := strings.TrimSpace(line)
	name, ok = reportSectionHeaders[key]
	return name, ok
}

// blockWriter matches winlog.Writer.WriteBlock on Windows for one Event Log entry per section.
type blockWriter interface {
	WriteBlock(msg string) error
}

func emitBlock(down io.Writer, block string) {
	if bw, ok := down.(blockWriter); ok {
		_ = bw.WriteBlock(block)
		return
	}
	_, _ = io.WriteString(down, block)
	if !strings.HasSuffix(block, "\n") {
		_, _ = io.WriteString(down, "\n")
	}
}

func emitLine(down io.Writer, line string) {
	_, _ = io.WriteString(down, line)
	_, _ = io.WriteString(down, "\n")
}

// ReportSectionWriter passes through output until the first Puppet summary section header,
// then buffers sections and emits them as single writes (one Windows event per section)
// in reportSectionOrder on Flush.
type ReportSectionWriter struct {
	down io.Writer
	mu   sync.Mutex
	buf  []byte

	inSummary    bool
	currentName  string
	currentLines []string
	sections     map[string][]string
}

// NewReportSectionWriter wraps down (e.g. nanny Stdout). Call Flush after the puppet process exits.
func NewReportSectionWriter(down io.Writer) *ReportSectionWriter {
	return &ReportSectionWriter{
		down:     down,
		sections: make(map[string][]string),
	}
}

func (r *ReportSectionWriter) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf = append(r.buf, p...)
	for {
		i := 0
		for i < len(r.buf) && r.buf[i] != '\n' && r.buf[i] != '\r' {
			i++
		}
		if i >= len(r.buf) {
			break
		}
		line := string(r.buf[:i])
		r.buf = r.buf[i:]
		if len(r.buf) > 0 && (r.buf[0] == '\n' || r.buf[0] == '\r') {
			r.buf = r.buf[1:]
		}
		r.consumeLine(line)
	}
	return len(p), nil
}

func (r *ReportSectionWriter) consumeLine(line string) {
	if !r.inSummary {
		if name, ok := sectionNameForLine(line); ok {
			r.inSummary = true
			r.currentName = name
			r.currentLines = []string{line}
			return
		}
		emitLine(r.down, line)
		return
	}
	if name, ok := sectionNameForLine(line); ok {
		r.closeCurrentSection()
		r.currentName = name
		r.currentLines = []string{line}
		return
	}
	r.currentLines = append(r.currentLines, line)
}

func (r *ReportSectionWriter) closeCurrentSection() {
	if r.currentName == "" {
		return
	}
	r.sections[r.currentName] = append([]string(nil), r.currentLines...)
	r.currentName = ""
	r.currentLines = nil
}

// Flush finishes any partial line in the buffer, emits buffered report sections in
// reportSectionOrder, then resets. Safe to call more than once.
func (r *ReportSectionWriter) Flush() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.buf) > 0 {
		line := string(r.buf)
		r.buf = r.buf[:0]
		if strings.TrimSpace(line) != "" {
			r.consumeLine(line)
		}
	}
	if r.inSummary {
		r.closeCurrentSection()
		for _, name := range reportSectionOrder {
			lines := r.sections[name]
			if len(lines) == 0 {
				continue
			}
			emitBlock(r.down, strings.Join(lines, "\n"))
		}
	}
	r.sections = make(map[string][]string)
	r.inSummary = false
	r.currentName = ""
	r.currentLines = nil
	return nil
}
