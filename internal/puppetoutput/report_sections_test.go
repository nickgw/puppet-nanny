package puppetoutput

import (
	"bytes"
	"strings"
	"testing"
)

func TestReportSectionWriter_orderAndGrouping(t *testing.T) {
	var buf bytes.Buffer
	w := NewReportSectionWriter(&buf)
	sample := `Notice: Starting
Application:
         Run mode: agent
Changes:
Events:
          Failure: 1
Resources:
      Out of sync: 1
Time:
           Anchor: 0.00
Version:
           Puppet: 7.18.0
`
	if _, err := w.Write([]byte(sample)); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}

	out := buf.String()
	if !strings.Contains(out, "Notice: Starting") {
		t.Fatalf("preamble missing: %q", out)
	}
	// After flush, sections appear in Version → … → Application order as contiguous blocks.
	vPos := strings.Index(out, "Version:")
	tPos := strings.Index(out, "Time:")
	aPos := strings.Index(out, "Application:")
	if vPos < 0 || tPos < 0 || aPos < 0 {
		t.Fatalf("missing section headers in %q", out)
	}
	if !(vPos < tPos && tPos < aPos) {
		t.Fatalf("expected Version then Time then Application in output, got positions v=%d t=%d a=%d\n%s", vPos, tPos, aPos, out)
	}
	// Each section block should be one write: Version block includes Puppet line without a newline between unrelated sections.
	if !strings.Contains(out, "Version:\n           Puppet:") {
		t.Fatalf("Version section not grouped: %q", out)
	}
}

func TestReportSectionWriter_preambleOnly(t *testing.T) {
	var buf bytes.Buffer
	w := NewReportSectionWriter(&buf)
	if _, err := w.Write([]byte("line one\nline two\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "line one\nline two\n" {
		t.Fatalf("got %q", buf.String())
	}
}
