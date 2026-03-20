package configfile

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Options holds settings read from a config file. MaxDisabled and Timeout are nil when omitted; CertificateIssuer is normalized (trimmed, empty entries dropped).
// PuppetVerbosity is empty when omitted; callers default to verbose for the agent run.
// ManageService is false when omitted from the file.
// CertificateRenewWithin is nil when omitted; CertificateRenewCommand is empty when omitted.
type Options struct {
	MaxDisabled             *time.Duration
	Timeout                 *time.Duration
	CertificateIssuer       []string
	PuppetVerbosity         string
	ManageService           bool
	CertificateRenewWithin  *time.Duration
	CertificateRenewCommand string
}

type rawConfig struct {
	MaxDisabled             string `json:"max_disabled" yaml:"max_disabled"`
	Timeout                 string `json:"timeout" yaml:"timeout"`
	CertificateIssuer       []string `json:"certificate_issuers,omitempty" yaml:"certificate_issuers,omitempty"`
	PuppetVerbosity         string   `json:"puppet_verbosity,omitempty" yaml:"puppet_verbosity,omitempty"`
	ManageService           bool     `json:"manage_service,omitempty" yaml:"manage_service,omitempty"`
	CertificateRenewWithin  string   `json:"certificate_renew_within,omitempty" yaml:"certificate_renew_within,omitempty"`
	CertificateRenewCommand string   `json:"certificate_renew_command,omitempty" yaml:"certificate_renew_command,omitempty"`
}

// Load reads path and unmarshals as JSON or YAML. Empty or missing keys are ignored.
func Load(path string) (*Options, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw rawConfig
	if jerr := json.Unmarshal(b, &raw); jerr != nil {
		if yerr := yaml.Unmarshal(b, &raw); yerr != nil {
			return nil, fmt.Errorf("config: not valid JSON (%v) or YAML (%v)", jerr, yerr)
		}
	}
	var opts Options
	if s := strings.TrimSpace(raw.MaxDisabled); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil {
			return nil, fmt.Errorf("config: max_disabled: %w", err)
		}
		opts.MaxDisabled = &d
	}
	if s := strings.TrimSpace(raw.Timeout); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil {
			return nil, fmt.Errorf("config: timeout: %w", err)
		}
		opts.Timeout = &d
	}
	opts.CertificateIssuer = normalizeCertificateIssuer(raw.CertificateIssuer)
	if s := strings.TrimSpace(raw.PuppetVerbosity); s != "" {
		v, err := ParsePuppetVerbosity(s)
		if err != nil {
			return nil, fmt.Errorf("config: puppet_verbosity: %w", err)
		}
		opts.PuppetVerbosity = v
	}
	opts.ManageService = raw.ManageService
	if s := strings.TrimSpace(raw.CertificateRenewWithin); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil {
			return nil, fmt.Errorf("config: certificate_renew_within: %w", err)
		}
		opts.CertificateRenewWithin = &d
	}
	if s := strings.TrimSpace(raw.CertificateRenewCommand); s != "" {
		opts.CertificateRenewCommand = s
	}
	return &opts, nil
}

// ParsePuppetVerbosity returns one of notice, verbose, or debug. Empty input returns ("", nil).
func ParsePuppetVerbosity(s string) (string, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return "", nil
	}
	switch s {
	case "notice", "verbose", "debug":
		return s, nil
	default:
		return "", fmt.Errorf("invalid value %q (want notice, verbose, or debug)", s)
	}
}

func normalizeCertificateIssuer(in []string) []string {
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
