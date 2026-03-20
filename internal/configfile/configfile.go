package configfile

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Options holds duration settings read from a config file. Only non-nil fields were set in the file.
type Options struct {
	MaxDisabled *time.Duration
	Timeout     *time.Duration
}

type rawConfig struct {
	MaxDisabled string `json:"max_disabled" yaml:"max_disabled"`
	Timeout     string `json:"timeout" yaml:"timeout"`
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
	return &opts, nil
}
