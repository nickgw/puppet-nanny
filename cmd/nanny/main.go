package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/nickgw/puppet-nanny/internal/agent"
	"github.com/nickgw/puppet-nanny/internal/configfile"
	"github.com/nickgw/puppet-nanny/internal/winlog"
)

// version is populated by the Makefile LDFLAGS
var version = "development"

func main() {
	const (
		defaultMaxDisabled = 4 * time.Hour
		defaultTimeout     = 20 * time.Minute
	)

	configPath := flag.String("config", "", "Path to JSON or YAML config (keys: max_disabled, timeout; Go duration strings like 4h, 20m)")
	maxDisabledFlag := flag.Duration("max-disabled", defaultMaxDisabled, "How long puppet can be disabled before warning/override")
	timeoutFlag := flag.Duration("timeout", defaultTimeout, "Maximum time allowed for a puppet run")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		log.Printf("Puppet Nanny version: %s", version)
		os.Exit(0)
	}

	maxDisabled := defaultMaxDisabled
	timeout := defaultTimeout
	if strings.TrimSpace(*configPath) != "" {
		opts, err := configfile.Load(*configPath)
		if err != nil {
			log.Fatalf("Config file: %v", err)
		}
		if opts.MaxDisabled != nil {
			maxDisabled = *opts.MaxDisabled
		}
		if opts.Timeout != nil {
			timeout = *opts.Timeout
		}
	}
	flag.CommandLine.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "max-disabled":
			maxDisabled = *maxDisabledFlag
		case "timeout":
			timeout = *timeoutFlag
		}
	})

	// 2. Initialize the Nanny logic from internal/agent
	nanny := &agent.Nanny{
		MaxDisabled: maxDisabled,
		Timeout:     timeout,
	}

	// On Windows: agent stdout → Information, stderr → Error; completion summaries use Warning for partial failures (4/6).
	var eventInfo, eventWarn, eventErr io.Writer
	if runtime.GOOS == "windows" {
		info, warn, errOut, _ := winlog.NewWriters()
		eventInfo, eventWarn, eventErr = info, warn, errOut
		log.SetOutput(info)
		nanny.Stdout = info
		nanny.Stderr = errOut
	} else {
		eventInfo, eventWarn, eventErr = os.Stdout, os.Stderr, os.Stderr
	}
	defer func() {
		flush := func(w io.Writer) {
			if w == nil {
				return
			}
			if f, ok := w.(interface{ Flush() }); ok {
				f.Flush()
			}
		}
		flush(eventInfo)
		flush(eventWarn)
		flush(eventErr)
	}()

	// Set the puppet state directory
	if err := nanny.ResolveStatePathFromPuppet(context.Background()); err != nil {
		log.Printf("Could not get puppet state directory from puppet: %v", err)
	}

	// Resolve lock file paths from "puppet config print" when possible
	if err := nanny.ResolveCatalogLockPathFromPuppet(context.Background()); err != nil {
		log.Printf("Could not get agent catalog run lock path from puppet: %v", err)
	}

	if err := nanny.ResolveDisabledPathFromPuppet(context.Background()); err != nil {
		log.Printf("Could not get agent disabled lock path from puppet: %v", err)
	}

	if err := nanny.ResolveConfigFileFromPuppet(context.Background()); err != nil {
		log.Printf("Could not get puppet config file path from puppet: %v", err)
	}

	if err := nanny.ResolveEnvironmentFromPuppet(context.Background()); err != nil {
		log.Printf("Could not get puppet environment from puppet: %v", err)
	}

	if err := nanny.ResolveHostCertificateFromPuppet(context.Background()); err != nil {
		log.Printf("Could not get host certificate path from puppet: %v", err)
	}
	if err := nanny.ResolveLocalCACertFromPuppet(context.Background()); err != nil {
		log.Printf("Could not get localcacert path from puppet: %v", err)
	}
	rep, err := nanny.CheckHostCertificate()
	if err != nil {
		log.Printf("Host certificate check failed: %v", err)
		os.Exit(1)
	}
	log.Printf("Host certificate issuer: %s", rep.Issuer)
	log.Printf("Host certificate expires in %s (notAfter %s)", rep.ExpiresIn.Round(time.Second), rep.NotAfter.UTC().Format(time.RFC3339))

	log.Printf("Nanny starting (Version: %s)", version)
	log.Printf("Puppet environment: %s", nanny.Environment)

	// 3. Pre-flight Check: Is Puppet manually disabled?
	disabled, reason := nanny.IsDisabled()
	if disabled && strings.HasPrefix(reason, "EXPIRED:") {
		log.Printf("ERROR: Puppet disable lock expired: %s. Ignoring and running anyway.", reason)
		os.Exit(1)
	} else if disabled {
		log.Printf("Puppet is disabled: %s. Skipping run.", reason)
		os.Exit(0)
	}

	// 4. Pre-flight Check: Is another run already in progress?
	if pid, running := nanny.IsRunning(); running {
		stale, err := nanny.IsStale(pid)
		if err != nil {
			log.Printf("Could not check if Puppet run is stale: %v", err)
			os.Exit(1)
		}
		if stale {
			log.Printf("Puppet run is stale (PID: %d). Killing process.", pid)
			if err := nanny.Kill(pid); err != nil {
				log.Printf("Could not kill Puppet run: %v", err)
				os.Exit(1)
			}
			log.Printf("Puppet run killed (PID: %d).", pid)
		} else {
			log.Printf("Active Puppet run detected via PID lock (PID: %d). Skipping run.", pid)
			os.Exit(0)
		}
	}

	// 5. Execute Puppet Run
	log.Println("Initiating Puppet agent run...")
	exitCode, err := nanny.Execute(context.Background())

	if err != nil {
		// This handles execution failures (binary not found, etc.)
		log.Fatalf("Nanny encountered a fatal error: %v", err)
	}

	// 6. Final reporting: map each --detailed-exitcodes value to a clear message and Event Log severity (Windows).
	logPuppetOutcome(eventInfo, eventWarn, eventErr, exitCode)
	if agent.ServiceShouldSucceed(exitCode) {
		os.Exit(0)
	}
	os.Exit(1)
}

// logPuppetOutcome writes one summary line to the writer matching Puppet's exit semantics.
func logPuppetOutcome(info, warn, errW io.Writer, exitCode int) {
	summary := agent.PuppetExitSummary(exitCode)
	msg := fmt.Sprintf("Puppet run completed: %s (agent exit code %d)", summary, exitCode)
	var w io.Writer
	switch exitCode {
	case agent.ExitNoChanges, agent.ExitChanged:
		w = info
	case agent.ExitResourceFailures, agent.ExitChangedAndFailed:
		w = warn
	default:
		w = errW
	}
	log.New(w, "", log.LstdFlags).Println(msg)
}