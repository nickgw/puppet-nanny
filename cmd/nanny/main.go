package main

import (
	"context"
	"flag"
	"io"
	"log"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/nickgw/puppet-nanny/internal/agent"
	"github.com/nickgw/puppet-nanny/internal/winlog"
)

// version is populated by the Makefile LDFLAGS
var version = "development"

func main() {
	// 1. Configuration via flags
	maxDisabled := flag.Duration("max-disabled", 4*time.Hour, "How long puppet can be disabled before warning/override")
	timeout := flag.Duration("timeout", 20*time.Minute, "Maximum time allowed for a puppet run")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		log.Printf("Puppet Nanny version: %s", version)
		os.Exit(0)
	}

	// 2. Initialize the Nanny logic from internal/agent
	nanny := &agent.Nanny{
		MaxDisabled: *maxDisabled,
		Timeout:     *timeout,
	}

	// On Windows, send stdout and log output to the Windows Event Log
	var eventWriter io.Writer
	if runtime.GOOS == "windows" {
		if w, err := winlog.NewWriter(); err == nil {
			eventWriter = w
			log.SetOutput(w)
			nanny.Stdout = w
			nanny.Stderr = w
		}
	}
	flushEventLog := func() {
		if eventWriter != nil {
			if f, ok := eventWriter.(interface{ Flush() }); ok {
				f.Flush()
			}
		}
	}
	defer flushEventLog()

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

	log.Printf("Nanny starting (Version: %s)", version)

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

	// 6. Final Reporting
	log.Printf("Puppet run completed with Exit Code: %d", exitCode)

	// Map Puppet's detailed exit codes for systemd status
	// 0: no changes, 2: success with changes
	if exitCode == 0 || exitCode == 2 {
		os.Exit(0)
	}

	// If codes are 4 (failure) or 6 (partial failure),
	// we exit with 1 so systemd sees the unit as 'failed'
	os.Exit(1)
}