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
	"github.com/nickgw/puppet-nanny/internal/puppetoutput"
	"github.com/nickgw/puppet-nanny/internal/winlog"
)

// version is populated by the Makefile LDFLAGS
var version = "development"

// issuerList supports repeatable -certificate-issuer flags (avoids comma-separated DNs).
type issuerList []string

func (s *issuerList) String() string {
	return strings.Join(*s, " | ")
}

func (s *issuerList) Set(v string) error {
	v = strings.TrimSpace(v)
	if v != "" {
		*s = append(*s, v)
	}
	return nil
}

func main() {
	const (
		defaultMaxDisabled = 4 * time.Hour
		defaultTimeout     = 20 * time.Minute
		defaultVerbosity   = "notice"
	)

	configPath := flag.String("config", "", "Path to JSON or YAML config (keys: max_disabled, timeout, certificate_issuers, certificate_renew_within, certificate_renew_command, puppet_verbosity, manage_service; durations like 4h, 20m)")
	maxDisabledFlag := flag.Duration("max-disabled", defaultMaxDisabled, "How long puppet can be disabled before warning/override")
	timeoutFlag := flag.Duration("timeout", defaultTimeout, "Maximum time allowed for a puppet run")
	puppetVerbosityFlag := flag.String("puppet-verbosity", defaultVerbosity, "Puppet agent log level for the run: notice, verbose, or debug (default notice; overrides config when set)")
	var certificateIssuerFlag issuerList
	flag.Var(&certificateIssuerFlag, "certificate-issuer", "Host cert issuer DN must match (repeatable); same form as log \"Host certificate issuer: ...\". Overrides config when set")
	showVersion := flag.Bool("version", false, "Print version and exit")
	manageServiceFlag := flag.Bool("manage-service", false, "If true, ensure the Puppet Windows service \"puppet\" is disabled and stopped (no effect on non-Windows; overrides config when set)")
	certRenewWithinFlag := flag.Duration("certificate-renew-within", 0, "If set with -certificate-renew-command, run that command when the host cert is missing, expired, or expires within this window (e.g. 720h); 0 disables")
	certRenewCommandFlag := flag.String("certificate-renew-command", "", "Path to a program or script to obtain a new host certificate; used with -certificate-renew-within (both required to enable)")
	flag.Parse()

	if *showVersion {
		log.Printf("Puppet Nanny version: %s", version)
		os.Exit(0)
	}

	maxDisabled := defaultMaxDisabled
	timeout := defaultTimeout
	puppetVerbosity := defaultVerbosity
	var certificateIssuer []string
	manageService := false
	certRenewWithin := time.Duration(0)
	certRenewCommand := ""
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
		certificateIssuer = opts.CertificateIssuer
		if opts.PuppetVerbosity != "" {
			puppetVerbosity = opts.PuppetVerbosity
		}
		manageService = opts.ManageService
		if opts.CertificateRenewWithin != nil {
			certRenewWithin = *opts.CertificateRenewWithin
		}
		certRenewCommand = opts.CertificateRenewCommand
	}
	flag.CommandLine.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "max-disabled":
			maxDisabled = *maxDisabledFlag
		case "timeout":
			timeout = *timeoutFlag
		case "certificate-issuer":
			certificateIssuer = append([]string(nil), certificateIssuerFlag...)
		case "puppet-verbosity":
			v, err := configfile.ParsePuppetVerbosity(*puppetVerbosityFlag)
			if err != nil {
				log.Fatalf("-puppet-verbosity: %v", err)
			}
			if v == "" {
				log.Fatalf("-puppet-verbosity: must be notice, verbose, or debug")
			}
			puppetVerbosity = v
		case "manage-service":
			manageService = *manageServiceFlag
		case "certificate-renew-within":
			certRenewWithin = *certRenewWithinFlag
		case "certificate-renew-command":
			certRenewCommand = strings.TrimSpace(*certRenewCommandFlag)
		}
	})

	if (certRenewWithin > 0 && certRenewCommand == "") || (certRenewWithin <= 0 && certRenewCommand != "") {
		log.Fatal("certificate renewal: set both -certificate-renew-within (non-zero) and -certificate-renew-command, or neither")
	}

	// 2. Initialize the Nanny logic from internal/agent
	nanny := &agent.Nanny{
		MaxDisabled:             maxDisabled,
		Timeout:                 timeout,
		CertificateIssuer:       certificateIssuer,
		PuppetVerbosity:         puppetVerbosity,
		ManageService:           manageService,
		CertificateRenewWithin:  certRenewWithin,
		CertificateRenewCommand: certRenewCommand,
	}

	// On Windows: agent stdout → Information, stderr → Error; completion summaries use Warning for partial failures (4/6).
	// Puppet's final report is grouped (Version, Time, …) into one log/event per section on Flush.
	var eventInfo, eventWarn, eventErr io.Writer
	var puppetLog *puppetoutput.ReportSectionWriter
	if runtime.GOOS == "windows" {
		info, warn, errOut, _ := winlog.NewWriters()
		eventInfo, eventWarn, eventErr = info, warn, errOut
		log.SetOutput(info)
		puppetLog = puppetoutput.NewReportSectionWriter(info)
		nanny.Stdout = puppetLog
		nanny.Stderr = errOut
	} else {
		eventInfo, eventWarn, eventErr = os.Stdout, os.Stderr, os.Stderr
		puppetLog = puppetoutput.NewReportSectionWriter(os.Stdout)
		nanny.Stdout = puppetLog
		nanny.Stderr = os.Stderr
	}
	defer func() { _ = puppetLog.Flush() }()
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

	log.Printf("Nanny starting (Version: %s)", version)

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
	if err := nanny.EnsurePuppetServiceDisabled(); err != nil {
		log.Printf("Puppet service management failed: %v", err)
		os.Exit(1)
	}
	rep, err := nanny.CheckHostCertificate()
	if err != nil {
		log.Printf("Host certificate check failed: %v", err)
		os.Exit(1)
	}

	log.Printf("Host certificate issuer: %s", rep.Issuer)
	log.Printf("Host certificate expires in %s (notAfter %s)", rep.ExpiresIn.Round(time.Second), rep.NotAfter.UTC().Format(time.RFC3339))

	if certRenewWithin > 0 {
		ran, err := nanny.RenewCertificateIfNeeded(context.Background())
		if err != nil {
			log.Printf("Certificate renewal failed: %v", err)
			os.Exit(1)
		}
		if ran {
			log.Printf("Ran certificate renew command: %s", certRenewCommand)
		}
	}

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
			if started, err := nanny.CatalogLockProcessStartTime(pid); err == nil {
				log.Printf("Active Puppet run detected via PID lock (PID: %d, started %s, running for %s). Skipping run.",
					pid, started.UTC().Format(time.RFC3339), time.Since(started).Round(time.Second))
			} else {
				log.Printf("Active Puppet run detected via PID lock (PID: %d). Skipping run.", pid)
			}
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
	_ = puppetLog.Flush()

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
