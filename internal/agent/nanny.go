package agent

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nickgw/puppet-nanny/internal/agent/proc"
)

// Nanny handles the state checks and execution logic for Puppet runs.
type Nanny struct {
	StateDir    string
	MaxDisabled time.Duration
	Timeout     time.Duration
	// PuppetPath is the path to the puppet binary. If empty, DefaultPuppetPath() is used.
	PuppetPath string
	// Stdout and Stderr are the writers for the puppet run. If nil, os.Stdout and os.Stderr are used.
	Stdout io.Writer
	Stderr io.Writer
	// Lock paths from "puppet config print"; if set, used instead of StateDir + default names.
	catalogRunLockfile string
	disabledLockfile   string
	ConfigFile         string
	Environment        string
	HostCertificate    string
	// LocalCACert is the path from "puppet config print localcacert" (CA bundle for chain verification).
	LocalCACert string
	// CertificateIssuer, if non-empty, restricts the host cert to issuers whose DN string matches one entry (see ValidateHostCertificateIssuer).
	CertificateIssuer []string
	// PuppetVerbosity is notice, verbose, or debug (maps to puppet agent flags). Empty defaults to verbose in Execute.
	PuppetVerbosity string
	// ManageService, when true, ensures the Puppet agent service is disabled and stopped (Windows: service name "puppet").
	ManageService bool
	// CertificateRenewWithin, when > 0 with CertificateRenewCommand set, runs that command when the host cert is missing,
	// expired, or expires within this duration (measured from time.Now() to NotAfter).
	CertificateRenewWithin time.Duration
	// CertificateRenewCommand is a path to an executable or script that obtains a new host certificate.
	CertificateRenewCommand string
}

// DefaultPuppetPath returns the default puppet binary path for the current OS/arch.
// Windows: puppet.bat (Puppet Agent does not always ship puppet.exe next to it).
// .bat is executed via comSpec /c in puppetCommand so "Program Files" paths work.
// Linux amd64: /opt/puppetlabs/puppet/bin/puppet
func DefaultPuppetPath() string {
	if runtime.GOOS == "windows" {
		return `C:\Program Files\Puppet Labs\Puppet\bin\puppet.bat`
	}
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		return "/opt/puppetlabs/puppet/bin/puppet"
	}
	return "puppet" // fallback to PATH for other platforms
}

func (n *Nanny) LogDestination() string {
	if runtime.GOOS == "windows" {
		return "console"
	}
	return "syslog"
}

// ResolveStatePathFromPuppet runs "puppet config print" to discover the state directory.
func (n *Nanny) ResolveStatePathFromPuppet(ctx context.Context) error {
	puppetPath := n.PuppetPath
	if puppetPath == "" {
		puppetPath = DefaultPuppetPath()
	}
	statedir, err := n.puppetConfigPrint(ctx, puppetPath, "statedir")
	if err != nil {
		return fmt.Errorf("puppet config print statedir: %w", err)
	}
	n.StateDir = filepath.Clean(strings.TrimSpace(statedir))
	return nil
}

func (n *Nanny) ResolveDisabledPathFromPuppet(ctx context.Context) error {
	puppetPath := n.PuppetPath
	if puppetPath == "" {
		puppetPath = DefaultPuppetPath()
	}
	disabled, err := n.puppetConfigPrint(ctx, puppetPath, "agent_disabled_lockfile")
	if err != nil {
		return fmt.Errorf("puppet config print agent_disabled_lockfile: %w", err)
	}
	n.disabledLockfile = filepath.Clean(strings.TrimSpace(disabled))
	return nil
}

func (n *Nanny) ResolveEnvironmentFromPuppet(ctx context.Context) error {
	puppetPath := n.PuppetPath
	if puppetPath == "" {
		puppetPath = DefaultPuppetPath()
	}
	environment, err := n.puppetConfigPrint(ctx, puppetPath, "environment")
	if err != nil {
		return fmt.Errorf("puppet config print environment: %w", err)
	}
	n.Environment = filepath.Clean(strings.TrimSpace(environment))
	return nil
}

func (n *Nanny) ResolveHostCertificateFromPuppet(ctx context.Context) error {
	puppetPath := n.PuppetPath
	if puppetPath == "" {
		puppetPath = DefaultPuppetPath()
	}
	hostcertificate, err := n.puppetConfigPrint(ctx, puppetPath, "hostcert")
	if err != nil {
		return fmt.Errorf("puppet config print hostcert: %w", err)
	}
	s := strings.TrimSpace(hostcertificate)
	if s == "" {
		n.HostCertificate = ""
	} else {
		n.HostCertificate = filepath.Clean(s)
	}
	return nil
}

func (n *Nanny) ResolveLocalCACertFromPuppet(ctx context.Context) error {
	puppetPath := n.PuppetPath
	if puppetPath == "" {
		puppetPath = DefaultPuppetPath()
	}
	localcacert, err := n.puppetConfigPrint(ctx, puppetPath, "localcacert")
	if err != nil {
		return fmt.Errorf("puppet config print localcacert: %w", err)
	}
	s := strings.TrimSpace(localcacert)
	if s == "" {
		n.LocalCACert = ""
	} else {
		n.LocalCACert = filepath.Clean(s)
	}
	return nil
}

// HostCertificateReport summarizes the agent cert after a successful CheckHostCertificate.
type HostCertificateReport struct {
	Issuer    string
	ExpiresIn time.Duration // remaining time until NotAfter
	NotAfter  time.Time
}

// CheckHostCertificate ensures the agent certificate exists, is within its validity window,
// and chains to the CA in LocalCACert (Puppet's localcacert), validating the issuing CA.
func (n *Nanny) CheckHostCertificate() (*HostCertificateReport, error) {
	if n.HostCertificate == "" || n.HostCertificate == "." || n.HostCertificate == ".." {
		return nil, fmt.Errorf("host certificate path is empty or invalid (puppet config print hostcert returned no usable path; is the agent enrolled?)")
	}
	if n.LocalCACert == "" || n.LocalCACert == "." || n.LocalCACert == ".." {
		return nil, fmt.Errorf("local CA certificate path is empty or invalid (puppet config print localcacert returned no usable path)")
	}
	certPEM, err := os.ReadFile(n.HostCertificate)
	if err != nil {
		return nil, fmt.Errorf("read host certificate %q: %w", n.HostCertificate, err)
	}
	cert, err := parseFirstPEMCertificate(certPEM)
	if err != nil {
		return nil, fmt.Errorf("parse host certificate %q: %w", n.HostCertificate, err)
	}
	now := time.Now()
	issuer := cert.Issuer.String()
	if now.Before(cert.NotBefore) {
		return nil, fmt.Errorf("host certificate %q not valid until %s (issuer %q)", n.HostCertificate, cert.NotBefore.UTC().Format(time.RFC3339), issuer)
	}
	if now.After(cert.NotAfter) {
		return nil, fmt.Errorf("host certificate %q expired on %s (issuer %q)", n.HostCertificate, cert.NotAfter.UTC().Format(time.RFC3339), issuer)
	}
	caPEM, err := os.ReadFile(n.LocalCACert)
	if err != nil {
		return nil, fmt.Errorf("read local CA bundle %q: %w", n.LocalCACert, err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("no certificates found in local CA bundle %q", n.LocalCACert)
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
	}); err != nil {
		return nil, fmt.Errorf("host certificate %q does not verify against %q (issuer %q): %w", n.HostCertificate, n.LocalCACert, issuer, err)
	}
	if err := ValidateHostCertificateIssuer(cert, n.CertificateIssuer); err != nil {
		return nil, err
	}
	return &HostCertificateReport{
		Issuer:    issuer,
		ExpiresIn: cert.NotAfter.Sub(now),
		NotAfter:  cert.NotAfter,
	}, nil
}

// RenewCertificateIfNeeded runs CertificateRenewCommand when the host cert path is unusable, the cert is expired,
// or remaining lifetime is <= CertificateRenewWithin. No-op when CertificateRenewWithin <= 0 or CertificateRenewCommand is empty.
// The returned bool is true when the command was executed (successfully).
func (n *Nanny) RenewCertificateIfNeeded(ctx context.Context) (ran bool, err error) {
	if n.CertificateRenewWithin <= 0 || strings.TrimSpace(n.CertificateRenewCommand) == "" {
		return false, nil
	}
	needed, err := n.hostCertRenewalNeeded()
	if err != nil {
		return false, err
	}
	if !needed {
		return false, nil
	}
	childCtx, cancel := context.WithTimeout(ctx, n.Timeout)
	defer cancel()
	cmd := commandForExecutable(childCtx, strings.TrimSpace(n.CertificateRenewCommand))
	stdout, stderr := n.Stdout, n.Stderr
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		if childCtx.Err() == context.DeadlineExceeded {
			return false, fmt.Errorf("certificate renew command timed out after %v", n.Timeout)
		}
		return false, fmt.Errorf("certificate renew command: %w", err)
	}
	return true, nil
}

func (n *Nanny) hostCertRenewalNeeded() (bool, error) {
	if n.HostCertificate == "" || n.HostCertificate == "." || n.HostCertificate == ".." {
		return true, nil
	}
	certPEM, err := os.ReadFile(n.HostCertificate)
	if err != nil {
		if os.IsNotExist(err) {
			return true, nil
		}
		return false, fmt.Errorf("read host certificate for renewal check: %w", err)
	}
	cert, err := parseFirstPEMCertificate(certPEM)
	if err != nil {
		return false, fmt.Errorf("parse host certificate for renewal check: %w", err)
	}
	now := time.Now()
	if now.After(cert.NotAfter) {
		return true, nil
	}
	return cert.NotAfter.Sub(now) <= n.CertificateRenewWithin, nil
}

// commandForExecutable builds exec.Cmd for an external program. On Windows, .ps1 runs via powershell.exe -File;
// .bat/.cmd run via ComSpec /c.
func commandForExecutable(ctx context.Context, path string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".ps1":
			ps := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
			if sr := os.Getenv("SystemRoot"); sr != "" {
				ps = filepath.Join(sr, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
			}
			return exec.CommandContext(ctx, ps, "-NoProfile", "-WindowStyle", "Hidden", "-File", path)
		case ".bat", ".cmd":
			comspec := os.Getenv("ComSpec")
			if comspec == "" {
				if sr := os.Getenv("SystemRoot"); sr != "" {
					comspec = filepath.Join(sr, "System32", "cmd.exe")
				} else {
					comspec = `C:\Windows\System32\cmd.exe`
				}
			}
			return exec.CommandContext(ctx, comspec, "/c", path)
		}
	}
	return exec.CommandContext(ctx, path)
}

// ValidateHostCertificateIssuer returns nil if allowed is empty or if cert.Issuer matches one entry after trimming.
// Matching uses crypto/x509/pkix.Name.String() form (same as logged "Host certificate issuer: ...").
func ValidateHostCertificateIssuer(cert *x509.Certificate, allowed []string) error {
	if len(allowed) == 0 {
		return nil
	}
	got := strings.TrimSpace(cert.Issuer.String())
	for _, a := range allowed {
		if got == strings.TrimSpace(a) {
			return nil
		}
	}
	return fmt.Errorf("host certificate issuer %q is not in the allowed list %q", got, allowed)
}

func parseFirstPEMCertificate(pemData []byte) (*x509.Certificate, error) {
	for {
		var block *pem.Block
		block, pemData = pem.Decode(pemData)
		if block == nil {
			return nil, fmt.Errorf("no PEM certificate block found")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		return x509.ParseCertificate(block.Bytes)
	}
}

// ResolveLockPathsFromPuppet runs "puppet config print" to discover the catalog run and
// disabled lock file paths. If successful, CatalogLock() and DisableLock() use these
// paths; otherwise they fall back to StateDir + default filenames.
func (n *Nanny) ResolveCatalogLockPathFromPuppet(ctx context.Context) error {
	puppetPath := n.PuppetPath
	if puppetPath == "" {
		puppetPath = DefaultPuppetPath()
	}
	catalog, err := n.puppetConfigPrint(ctx, puppetPath, "agent_catalog_run_lockfile")
	if err != nil {
		return fmt.Errorf("puppet config print agent_catalog_run_lockfile: %w", err)
	}
	n.catalogRunLockfile = filepath.Clean(strings.TrimSpace(catalog))
	return nil
}

func (n *Nanny) ResolveConfigFileFromPuppet(ctx context.Context) error {
	puppetPath := n.PuppetPath
	if puppetPath == "" {
		puppetPath = DefaultPuppetPath()
	}

	config, err := n.puppetConfigPrint(ctx, puppetPath, "config")
	if err != nil {
		return fmt.Errorf("puppet config print config: %w", err)
	}
	n.ConfigFile = filepath.Clean(strings.TrimSpace(config))
	return nil
}

func (n *Nanny) puppetConfigPrint(ctx context.Context, puppetPath, key string) (string, error) {
	cmd := puppetCommand(ctx, puppetPath, "config", "print", key)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return trimPuppetConfigOutput(string(out)), nil
}

// trimPuppetConfigOutput trims space and a single pair of surrounding quotes from
// "puppet config print" lines (some versions emit quoted paths on Windows).
func trimPuppetConfigOutput(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if s[0] == '"' && s[len(s)-1] == '"' {
			return s[1 : len(s)-1]
		}
		if s[0] == '\'' && s[len(s)-1] == '\'' {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// puppetCommand builds exec.Cmd for puppet. On Windows, .bat/.cmd must be run as
// comSpec /c <path> <args> so paths with spaces are quoted by the runtime instead of
// being split into 'C:\Program' and 'Files\...'.
func puppetCommand(ctx context.Context, puppetPath string, args ...string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		switch strings.ToLower(filepath.Ext(puppetPath)) {
		case ".bat", ".cmd":
			comspec := os.Getenv("ComSpec")
			if comspec == "" {
				if sr := os.Getenv("SystemRoot"); sr != "" {
					comspec = filepath.Join(sr, "System32", "cmd.exe")
				} else {
					comspec = `C:\Windows\System32\cmd.exe`
				}
			}
			cmdLine := append([]string{"/c", puppetPath}, args...)
			return exec.CommandContext(ctx, comspec, cmdLine...)
		}
	}
	return exec.CommandContext(ctx, puppetPath, args...)
}

// CatalogLock returns the path to the puppet agent run lock.
// Uses the path from "puppet config print agent_catalog_run_lockfile" when available.
func (n *Nanny) CatalogLock() string {
	if n.catalogRunLockfile != "" {
		return n.catalogRunLockfile
	}
	return filepath.Join(n.StateDir, "agent_catalog_run.lock")
}

// DisableLock returns the path to the puppet agent disabled lock.
// Uses the path from "puppet config print agent_disabled_lockfile" when available.
func (n *Nanny) DisableLock() string {
	if n.disabledLockfile != "" {
		return n.disabledLockfile
	}
	return filepath.Join(n.StateDir, "agent_disabled.lock")
}

// IsDisabled checks if the puppet agent is manually disabled and if the
// lockout has exceeded the allowed duration.
func (n *Nanny) IsDisabled() (bool, string) {
	info, err := os.Stat(n.DisableLock())
	if os.IsNotExist(err) {
		return false, ""
	}

	// Capture the reason provided by the engineer
	reason, _ := os.ReadFile(n.DisableLock())
	msg := strings.TrimSpace(string(reason))

	// Enforcement logic: has the lockout expired?
	if time.Since(info.ModTime()) > n.MaxDisabled {
		// We return false here to indicate that we should NOT respect
		// the lock anymore, effectively "overriding" the disable.
		return true, fmt.Sprintf("EXPIRED: %s", msg)
	}

	return true, msg
}

// IsRunning checks for an active puppet process via the PID lock file.
// IsRunning returns (pid, true) if a puppet agent process is actively running according to the lockfile,
// (0, false) if not running or lock/pid is stale/corrupt.
// No error is returned, as the function only cares about active status and associated pid.
func (n *Nanny) IsRunning() (int, bool) {
	data, err := os.ReadFile(n.CatalogLock())
	if os.IsNotExist(err) {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return 0, false
	}
	defer process.Release()

	// Windows: FindProcess opens the target pid and fails if it cannot (see os.FindProcess docs).
	// Do not call Signal(os.Kill) here — on Windows that invokes TerminateProcess and kills the pid,
	// which can tear down an unrelated process (e.g. shell) if the lock is wrong or the pid was reused.
	if runtime.GOOS == "windows" {
		return pid, true
	}
	if err := process.Signal(syscall.Signal(0)); err != nil {
		return 0, false
	}
	return pid, true
}

// CatalogLockProcessStartTime returns the OS-reported start time of the process holding the catalog lock PID.
func (n *Nanny) CatalogLockProcessStartTime(pid int) (time.Time, error) {
	return proc.StartTime(pid)
}

// IsStale reports whether the process in the catalog lock has been running longer than n.Timeout.
// If the PID cannot be queried or start time is unavailable, it returns (false, nil) so the nanny
// does not kill a run it cannot measure.
func (n *Nanny) IsStale(pid int) (bool, error) {
	startTime, err := proc.StartTime(pid)
	if err != nil {
		return false, nil
	}
	return time.Since(startTime) > n.Timeout, nil
}

// Kill terminates the process with the given PID (SIGKILL on Unix, TerminateProcess on Windows).
func (n *Nanny) Kill(pid int) error {
	if pid <= 0 {
		return fmt.Errorf("invalid pid: %d", pid)
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Kill()
}

func puppetVerbosityLevel(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	switch s {
	case "notice", "verbose", "debug":
		return s
	default:
		return "verbose"
	}
}

// Execute runs the puppet agent and returns the detailed exit code.
func (n *Nanny) Execute(ctx context.Context) (int, error) {
	// Create a sub-context for the specific execution timeout
	childCtx, cancel := context.WithTimeout(ctx, n.Timeout)
	defer cancel()

	// --detailed-exitcodes allows the nanny to distinguish between
	// "no changes", "success", and "failure".
	puppetPath := n.PuppetPath
	if puppetPath == "" {
		puppetPath = DefaultPuppetPath()
	}
	args := []string{
		"agent",
		"--detailed-exitcodes",
		"--color", "false",
		"--onetime",
		"--no-daemonize",
		"--no-usecacheonfailure",
	}
	switch puppetVerbosityLevel(n.PuppetVerbosity) {
	case "debug":
		args = append(args, "--debug")
	case "verbose":
		args = append(args, "--verbose")
	}
	if n.ConfigFile != "" {
		args = append(args, "--config", n.ConfigFile)
	}
	args = append(args,
		"--waitforcert", "30",
		"--logdest", n.LogDestination(), // is syslog,console viable to handle both windows and linux?
		"--detailed-exitcode",
		"--no-usecacheonfailure",
		"--color", "false",
	)
	cmd := puppetCommand(childCtx, puppetPath, args...)

	stdout, stderr := n.Stdout, n.Stderr
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()

	// Handle Timeout
	if childCtx.Err() == context.DeadlineExceeded {
		return -1, fmt.Errorf("puppet run timed out after %v", n.Timeout)
	}

	// Handle Process Exit
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			// With --detailed-exitcodes: 1 (failure), 2 (changed), 4 (resource failures), 6 (both).
			return exitErr.ExitCode(), nil
		}
		return -1, fmt.Errorf("command execution failed: %w", err)
	}

	return 0, nil
}
