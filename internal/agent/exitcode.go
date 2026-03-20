package agent

// Puppet agent exit codes with --detailed-exitcodes (see puppet-agent(8)).
const (
	ExitNoChanges        = 0 // success, desired state (no changes or only benign cases per Puppet docs)
	ExitFailed           = 1 // run failed or not attempted (e.g. another run in progress)
	ExitChanged          = 2 // success with catalog changes
	ExitResourceFailures = 4 // run finished but some resources failed
	ExitChangedAndFailed = 6 // run finished with both changes and resource failures
)

// PuppetExitSummary returns a short description for logging and operators.
func PuppetExitSummary(code int) string {
	switch code {
	case ExitNoChanges:
		return "success with no changes"
	case ExitFailed:
		return "run failed or was not attempted"
	case ExitChanged:
		return "success with catalog changes"
	case ExitResourceFailures:
		return "completed with resource failures"
	case ExitChangedAndFailed:
		return "completed with changes and resource failures"
	default:
		return "non-standard agent exit code"
	}
}

// ServiceShouldSucceed reports whether the nanny exits 0 for systemd / Task Scheduler.
// Only a fully successful catalog run (no resource failures) is treated as service success.
func ServiceShouldSucceed(code int) bool {
	return code == ExitNoChanges || code == ExitChanged
}
