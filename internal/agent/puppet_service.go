package agent

// EnsurePuppetServiceDisabled ensures the Puppet agent service is stopped and not
// configured to start automatically when ManageService is true. When false, it is a no-op.
func (n *Nanny) EnsurePuppetServiceDisabled() error {
	if !n.ManageService {
		return nil
	}
	return ensurePuppetServiceDisabledPlatform()
}
