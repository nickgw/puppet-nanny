//go:build !windows

package agent

func ensurePuppetServiceDisabledPlatform() error {
	return nil
}
