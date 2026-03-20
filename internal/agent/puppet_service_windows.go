//go:build windows

package agent

import (
	"fmt"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const puppetWindowsServiceName = "puppet"

func ensurePuppetServiceDisabledPlatform() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service control manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(puppetWindowsServiceName)
	if err != nil {
		return fmt.Errorf("open service %q: %w", puppetWindowsServiceName, err)
	}
	defer s.Close()

	cfg, err := s.Config()
	if err != nil {
		return fmt.Errorf("query service %q config: %w", puppetWindowsServiceName, err)
	}
	if cfg.StartType != mgr.StartDisabled {
		cfg.StartType = mgr.StartDisabled
		cfg.DelayedAutoStart = false
		if err := s.UpdateConfig(cfg); err != nil {
			return fmt.Errorf("set service %q start type to disabled: %w", puppetWindowsServiceName, err)
		}
	}

	deadline := time.Now().Add(2 * time.Minute)
	for {
		st, err := s.Query()
		if err != nil {
			return fmt.Errorf("query service %q: %w", puppetWindowsServiceName, err)
		}
		switch st.State {
		case svc.Stopped:
			return nil
		case svc.Running:
			if _, err := s.Control(svc.Stop); err != nil {
				return fmt.Errorf("stop service %q: %w", puppetWindowsServiceName, err)
			}
		case svc.StopPending, svc.StartPending, svc.ContinuePending, svc.PausePending:
			// wait
		case svc.Paused:
			if _, err := s.Control(svc.Stop); err != nil {
				return fmt.Errorf("stop paused service %q: %w", puppetWindowsServiceName, err)
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timeout waiting for service %q to stop (state %v)", puppetWindowsServiceName, st.State)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
