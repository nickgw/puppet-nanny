# puppet-nanny

A small Go wrapper around **one-shot** [`puppet agent`](https://www.puppet.com/docs/puppet/latest/man/agent.html) runs. It is meant to be driven by a scheduler (Windows Task Scheduler, cron, systemd timer) instead of the Puppet agent service: it checks host TLS state, respects disable locks, avoids overlapping runs, and maps Puppet’s `--detailed-exitcodes` into a process exit code suitable for automation.

## Why use it

- **Single run**: Invokes `puppet agent --onetime --no-daemonize` with `--detailed-exitcodes` so success vs. partial failure vs. hard failure is visible.
- **Paths from Puppet**: Uses `puppet config print` for state dir, lock files, config file, environment, host cert, and CA bundle—no hard-coded layout beyond default binary locations.
- **Host certificate**: Verifies the agent cert exists, is in its validity window, chains to `localcacert`, and optionally matches an **issuer allowlist** (same string form as in logs: `Host certificate issuer: ...`).
- **Optional renewal hook**: If configured, runs an external command when the cert is missing, expired, or expires within a chosen window (e.g. custom enrollment script).
- **Concurrency**: If another run holds the catalog PID lock, the nanny skips; if that run is older than the configured timeout, it can kill the stale process and proceed.
- **Disable lock**: If `agent_disabled` is present and newer than `max_disabled`, the nanny skips the run (exit 0). If the lock is **older** than `max_disabled`, it exits with an error so operators can remove a stale lock.
- **Windows**: Optional integration with the Windows Event Log for log output; optional **disable and stop** the `puppet` Windows service so only the nanny drives agent runs.

## Requirements

- [Puppet Agent](https://www.puppet.com/docs/puppet/latest/installing_and_upgrading.html) installed and enrolled enough for `puppet config print` to resolve `hostcert`, `localcacert`, and lock paths.
- To **build** from source: Go **1.25+** (see `go.mod`).

## Build

```bash
make build              # ./bin/puppet-nanny for current OS/arch
make build-linux        # ./bin/puppet-nanny-linux-amd64
make build-windows      # ./bin/puppet-nanny-windows-amd64.exe
```

Or:

```bash
go build -o bin/puppet-nanny ./cmd/nanny
```

The Makefile sets `main.version` via `-ldflags` (default `0.1.0`); use `-version` to print it.

## Usage

```text
puppet-nanny [-config path] [flags]
```

### Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-config` | (none) | JSON or YAML file (see below). CLI flags override file values when explicitly set. |
| `-max-disabled` | `4h` | If the disable lock file is **newer** than this age, skip the run. Older locks are treated as an error condition. |
| `-timeout` | `20m` | Puppet run timeout; also used as timeout for the certificate renew command. Used to decide if a catalog lock PID is **stale** (run longer than this → kill and continue). |
| `-certificate-issuer` | (none) | Repeatable. Host cert issuer DN must equal one value (trimmed), same form as logged. |
| `-puppet-verbosity` | `notice` | Agent log level: `notice`, `verbose`, or `debug`. |
| `-manage-service` | `false` | **Windows only**: set the `puppet` service start type to disabled and stop it if running. No effect on other OSes. |
| `-certificate-renew-within` | `0` | If set **and** `-certificate-renew-command` is set, run that command when the cert is missing, expired, or expires within this duration (e.g. `720h`). |
| `-certificate-renew-command` | (none) | Executable or script path for renewal. On Windows, `.ps1` runs via PowerShell; `.bat`/`.cmd` via `cmd /c`. |
| `-version` | | Print version and exit. |

### Config file (JSON or YAML)

Keys mirror the flags (durations use Go duration strings like `4h`, `20m`):

| Key | Type | Description |
|-----|------|-------------|
| `max_disabled` | string | Same as `-max-disabled`. |
| `timeout` | string | Same as `-timeout`. |
| `certificate_issuers` | array of strings | Same as repeating `-certificate-issuer`. |
| `puppet_verbosity` | string | `notice`, `verbose`, or `debug`. |
| `manage_service` | bool | Same as `-manage-service`. |
| `certificate_renew_within` | string | Same as `-certificate-renew-within`. |
| `certificate_renew_command` | string | Same as `-certificate-renew-command`. |

Example (`nanny.yaml`):

```yaml
---
max_disabled: 4h
timeout: 20m
certificate_issuers:
  - "CN=Puppet CA,O=Puppet Labs"
puppet_verbosity: notice
manage_service: true   # Windows only
certificate_renew_within: 720h
certificate_renew_command: C:\ProgramData\PuppetLabs\scripts\renew-cert.ps1
```

Run:

```bash
puppet-nanny -config /etc/puppet-nanny/nanny.yaml
```

## Process exit codes

The nanny exits **0** only when Puppet returns **0** (no changes) or **2** (success with changes)—i.e. no resource failures. Other Puppet detailed codes cause exit **1**, which is appropriate for systemd/Task Scheduler failure signaling.

| Puppet code | Meaning | Nanny exit |
|-------------|---------|------------|
| 0 | Success, no changes | 0 |
| 2 | Success with changes | 0 |
| 4 | Completed with resource failures | 1 |
| 6 | Changes and resource failures | 1 |
| 1 | Run failed / not attempted | 1 |

If the nanny skips because Puppet is disabled (lock present and within `max_disabled`), it exits **0**.

## Default Puppet binary paths

- **Windows**: `C:\Program Files\Puppet Labs\Puppet\bin\puppet.bat` (invoked via `cmd /c` so paths with spaces work).
- **Linux amd64**: `/opt/puppetlabs/puppet/bin/puppet`.
- **Else**: `puppet` on `PATH`.

## Logging

- **Non-Windows**: standard `log` output to stdout/stderr; the agent uses `--logdest syslog` by default on Linux.
- **Windows**: stdout/stderr from the nanny and the agent run are mapped to the Windows Event Log (Information / Warning / Error by severity).
