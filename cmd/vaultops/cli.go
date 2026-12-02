package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

const cliVersion = "vaultops (local Compose lifecycle CLI; config apiVersion vaultops.io/v1alpha1)"

const topHelp = `VaultOps: self-hosted Vaultwarden lifecycle CLI (local Compose)

Setup & Deployment:
  init                    Create a new private deployment configuration
  validate                Validate a configuration file without modifying host state
  plan                    Inspect host and preview network/firewall policy (read-only)
  apply                   Apply a saved plan and start isolated local services
  update                  Plan, validate in isolation, and apply pinned updates
  update-schedule         Install a timer for unattended patch updates (opt-in policy)
  uninstall               Safely remove owned services/rules while preserving backups

Operations & Diagnostics:
  status                  Show current deployment, network, TLS, and backup state
  doctor                  Run health and safety checks (exit 1 if degraded; --repair)
  health-check            Run health/disk/CA checks and record/dispatch notifications
  health-schedule         Install a systemd timer for periodic local health checks
  events                  Show recent local sanitized operational events
  notify-test             Test local event recording and configured notification adapters
  logs                    Display secret-redacted logs for owned Compose services
  audit                   Show recent audited lifecycle and access control events
  policy-restore          Reapply recorded owned nftables policy after host reboot

Remote Access:
  access                  Manage remote ingress, origin fence, and lockdown

Optional Management API & Dashboard:
  api                     Start optional management API / UI and manage operators

Multi-Host Inventory & Placement:
  node                    Discover, enroll, inspect, drain, remove, or revoke nodes
  placement               Compute and explain capacity-aware service placement

Account Enrollment:
  enroll                  Open a timed signup window for one LAN client IPv4
  enroll-close            Close any active registration window immediately

Backup & Recovery:
  backup                  Create a verified encrypted Restic snapshot and recovery kit
  backup-schedule         Install a systemd timer for scheduled encrypted backups
  restore-verify          Run an isolated end-to-end restore verification drill
  restore-verify-schedule Install a weekly systemd timer for restore verification
  kit-inspect             Validate and summarize an offline recovery kit
  restore                 Stage and verify a recovery kit onto a clean directory
  promote                 Promote verified staged data into a new deployment root

Other:
  help [COMMAND]   Show this help or detailed help for a command
  version          Show CLI version and supported configuration API

Run 'vaultops <command> --help' for flags, defaults, and examples.
`

type streams struct {
	out io.Writer
	err io.Writer
	in  io.Reader
}

func bothStreams(w io.Writer) streams {
	return streams{out: w, err: w, in: strings.NewReader("")}
}

type cmdHelp struct {
	summary string
	usage   string
	example string
}

func parseFlags(fs *flag.FlagSet, args []string, meta cmdHelp, required map[string]bool, s streams) (bool, int) {
	fs.SetOutput(io.Discard)
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		return true, writeSubcommandHelp(s.out, fs, meta, required)
	}
	if err != nil {
		return true, writeUsageError(s.err, fs.Name(), err.Error(), meta.usage)
	}
	if fs.NArg() != 0 {
		return true, writeUsageError(s.err, fs.Name(), "unexpected positional arguments", meta.usage)
	}
	return false, 0
}

func writeSubcommandHelp(out io.Writer, fs *flag.FlagSet, meta cmdHelp, required map[string]bool) int {
	var b strings.Builder
	fmt.Fprintf(&b, "%s - %s\n\nUsage:\n  %s\n\nFlags:\n", fs.Name(), meta.summary, meta.usage)
	fs.VisitAll(func(f *flag.Flag) {
		tag := ""
		if required[f.Name] {
			tag = " (required)"
		} else if f.DefValue != "" && f.DefValue != "false" {
			tag = fmt.Sprintf(" (default: %s)", f.DefValue)
		}
		fmt.Fprintf(&b, "  --%-16s %s%s\n", f.Name, f.Usage, tag)
	})
	fmt.Fprintf(&b, "  --%-16s Show this help message\n", "help")
	if meta.example != "" {
		fmt.Fprintf(&b, "\nExample:\n  %s\n", meta.example)
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return 1
	}
	return 0
}

func writeUsageError(errOut io.Writer, cmd, reason, usageLine string) int {
	var b strings.Builder
	if reason != "" {
		fmt.Fprintf(&b, "error: %s\n", reason)
	}
	fmt.Fprintf(&b, "%s\nRun 'vaultops %s --help' for details.\n", usageLine, cmd)
	if _, err := io.WriteString(errOut, b.String()); err != nil {
		return 1
	}
	return 2
}

type reqFlag struct {
	name  string
	value string
}

func requireFlags(s streams, cmd, usageLine string, reqs ...reqFlag) bool {
	var missing []string
	for _, r := range reqs {
		if r.value == "" {
			missing = append(missing, "--"+r.name)
		}
	}
	if len(missing) == 0 {
		return true
	}
	_ = writeUsageError(s.err, cmd, "missing required flag(s): "+strings.Join(missing, ", "), usageLine)
	return false
}
