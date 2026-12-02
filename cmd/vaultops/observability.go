package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/management"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/observability"
	"vaultops.local/foundation/internal/recovery"
)

var eventsHelp = cmdHelp{
	summary: "Show recent local sanitized health, backup, and update events",
	usage:   "usage: vaultops events --root DIR [--limit 50] [--json]",
	example: "vaultops events --root /srv/vaultops/home --limit 20",
}

var notifyTestHelp = cmdHelp{
	summary: "Record a synthetic local event and test configured outbound notification adapters",
	usage:   "usage: vaultops notify-test --root DIR",
	example: "vaultops notify-test --root /srv/vaultops/home",
}

var healthCheckHelp = cmdHelp{
	summary: "Run local health, disk, certificate, and backup verification checks and emit notifications",
	usage:   "usage: vaultops health-check --root DIR [--min-disk-mib 512] [--cert-warn-days 14] [--json]",
	example: "vaultops health-check --root /srv/vaultops/home",
}

var healthScheduleHelp = cmdHelp{
	summary: "Install and enable a systemd timer for periodic local health checks",
	usage:   "usage: vaultops health-schedule --root DIR [--on-calendar *:0/15]",
	example: "sudo vaultops health-schedule --root /srv/vaultops/home --on-calendar *:0/15",
}

type healthReport struct {
	Deployment string                      `json:"deployment"`
	Healthy    bool                        `json:"healthy"`
	DiskFreeMB uint64                      `json:"diskFreeMiB"`
	LocalCA    observability.CertStatus    `json:"localCA"`
	Backup     string                      `json:"backup"`
	Issues     []string                    `json:"issues,omitempty"`
	Notified   *observability.NotifyResult `json:"notified,omitempty"`
}

func runEventsStreams(args []string, s streams) int {
	flags := flag.NewFlagSet("events", flag.ContinueOnError)
	root := flags.String("root", "", "deployment root")
	limit := flags.Int("limit", 50, "maximum events to display")
	jsonOut := flags.Bool("json", false, "output JSON")
	if done, code := parseFlags(flags, args, eventsHelp, map[string]bool{"root": true}, s); done {
		return code
	}
	if !requireFlags(s, "events", eventsHelp.usage, reqFlag{"root", *root}) {
		return 2
	}
	events, err := observability.ReadEvents(*root, *limit)
	if err != nil {
		return write(s.err, fmt.Sprintf("events unavailable: %s", err), 1)
	}
	if *jsonOut {
		raw, err := json.MarshalIndent(events, "", "  ")
		if err != nil {
			return 1
		}
		return write(s.out, string(raw), 0)
	}
	if len(events) == 0 {
		return write(s.out, "No local events recorded.", 0)
	}
	for _, ev := range events {
		line := fmt.Sprintf("%s [%s] %s: %s", ev.Timestamp.Format(time.RFC3339), ev.Severity, ev.Category, ev.Summary)
		if ev.Detail != "" {
			line += " (" + ev.Detail + ")"
		}
		if code := write(s.out, line, 0); code != 0 {
			return code
		}
	}
	return 0
}

func runNotifyTestStreams(args []string, s streams) int {
	return runNotifyTestWith(args, s, observability.Dispatcher{})
}

func runNotifyTestWith(args []string, s streams, disp observability.Dispatcher) int {
	flags := flag.NewFlagSet("notify-test", flag.ContinueOnError)
	root := flags.String("root", "", "deployment root")
	if done, code := parseFlags(flags, args, notifyTestHelp, map[string]bool{"root": true}, s); done {
		return code
	}
	if !requireFlags(s, "notify-test", notifyTestHelp.usage, reqFlag{"root", *root}) {
		return 2
	}
	cfg, err := config.Read(filepath.Join(*root, "config.json"))
	if err != nil {
		return write(s.err, fmt.Sprintf("notify-test failed: %s", err), 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res := disp.Dispatch(ctx, *root, cfg, observability.Event{
		Severity: observability.SeverityInfo,
		Category: "notifications",
		Summary:  "synthetic notification test",
	}, true)
	if !res.LocalRecorded {
		return write(s.err, fmt.Sprintf("notify-test failed to record local event: %s", res.Error), 1)
	}
	if res.Outbound == "failed" {
		return write(s.err, fmt.Sprintf("local event recorded, outbound delivery failed: %s", res.Error), 1)
	}
	return write(s.out, fmt.Sprintf("Local event recorded; outbound notification status: %s", res.Outbound), 0)
}

func runHealthCheckStreams(args []string, s streams) int {
	return runHealthCheckWith(args, s, realObsDeps(), observability.Dispatcher{})
}

func runHealthCheckWith(args []string, s streams, deps obsDeps, disp observability.Dispatcher) int {
	flags := flag.NewFlagSet("health-check", flag.ContinueOnError)
	root := flags.String("root", "", "deployment root")
	minDisk := flags.Uint64("min-disk-mib", 512, "minimum free MiB on deployment filesystem")
	certDays := flags.Int("cert-warn-days", 14, "warn when local CA expires within days")
	jsonOut := flags.Bool("json", false, "output structured JSON")
	if done, code := parseFlags(flags, args, healthCheckHelp, map[string]bool{"root": true}, s); done {
		return code
	}
	if !requireFlags(s, "health-check", healthCheckHelp.usage, reqFlag{"root", *root}) {
		return 2
	}
	record, err := deployment.Read(*root)
	if err != nil {
		return write(s.err, fmt.Sprintf("health-check failed: %s", err), 1)
	}
	cfg, err := config.Read(filepath.Join(*root, "config.json"))
	if err != nil {
		return write(s.err, fmt.Sprintf("health-check failed: %s", err), 1)
	}
	policy, err := networkpolicy.New(record.Policy)
	if err != nil {
		return write(s.err, fmt.Sprintf("health-check failed: %s", err), 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var issues []string
	if record.Phase != "applied" {
		issues = append(issues, "deployment phase is "+record.Phase)
	}
	if err := networkpolicy.Verify(ctx, policy, deployment.PolicyDir(*root), deps.nft); err != nil {
		issues = append(issues, "network policy unsafe or drifted")
	}
	observed, err := deps.observe(ctx, *root, record.Policy.LANAddress, cfg.EffectiveHostname(), deps.run)
	if err != nil {
		issues = append(issues, "service observation failed")
	} else {
		if observed.HTTPS != "verified" {
			issues = append(issues, "local HTTPS "+observed.HTTPS)
		}
		if observed.Listener != "verified" {
			issues = append(issues, "LAN listener "+observed.Listener)
		}
		if !management.ServiceRunning(observed.Services, compose.VaultService) || !management.ServiceRunning(observed.Services, compose.ProxyService) {
			issues = append(issues, "core service not running healthy")
		}
		if cfg.DatabaseEngine() == "postgres" && !management.ServiceRunning(observed.Services, compose.DBService) {
			issues = append(issues, "postgres service not running healthy")
		}
		if _, remoteOK := management.ObserveRemoteState(ctx, *root, policy, observed, deps.nft); !remoteOK {
			issues = append(issues, "remote fence or connector degraded")
		}
	}
	backup, backupErr := deps.backup(*root)
	if backupErr != nil || (backup != recovery.StatusVerifiedSnapshot && backup != recovery.StatusVerifiedLocalRemote) {
		if backup == "" {
			backup = "unknown"
		}
		issues = append(issues, "backup status: "+backup)
	}
	freeMB, diskErr := observability.CheckDiskSpace(*root, *minDisk)
	if diskErr != nil {
		issues = append(issues, diskErr.Error())
	}
	now := time.Now().UTC()
	if disp.Now != nil {
		now = disp.Now().UTC()
	}
	caStatus, caErr := observability.CheckLocalCA(*root, time.Duration(*certDays)*24*time.Hour, now)
	if caErr != nil {
		issues = append(issues, caErr.Error())
	}
	rep := healthReport{
		Deployment: record.Name, Healthy: len(issues) == 0,
		DiskFreeMB: freeMB, LocalCA: caStatus, Backup: backup, Issues: issues,
	}
	if !rep.Healthy {
		nRes := disp.Dispatch(ctx, *root, cfg, observability.Event{
			Severity: observability.SeverityCritical,
			Category: "health",
			Summary:  "deployment health check failed",
			Detail:   strings.Join(issues, "; "),
		}, false)
		rep.Notified = &nRes
	}
	if *jsonOut {
		raw, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return 1
		}
		code := 0
		if !rep.Healthy {
			code = 1
		}
		return write(s.out, string(raw), code)
	}
	if !rep.Healthy {
		_ = write(s.out, fmt.Sprintf("Health check FAILED for %s: %s", record.Name, strings.Join(issues, "; ")), 1)
		return 1
	}
	return write(s.out, fmt.Sprintf("Health check OK for %s (diskFree=%dMiB, localCA=%s, backup=%s)", record.Name, freeMB, caStatus.State, backup), 0)
}

func runHealthScheduleStreams(args []string, s streams) int {
	return runHealthScheduleWith(args, s, recovery.ScheduleHealth)
}

func runHealthScheduleWith(args []string, s streams, schedule func(context.Context, recovery.SimpleScheduleOptions) (string, error)) int {
	flags := flag.NewFlagSet("health-schedule", flag.ContinueOnError)
	root := flags.String("root", "", "owned deployment root")
	onCalendar := flags.String("on-calendar", "*:0/15", "systemd OnCalendar schedule")
	if done, code := parseFlags(flags, args, healthScheduleHelp, map[string]bool{"root": true}, s); done {
		return code
	}
	if !requireFlags(s, "health-schedule", healthScheduleHelp.usage, reqFlag{"root", *root}) {
		return 2
	}
	if os.Geteuid() != 0 && schedule == nil {
		return write(s.err, "health-schedule requires root privileges", 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	timer, err := schedule(ctx, recovery.SimpleScheduleOptions{Root: *root, OnCalendar: *onCalendar})
	if err != nil {
		return write(s.err, fmt.Sprintf("health schedule failed: %s", err), 1)
	}
	return write(s.out, fmt.Sprintf("Scheduled health check timer %s enabled.", timer), 0)
}
