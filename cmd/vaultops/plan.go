package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"time"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/preflight"
)

var planHelp = cmdHelp{
	summary: "Inspect host resources and preview network/firewall policy (read-only)",
	usage:   "usage: vaultops plan --config FILE [--out FILE]",
	example: "vaultops plan --config ./vaultops.json --out /tmp/vaultops-plan.json",
}

func runPlanStreams(args []string, s streams) int {
	return runPlanWithStreams(args, s, commandOutput)
}

func runPlanWithRunner(args []string, out io.Writer, runner preflight.Runner) int {
	return runPlanWithStreams(args, bothStreams(out), runner)
}

func runPlanWithStreams(args []string, s streams, runner preflight.Runner) int {
	flags := flag.NewFlagSet("plan", flag.ContinueOnError)
	path := flags.String("config", "", "configuration file")
	root := flags.String("root", "", "deployment root (required for multi-host enrolled inventory)")
	catalogPath := flags.String("catalog", "", "optional pinned image catalog JSON")
	outPath := flags.String("out", "", "private plan file to save (0600)")
	if done, code := parseFlags(flags, args, planHelp, map[string]bool{"config": true}, s); done {
		return code
	}
	if *path == "" {
		return writeUsageError(s.err, "plan", "missing required flag(s): --config", planHelp.usage)
	}
	c, err := config.Read(*path)
	if err != nil {
		return write(s.err, fmt.Sprintf("configuration invalid: %s", err), 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if c.IsMultihost() {
		return runMultihostPlanOutput(ctx, *root, *catalogPath, *outPath, c, runner, s)
	}
	record, policy, facts, err := buildPlan(ctx, *path, c, runner)
	if err != nil {
		return write(s.err, fmt.Sprintf("plan blocked: %s", err), 1)
	}
	lines := []string{
		fmt.Sprintf("Host: %s, %d CPUs, %d MiB available memory", facts.Platform, facts.CPUs, facts.MemoryAvailableMiB),
		fmt.Sprintf("Runtime: Docker %s, Compose %s; config filesystem free: %d MiB", facts.DockerVersion, facts.ComposeVersion, facts.ConfigDiskFreeMiB),
		fmt.Sprintf("Database engine: %s; effective hostname: %s", c.DatabaseEngine(), c.EffectiveHostname()),
		fmt.Sprintf("Candidate private CIDR: %s", policy.Spec.Private),
		fmt.Sprintf("Owned bridges: %s (%s), %s (%s); managed IPv6 disabled", policy.FrontBridge, policy.Front, policy.AppBridge, policy.App),
		fmt.Sprintf("LAN HTTPS: %s:443 on %s; allowed client range: %s; proxy %s:8443; app %s:%d", policy.Spec.LANAddress, policy.Spec.LANDevice, policy.Spec.LAN, policy.ProxyFront, policy.VaultApp, 8080),
	}
	if policy.Spec.HasRemote {
		lines = append(lines, fmt.Sprintf("Remote path (default closed): provider=%s, remote bridge %s (%s), origin bridge %s (%s), tunnel=%s -> proxyOrigin=%s:8444",
			c.Networking.Remote.Provider, policy.RemoteBridge, policy.Remote, policy.OriginBridge, policy.Origin, policy.TunnelRemote, policy.ProxyOrigin))
	}
	if policy.Spec.HasBackupEgress {
		lines = append(lines, fmt.Sprintf("Offsite backup egress (default closed): provider=%s, backup bridge %s (%s), worker=%s",
			c.Backup.Remote.Provider, policy.BackupBridge, policy.Backup, policy.BackupWorker))
	}
	lines = append(lines, "Proposed owned nftables transaction (review on target before apply):")
	for _, line := range lines {
		if code := write(s.out, line, 0); code != 0 {
			return code
		}
	}
	if _, err := io.WriteString(s.out, policy.Rules()+policy.RemoteRules(false)+policy.BackupRules(false)); err != nil {
		return 1
	}
	if *outPath != "" {
		if err := writePlanFile(*outPath, record); err != nil {
			return write(s.err, fmt.Sprintf("plan file not saved: %s", err), 1)
		}
		if code := write(s.out, fmt.Sprintf("Private plan saved: %s", *outPath), 0); code != 0 {
			return code
		}
		if code := write(s.out, fmt.Sprintf("Next: apply on the target host as root:\n  vaultops apply --config %s --plan %s --root /srv/vaultops/%s", *path, *outPath, c.Metadata.Name), 0); code != 0 {
			return code
		}
	}
	return write(s.out, "Plan ready; apply remains subject to documented Vaultwarden 1.37.5 upstream key-rotation exception (#7927).", 0)
}

func commandOutput(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, args[0], args[1:]...).Output()
}
