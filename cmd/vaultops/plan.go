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

func runPlan(args []string, out io.Writer) int {
	return runPlanWithRunner(args, out, commandOutput)
}

func runPlanWithRunner(args []string, out io.Writer, runner preflight.Runner) int {
	flags := flag.NewFlagSet("plan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "configuration file")
	outPath := flags.String("out", "", "private plan file")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *path == "" {
		return write(out, "usage: vaultops plan --config FILE [--out FILE]", 2)
	}
	c, err := config.Read(*path)
	if err != nil {
		return write(out, fmt.Sprintf("configuration invalid: %s", err), 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	record, policy, facts, err := buildPlan(ctx, *path, c, runner)
	if err != nil {
		return write(out, fmt.Sprintf("plan blocked: %s", err), 1)
	}
	if code := write(out, fmt.Sprintf("Host: %s, %d CPUs, %d MiB available memory", facts.Platform, facts.CPUs, facts.MemoryAvailableMiB), 0); code != 0 {
		return code
	}
	if code := write(out, fmt.Sprintf("Runtime: Docker %s, Compose %s; config filesystem free: %d MiB", facts.DockerVersion, facts.ComposeVersion, facts.ConfigDiskFreeMiB), 0); code != 0 {
		return code
	}
	if code := write(out, fmt.Sprintf("Candidate private CIDR: %s", policy.Spec.Private), 0); code != 0 {
		return code
	}
	if code := write(out, fmt.Sprintf("Owned bridges: %s (%s), %s (%s); managed IPv6 disabled", policy.FrontBridge, policy.Front, policy.AppBridge, policy.App), 0); code != 0 {
		return code
	}
	if code := write(out, fmt.Sprintf("LAN HTTPS: %s:443 on %s; allowed client range: %s; proxy %s:8443; app %s:%d", policy.Spec.LANAddress, policy.Spec.LANDevice, policy.Spec.LAN, policy.ProxyFront, policy.VaultApp, 8080), 0); code != 0 {
		return code
	}
	if code := write(out, "Proposed owned nftables transaction (review on target before apply):", 0); code != 0 {
		return code
	}
	if _, err := io.WriteString(out, policy.Rules()); err != nil {
		return 1
	}
	if *outPath != "" {
		if err := writePlanFile(*outPath, record); err != nil {
			return write(out, fmt.Sprintf("plan file not saved: %s", err), 1)
		}
		if code := write(out, fmt.Sprintf("Private plan saved: %s", *outPath), 0); code != 0 {
			return code
		}
	}
	return write(out, "Plan ready; apply remains subject to documented Vaultwarden 1.37.5 upstream key-rotation exception (#7927).", 0)
}

func commandOutput(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, args[0], args[1:]...).Output()
}
