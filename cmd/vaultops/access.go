package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"vaultops.local/foundation/internal/access"
	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/operations"
	"vaultops.local/foundation/internal/remote/cloudflare"
)

type accessDeps struct {
	nft      networkpolicy.Executor
	run      compose.Runner
	provider access.ProviderAdapter
	local    func(context.Context) error
	now      func() time.Time
}

var accessHelp = cmdHelp{
	summary: "Manage remote ingress, origin fence, and emergency lockdown",
	usage:   "usage: vaultops access <enable|disable|lockdown|unlock|status|reconcile> --root DIR [options]",
	example: "sudo vaultops access disable --root /srv/vaultops/home",
}

var auditHelp = cmdHelp{
	summary: "Show recent audited lifecycle and access control events",
	usage:   "usage: vaultops audit --root DIR [--limit 50] [--json]",
	example: "vaultops audit --root /srv/vaultops/home --limit 20",
}

func runAccessStreams(args []string, s streams) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		code := 0
		if len(args) == 0 {
			code = 2
		}
		out := s.out
		if code != 0 {
			out = s.err
		}
		return write(out, accessHelp.summary+"\n\nUsage:\n  "+accessHelp.usage+"\n\nSubcommands:\n  enable     Open origin fence and start configured remote connector\n  disable    Close origin fence, cut remote streams, and stop connector\n  lockdown   Emergency close and block automatic/reconciled re-enable\n  unlock     Clear emergency lockdown to disabled (--confirm "+access.UnlockConfirmation+")\n  status     Show durable access state and verification status\n  reconcile  Reconcile remote origin fence on boot (--boot)\n", code)
	}
	return runAccessWithDeps(args[0], args[1:], s, accessDeps{
		nft: nftCommand, run: compose.CommandOutput, now: func() time.Time { return time.Now().UTC() },
	})
}

func runAccessWithDeps(sub string, args []string, s streams, deps accessDeps) int {
	flags := flag.NewFlagSet("access "+sub, flag.ContinueOnError)
	root := flags.String("root", "", "deployment root")
	confirm := flags.String("confirm", "", "confirmation token for unlock")
	jsonOut := flags.Bool("json", false, "output structured JSON (status)")
	boot := flags.Bool("boot", false, "boot-time reconciliation")
	_ = boot
	if done, code := parseFlags(flags, args, accessHelp, map[string]bool{"root": true}, s); done {
		return code
	}
	if *root == "" {
		return writeUsageError(s.err, "access", "missing required flag(s): --root", accessHelp.usage)
	}
	unlock, err := deployment.AcquireLock(*root)
	if err != nil {
		return write(s.err, fmt.Sprintf("access blocked: %s", err), 1)
	}
	defer unlock()
	mgr, err := buildAccessManager(*root, deps)
	if err != nil {
		return write(s.err, fmt.Sprintf("access blocked: %s", err), 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	switch sub {
	case "status":
		rec, err := access.Read(*root)
		if err != nil {
			rec = access.DefaultRecord(mgr.ProviderName, mgr.Hostname)
		}
		return writeAccessResult(s.out, rec, *jsonOut)
	case "enable":
		rec, err := mgr.Enable(ctx)
		return finishAccessCmd(s, rec, err)
	case "disable":
		rec, err := mgr.Disable(ctx)
		return finishAccessCmd(s, rec, err)
	case "lockdown":
		rec, err := mgr.Lockdown(ctx)
		return finishAccessCmd(s, rec, err)
	case "unlock":
		rec, err := mgr.Unlock(ctx, *confirm)
		return finishAccessCmd(s, rec, err)
	case "reconcile":
		rec, err := mgr.ReconcileBoot(ctx)
		return finishAccessCmd(s, rec, err)
	default:
		return writeUsageError(s.err, "access", "unknown access subcommand: "+sub, accessHelp.usage)
	}
}

func finishAccessCmd(s streams, rec access.Record, err error) int {
	if err != nil {
		_ = writeAccessResult(s.out, rec, false)
		return write(s.err, fmt.Sprintf("access operation failed: %s", err), 1)
	}
	return writeAccessResult(s.out, rec, false)
}

func writeAccessResult(out io.Writer, rec access.Record, asJSON bool) int {
	if asJSON {
		enc, err := json.MarshalIndent(rec, "", "  ")
		if err != nil {
			return 1
		}
		return write(out, string(enc), 0)
	}
	msg := fmt.Sprintf("Remote access: %s (desired=%s, originFence=%s, connector=%s, externalCheck=%s)",
		rec.State, rec.Desired, rec.OriginFence, rec.Connector, rec.ExternalCheck)
	if rec.Reason != "" {
		msg += " reason=" + rec.Reason
	}
	return write(out, msg, 0)
}

func buildAccessManager(root string, deps accessDeps) (access.Manager, error) {
	rec, err := deployment.Read(root)
	if err != nil {
		return access.Manager{}, err
	}
	policy, err := networkpolicy.New(rec.Policy)
	if err != nil {
		return access.Manager{}, err
	}
	cfg, err := config.Read(filepath.Join(root, "config.json"))
	if err != nil {
		return access.Manager{}, err
	}
	provider := deps.provider
	if provider == nil && cfg.Networking.Remote.Provider == "cloudflare" {
		provider = cloudflare.NewAdapter(cloudflare.Options{
			Hostname:       cfg.Networking.Remote.Hostname,
			TunnelID:       cfg.Networking.Remote.TunnelID,
			AccountID:      cfg.Networking.Remote.AccountID,
			ZoneID:         cfg.Networking.Remote.ZoneID,
			APITokenFile:   cfg.Networking.Remote.APITokenFile,
			ExternalVerify: cfg.Networking.Remote.ExternalVerify,
		})
	}
	checkLocal := deps.local
	if checkLocal == nil {
		caPath := filepath.Join(root, "caddy-data", "caddy", "pki", "authorities", "local", "root.crt")
		host := cfg.EffectiveHostname()
		addr := policy.Spec.LANAddress
		checkLocal = func(ctx context.Context) error {
			return compose.ProbeHTTPS(ctx, addr, host, caPath)
		}
	}
	return access.Manager{
		Root:          root,
		ConfigEnabled: cfg.Networking.Remote.Enabled && policy.Spec.HasRemote,
		ProviderName:  cfg.Networking.Remote.Provider,
		Hostname:      cfg.EffectiveHostname(),
		Fence:         nftFence{policy: policy, exec: deps.nft, run: deps.run},
		Connector:     composeConnector{root: root, run: deps.run},
		Provider:      provider,
		CheckLocal:    checkLocal,
		Now:           deps.now,
	}, nil
}

type nftFence struct {
	policy networkpolicy.Policy
	exec   networkpolicy.Executor
	run    compose.Runner
}

func (f nftFence) OpenRemote(ctx context.Context) error {
	if !f.policy.Spec.HasRemote {
		return fmt.Errorf("remote network policy is not configured")
	}
	return networkpolicy.ApplyScopedTable(ctx, f.policy.RemoteRules(true), f.exec)
}

func (f nftFence) CloseRemote(ctx context.Context) error {
	if !f.policy.Spec.HasRemote {
		return nil
	}
	if err := networkpolicy.ApplyScopedTable(ctx, f.policy.RemoteRules(false), f.exec); err != nil {
		return err
	}
	if f.run != nil {
		_, _ = f.run(ctx, "conntrack", "-D", "-s", f.policy.TunnelRemote.String())
		_, _ = f.run(ctx, "conntrack", "-D", "-d", f.policy.ProxyOrigin.String())
	}
	return nil
}

func (f nftFence) VerifyRemoteClosed(ctx context.Context) error {
	if !f.policy.Spec.HasRemote {
		return nil
	}
	marker := "vaultops:" + f.policy.Spec.Name + ":remote:v1"
	return networkpolicy.VerifyScopedTable(ctx, f.policy.RemoteTable, marker, 8, f.exec)
}

func (f nftFence) VerifyRemoteOpen(ctx context.Context) error {
	if !f.policy.Spec.HasRemote {
		return fmt.Errorf("remote network policy is not configured")
	}
	marker := "vaultops:" + f.policy.Spec.Name + ":remote:v1"
	return networkpolicy.VerifyScopedTable(ctx, f.policy.RemoteTable, marker, 14, f.exec)
}

type composeConnector struct {
	root string
	run  compose.Runner
}

func (c composeConnector) Start(ctx context.Context) error {
	return compose.StartTunnel(ctx, c.root, c.run)
}
func (c composeConnector) Stop(ctx context.Context) error {
	return compose.StopTunnel(ctx, c.root, c.run)
}
func (c composeConnector) Running(ctx context.Context) (bool, error) {
	return compose.TunnelRunning(ctx, c.root, c.run)
}

func runAuditStreams(args []string, s streams) int {
	flags := flag.NewFlagSet("audit", flag.ContinueOnError)
	root := flags.String("root", "", "deployment root")
	limit := flags.Int("limit", 50, "maximum audit entries")
	jsonOut := flags.Bool("json", false, "output JSON")
	if done, code := parseFlags(flags, args, auditHelp, map[string]bool{"root": true}, s); done {
		return code
	}
	if *root == "" {
		return writeUsageError(s.err, "audit", "missing required flag(s): --root", auditHelp.usage)
	}
	entries, err := operations.ReadAudit(*root, *limit)
	if err != nil {
		return write(s.err, fmt.Sprintf("audit unavailable: %s", err), 1)
	}
	if *jsonOut {
		raw, err := json.MarshalIndent(entries, "", "  ")
		if err != nil {
			return 1
		}
		return write(s.out, string(raw), 0)
	}
	if len(entries) == 0 {
		return write(s.out, "No audit events recorded.", 0)
	}
	for _, e := range entries {
		line := fmt.Sprintf("%s %s action=%s actor=%s result=%s state=%s duration=%dms",
			e.Timestamp.Format(time.RFC3339), e.OperationID, e.Action, e.Actor, e.Result, e.EffectiveState, e.DurationMS)
		if e.Detail != "" {
			line += " detail=" + e.Detail
		}
		if code := write(s.out, line, 0); code != 0 {
			return code
		}
	}
	return 0
}
