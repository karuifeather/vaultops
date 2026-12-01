package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/operations"
	"vaultops.local/foundation/internal/recovery"
)

func setupLifecycleDeployment(t *testing.T, updatePolicy string) (string, config.Config, networkpolicy.Policy) {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "home")
	if err := deployment.PrepareRoot(root); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.NewLocalWithNetworking("home", "192.168.40.10", "10.80.0.0/23")
	if err != nil {
		t.Fatal(err)
	}
	if updatePolicy != "" {
		cfg.Updates = &config.Updates{Policy: updatePolicy}
	}
	rawCfg, _ := json.Marshal(cfg)
	_ = os.WriteFile(filepath.Join(root, "config.json"), append(rawCfg, '\n'), 0600)

	cat := DefaultCatalog()
	_, vwDig, _ := strings.Cut(cat.Vaultwarden.Image, "@")
	_, rsDig, _ := strings.Cut(cat.Restic.Image, "@")
	spec := networkpolicy.Spec{
		Name: "home", Private: netip.MustParsePrefix("10.80.0.0/23"),
		LAN: netip.MustParsePrefix("192.168.40.0/24"), LANAddress: netip.MustParseAddr("192.168.40.10"), LANDevice: "eth0",
	}
	pol, err := networkpolicy.New(spec)
	if err != nil {
		t.Fatal(err)
	}
	rec := deployment.Record{
		Name: "home", ConfigDigest: deployment.Digest(rawCfg),
		ImageDigest: vwDig, ResticDigest: rsDig, Policy: spec, Phase: "applied",
	}
	if err := deployment.Write(root, rec); err != nil {
		t.Fatal(err)
	}
	files, err := compose.Render(root, pol, cat.Images(), cfg.EffectiveHostname())
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, compose.ComposeFile), []byte(files.Compose), 0600)
	_ = os.WriteFile(filepath.Join(root, compose.CaddyFile), []byte(files.Caddy), 0600)
	_ = os.WriteFile(filepath.Join(root, compose.EnrollmentFile), []byte(files.Enrollment), 0600)
	return root, cfg, pol
}

func TestCompatibilityBlocksDowngradeAndUntrustedCatalog(t *testing.T) {
	cur := DefaultCatalog()
	down := cur
	down.Vaultwarden.Version = "1.37.4"
	if _, err := CheckCompatibility(cur, down, "sqlite", false); err == nil || !strings.Contains(err.Error(), "downgrade blocked") {
		t.Fatalf("expected downgrade blocked, got %v", err)
	}
	schemaDown := cur
	schemaDown.Postgres.SchemaGeneration = 16
	if _, err := CheckCompatibility(cur, schemaDown, "postgres", false); err == nil || !strings.Contains(err.Error(), "downgrade blocked") {
		t.Fatalf("expected schema downgrade blocked, got %v", err)
	}
	bad := cur
	bad.Vaultwarden.Image = "vaultwarden/server:latest"
	if _, err := CheckCompatibility(cur, bad, "sqlite", false); err == nil {
		t.Fatal("accepted unpinned image")
	}

	catPath := filepath.Join(t.TempDir(), "catalog.json")
	raw, _ := json.Marshal(bad)
	_ = os.WriteFile(catPath, raw, 0600)
	if _, err := LoadCatalog(catPath); err == nil {
		t.Fatal("LoadCatalog accepted unpinned image")
	}
}

func TestUpdatePipelineFailureAndRecoveryPlan(t *testing.T) {
	root, _, _ := setupLifecycleDeployment(t, config.UpdatePolicyApproval)
	target := DefaultCatalog()
	target.Vaultwarden.Version = "1.37.6"
	target.Vaultwarden.Image = "vaultwarden/server@sha256:" + strings.Repeat("f", 64)

	// Dry-run plan succeeds without mutation.
	res, err := ApplyUpdate(context.Background(), UpdateOptions{Root: root, Target: &target, Apply: false}, UpdateDeps{})
	if err != nil || res.Applied || !res.Plan.HasUpdates || res.Plan.UnattendedAllowed {
		t.Fatalf("unexpected dry-run plan: %+v, %v", res, err)
	}

	// Unattended blocked when policy is approval-required.
	if _, err := ApplyUpdate(context.Background(), UpdateOptions{Root: root, Target: &target, Apply: true, Unattended: true}, UpdateDeps{}); err == nil {
		t.Fatal("unattended update ran under approval-required policy")
	}

	// Missing pre-update backup target aborts before touching live stack.
	if _, err := ApplyUpdate(context.Background(), UpdateOptions{Root: root, Target: &target, Apply: true}, UpdateDeps{}); err == nil {
		t.Fatal("update succeeded without pre-update recovery point")
	}

	// Isolated candidate validation failure aborts cleanly without mutating live compose.yaml.
	beforeCompose, _ := os.ReadFile(filepath.Join(root, compose.ComposeFile))
	deps := UpdateDeps{
		Backup: func(context.Context, recovery.BackupOptions) (recovery.BackupResult, error) {
			return recovery.BackupResult{SnapshotID: strings.Repeat("a", 64), KitPath: "/mnt/kits/home-aaa"}, nil
		},
		ValidateIsolated: func(context.Context, string, config.Config, networkpolicy.Policy, Catalog) error {
			return errors.New("synthetic candidate startup failure")
		},
	}
	_, err = ApplyUpdate(context.Background(), UpdateOptions{
		Root: root, Target: &target, Apply: true,
		Repository: "/mnt/repo", PasswordFile: "/etc/pw", KitParent: "/mnt/kits",
	}, deps)
	if err == nil || !strings.Contains(err.Error(), "live stack untouched") {
		t.Fatalf("expected isolated validation abort, got %v", err)
	}
	afterCompose, _ := os.ReadFile(filepath.Join(root, compose.ComposeFile))
	if string(beforeCompose) != string(afterCompose) {
		t.Fatal("live compose.yaml mutated despite isolated validation failure")
	}

	// Live post-update health failure does NOT blindly downgrade and saves explicit data-aware recovery plan.
	deps.ValidateIsolated = func(context.Context, string, config.Config, networkpolicy.Policy, Catalog) error { return nil }
	deps.Run = func(context.Context, ...string) ([]byte, error) { return nil, nil }
	deps.Observe = func(context.Context, string, netip.Addr, string, compose.Runner) (compose.Observation, error) {
		return compose.Observation{HTTPS: "failed"}, nil
	}
	res, err = ApplyUpdate(context.Background(), UpdateOptions{
		Root: root, Target: &target, Apply: true,
		Repository: "/mnt/repo", PasswordFile: "/etc/pw", KitParent: "/mnt/kits",
	}, deps)
	if err == nil || !strings.Contains(err.Error(), "blind downgrade blocked") || res.RecoveryPlan == nil {
		t.Fatalf("expected explicit recovery plan on live failure, got res=%+v err=%v", res, err)
	}

	// Rollback refuses without explicit data-loss confirmation.
	if _, err := RollbackUpdate(context.Background(), RollbackOptions{Root: root, Stage: "/tmp/stage"}); err == nil {
		t.Fatal("rollback ran without data-loss confirmation")
	}
	restoredCalled := false
	rPlan, err := RollbackUpdate(context.Background(), RollbackOptions{
		Root: root, Stage: "/tmp/stage", ConfirmDataLoss: RollbackDataLossConfirmation,
		RestoreFunc: func(_ context.Context, ro recovery.RestoreOptions) error {
			restoredCalled = true
			if ro.KitPath != "/mnt/kits/home-aaa" {
				t.Fatalf("unexpected kit path %q", ro.KitPath)
			}
			return nil
		},
	})
	if err != nil || !restoredCalled || rPlan.PreUpdateSnapshotID != strings.Repeat("a", 64) {
		t.Fatalf("RollbackUpdate failed: %+v, %v", rPlan, err)
	}
}

func TestUnattendedPolicyAndSuccessPath(t *testing.T) {
	root, cfg, _ := setupLifecycleDeployment(t, config.UpdatePolicyUnattended)
	patch := DefaultCatalog()
	patch.Vaultwarden.Version = "1.37.6"
	patch.Vaultwarden.Image = "vaultwarden/server@sha256:" + strings.Repeat("f", 64)

	deps := UpdateDeps{
		Backup: func(context.Context, recovery.BackupOptions) (recovery.BackupResult, error) {
			return recovery.BackupResult{SnapshotID: strings.Repeat("b", 64), KitPath: "/mnt/kits/home-bbb"}, nil
		},
		ValidateIsolated: func(context.Context, string, config.Config, networkpolicy.Policy, Catalog) error { return nil },
		Run:              func(context.Context, ...string) ([]byte, error) { return nil, nil },
		Observe: func(context.Context, string, netip.Addr, string, compose.Runner) (compose.Observation, error) {
			return compose.Observation{
				HTTPS: "verified",
				Services: map[string]compose.ServiceState{
					compose.VaultService: {Name: compose.VaultService, State: "running"},
					compose.ProxyService: {Name: compose.ProxyService, State: "running"},
				},
			}, nil
		},
	}

	// Major/schema change is still blocked under unattended-patch.
	major := patch
	major.Vaultwarden.Version = "2.0.0"
	if _, err := ApplyUpdate(context.Background(), UpdateOptions{
		Root: root, Target: &major, Apply: true, Unattended: true,
		Repository: "/mnt/repo", PasswordFile: "/etc/pw", KitParent: "/mnt/kits",
	}, deps); err == nil {
		t.Fatal("unattended update allowed major version change")
	}

	// Outbound updates=false blocks unattended update.
	disallow := false
	cfg.Networking.Outbound = &config.Outbound{Updates: &disallow}
	rawCfg, _ := json.Marshal(cfg)
	_ = os.WriteFile(filepath.Join(root, "config.json"), rawCfg, 0600)
	if _, err := ApplyUpdate(context.Background(), UpdateOptions{
		Root: root, Target: &patch, Apply: true, Unattended: true,
		Repository: "/mnt/repo", PasswordFile: "/etc/pw", KitParent: "/mnt/kits",
	}, deps); err == nil {
		t.Fatal("unattended update ran with outbound.updates=false")
	}

	// Enable outbound updates and apply patch unattended.
	allow := true
	cfg.Networking.Outbound = &config.Outbound{Updates: &allow}
	rawCfg, _ = json.Marshal(cfg)
	_ = os.WriteFile(filepath.Join(root, "config.json"), rawCfg, 0600)

	res, err := ApplyUpdate(context.Background(), UpdateOptions{
		Root: root, Target: &patch, Apply: true, Unattended: true,
		Repository: "/mnt/repo", PasswordFile: "/etc/pw", KitParent: "/mnt/kits",
	}, deps)
	if err != nil || !res.Applied {
		t.Fatalf("unattended patch update failed: %+v, %v", res, err)
	}
	entries, err := operations.ReadAudit(root, 10)
	if err != nil || len(entries) == 0 || entries[len(entries)-1].Result != operations.StatusSucceeded {
		t.Fatalf("expected succeeded update audit entry, got %+v (%v)", entries, err)
	}
}
