package main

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
	"vaultops.local/foundation/internal/recovery"
)

func TestApplyRejectsStaleRuntimeAndBadPlanPermissions(t *testing.T) {
	configPath, planPath, root, images, f := setupApply(t)
	deps := applyDeps{run: f.run, nft: f.nft, boot: func(context.Context, string, string) error { return nil }}

	if err := os.Chmod(planPath, 0644); err != nil {
		t.Fatal(err)
	}
	if err := applyWith(context.Background(), configPath, planPath, root, images, deps); err == nil {
		t.Fatal("unsafe plan permissions accepted")
	}
	if err := os.Chmod(planPath, 0600); err != nil {
		t.Fatal(err)
	}

	driftedRun := func(ctx context.Context, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "docker version --format {{.Server.Version}}" {
			return []byte("29.10.0"), nil
		}
		return f.run(ctx, args...)
	}
	deps.run = driftedRun
	if err := applyWith(context.Background(), configPath, planPath, root, images, deps); err == nil {
		t.Fatal("stale runtime version accepted")
	}

	overlapRun := func(ctx context.Context, args ...string) ([]byte, error) {
		switch strings.Join(args, " ") {
		case "docker network ls -q":
			return []byte("cccccccccccc"), nil
		case "docker network inspect cccccccccccc":
			return json.Marshal([]any{map[string]any{"Driver": "bridge", "IPAM": map[string]any{
				"Config": []any{map[string]string{"Subnet": f.p.Front.String()}}}}})
		}
		return f.run(ctx, args...)
	}
	deps.run = overlapRun
	if err := applyWith(context.Background(), configPath, planPath, root, images, deps); err == nil {
		t.Fatal("overlapping network accepted")
	}
}

func TestApplyRollbackPreservesPreexistingBridgeAndPendingOnInstallFail(t *testing.T) {
	configPath, planPath, root, images, f := setupApply(t)
	f.bridges[f.p.FrontBridge] = true
	f.failStart = true
	deps := applyDeps{run: f.run, nft: f.nft, boot: func(context.Context, string, string) error { return nil }}
	if err := applyWith(context.Background(), configPath, planPath, root, images, deps); err == nil {
		t.Fatal("failed start accepted")
	}
	if !f.bridges[f.p.FrontBridge] || f.bridges[f.p.AppBridge] || f.policy {
		t.Fatalf("rollback modified pre-existing bridge or left created resources: %+v policy=%v", f.bridges, f.policy)
	}

	configPath2, planPath2, root2, images2, f2 := setupApply(t)
	nftFail := func(ctx context.Context, input []byte, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "nft -c -f -" {
			return nil, errors.New("syntax error")
		}
		return f2.nft(ctx, input, args...)
	}
	deps2 := applyDeps{run: f2.run, nft: nftFail, boot: func(context.Context, string, string) error { return nil }}
	if err := applyWith(context.Background(), configPath2, planPath2, root2, images2, deps2); err == nil {
		t.Fatal("nft validation failure accepted")
	}
	if record, err := deployment.Read(root2); err != nil || record.Phase != "pending" {
		t.Fatalf("pending state missing after install fail: %+v %v", record, err)
	}
	if err := applyWith(context.Background(), configPath2, planPath2, root2, images2,
		applyDeps{run: f2.run, nft: f2.nft, boot: deps2.boot}); err == nil {
		t.Fatal("pending deployment re-applied without reconciliation")
	}
}

func TestApplyDetectsComposeDriftOnRepeat(t *testing.T) {
	configPath, planPath, root, images, f := setupApply(t)
	deps := applyDeps{run: f.run, nft: f.nft, boot: func(context.Context, string, string) error { return nil }}
	if err := applyWith(context.Background(), configPath, planPath, root, images, deps); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, compose.CaddyFile), []byte("tampered\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := applyWith(context.Background(), configPath, planPath, root, images, deps); err == nil {
		t.Fatal("drifted Caddyfile passed repeated apply")
	}
}

type stubRestic struct{ dir string }

func (s *stubRestic) Backup(ctx context.Context, _, _, source, _ string) (string, error) {
	s.dir = filepath.Join(filepath.Dir(source), "snapshot-copy")
	if err := copyDir(source, s.dir); err != nil {
		return "", err
	}
	return strings.Repeat("a", 64), nil
}
func (s *stubRestic) Check(context.Context, string, string) error          { return nil }
func (s *stubRestic) Retain(context.Context, string, string, string) error { return nil }
func (s *stubRestic) Restore(_ context.Context, _, _, _, target string) error {
	return copyDir(s.dir, target)
}

func copyDir(src, dst string) error {
	return filepath.WalkDir(src, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if entry.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0600)
	})
}

func TestApplyPromotedRecoveryAndRefusesUnpromotedData(t *testing.T) {
	unpromotedRoot := filepath.Join(t.TempDir(), "unpromoted")
	if err := os.MkdirAll(filepath.Join(unpromotedRoot, "data"), 0700); err != nil {
		t.Fatal(err)
	}
	configPath, planPath, _, images, f := setupApply(t)
	deps := applyDeps{run: f.run, nft: f.nft, boot: func(context.Context, string, string) error { return nil },
		checkDB: func(context.Context, string) error { return nil }}
	if err := applyWith(context.Background(), configPath, planPath, unpromotedRoot, images, deps); err == nil {
		t.Fatal("unpromoted existing data root was accepted by apply")
	}

	base := t.TempDir()
	srcRoot := filepath.Join(base, "src")
	if err := deployment.PrepareRoot(srcRoot); err != nil {
		t.Fatal(err)
	}
	c, err := config.Read(configPath)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := c.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeConfigFile(srcRoot, c, false); err != nil {
		t.Fatal(err)
	}
	record := deployment.Record{
		Name: c.Metadata.Name, ConfigDigest: digest,
		ImageDigest: "sha256:" + strings.Repeat("a", 64), ResticDigest: "sha256:" + strings.Repeat("c", 64),
		Policy: f.p.Spec, Phase: "applied",
	}
	if err := deployment.Write(srcRoot, record); err != nil {
		t.Fatal(err)
	}
	for rel, body := range map[string]string{
		"data/db.sqlite3": "synthetic sqlite",
		"caddy-data/caddy/pki/authorities/local/root.crt": "synthetic crt",
		"caddy-data/caddy/pki/authorities/local/root.key": "synthetic key",
		"Caddyfile": "old caddyfile\n",
	} {
		p := filepath.Join(srcRoot, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	repo, kits, pass := filepath.Join(base, "repo"), filepath.Join(base, "kits"), filepath.Join(base, "pass")
	for _, d := range []string{repo, kits} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(pass, []byte("pw"), 0600); err != nil {
		t.Fatal(err)
	}
	stub := &stubRestic{}
	res, err := recovery.Backup(context.Background(), recovery.BackupOptions{
		Root: srcRoot, ConfigPath: filepath.Join(srcRoot, "config.json"), Repository: repo,
		PasswordFile: pass, KitParent: kits, PauseLimit: 1e9,
		Service: &noopService{}, Restic: stub, CheckDatabase: deps.checkDB,
	})
	if err != nil {
		t.Fatal(err)
	}
	stage, promoted := filepath.Join(base, "stage"), filepath.Join(base, "promoted")
	if err := recovery.Restore(context.Background(), recovery.RestoreOptions{
		KitPath: res.KitPath, Stage: stage, Repository: repo, Restic: stub, CheckDatabase: deps.checkDB,
	}); err != nil {
		t.Fatal(err)
	}
	if err := recovery.Promote(context.Background(), stage, promoted, recovery.PromotionConfirmation, deps.checkDB); err != nil {
		t.Fatal(err)
	}
	// Simulate a clean replacement host with a different LAN IP address.
	replCfgPath := filepath.Join(base, "replacement-config.json")
	replCfg := `{"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},"networking":{"lanAddress":"192.168.40.25"}}`
	if err := os.WriteFile(replCfgPath, []byte(replCfg), 0600); err != nil {
		t.Fatal(err)
	}
	replRun := func(ctx context.Context, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "ip -j address show" {
			return []byte(`[{"ifname":"eno1","flags":["UP"],"addr_info":[{"local":"192.168.40.25","prefixlen":24}]}]`), nil
		}
		return f.run(ctx, args...)
	}
	rc, err := config.Read(replCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	replPlan, replPolicy, _, err := buildPlan(context.Background(), replCfgPath, rc, replRun)
	if err != nil {
		t.Fatal(err)
	}
	f.p = replPolicy
	replPlanPath := filepath.Join(base, "replacement-plan.json")
	if err := writePlanFile(replPlanPath, replPlan); err != nil {
		t.Fatal(err)
	}
	replDeps := applyDeps{run: replRun, nft: f.nft, boot: deps.boot, checkDB: deps.checkDB}
	if err := applyWith(context.Background(), replCfgPath, replPlanPath, promoted, images, replDeps); err != nil {
		t.Fatalf("apply on promoted root with replacement host IP failed: %v", err)
	}
	if err := applyWith(context.Background(), filepath.Join(promoted, "config.json"), replPlanPath, promoted, images, replDeps); err != nil {
		t.Fatalf("repeat apply on promoted root failed: %v", err)
	}
}

type noopService struct{}

func (*noopService) Stop(context.Context, string, string) error  { return nil }
func (*noopService) Start(context.Context, string, string) error { return nil }

func TestPolicyRestoreLifecycle(t *testing.T) {
	_, _, root, images, f := setupApply(t)
	if err := deployment.PrepareRoot(root); err != nil {
		t.Fatal(err)
	}
	spec := networkpolicy.Spec{
		Name: "home", Private: netip.MustParsePrefix("10.80.0.0/23"),
		LAN: netip.MustParsePrefix("192.168.40.0/24"), LANAddress: netip.MustParseAddr("192.168.40.10"), LANDevice: "eno1",
	}
	p, err := networkpolicy.New(spec)
	if err != nil {
		t.Fatal(err)
	}
	f.p = p
	f.bridges[p.FrontBridge] = true
	f.bridges[p.AppBridge] = true
	deps := applyDeps{run: f.run, nft: f.nft}
	if err := policyRestoreWith(context.Background(), root, deps); err == nil {
		t.Fatal("policy-restore succeeded without applied record")
	}
	if err := networkpolicy.Install(context.Background(), p, deployment.PolicyDir(root), f.nft); err != nil {
		t.Fatal(err)
	}
	_, digest, _ := strings.Cut(images.VaultwardenDigest(), "@")
	_, resticDigest, _ := strings.Cut(images.ResticDigest(), "@")
	rec := deployment.Record{Name: "home", ConfigDigest: [32]byte{1}, ImageDigest: digest, ResticDigest: resticDigest, Policy: spec, Phase: "applied"}
	if err := deployment.Write(root, rec); err != nil {
		t.Fatal(err)
	}
	f.policy = false
	if err := policyRestoreWith(context.Background(), root, deps); err != nil {
		t.Fatalf("policyRestoreWith failed: %v", err)
	}
	if !f.policy {
		t.Fatal("policy table was not restored")
	}
}
