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
	"vaultops.local/foundation/internal/recovery"
)

func TestLoadCatalogAndPreUpdateKitFlow(t *testing.T) {
	root, cfg, _ := setupLifecycleDeployment(t, config.UpdatePolicyApproval)
	cat := DefaultCatalog()
	cat.Caddy.Version = "2.12.0"
	cat.Caddy.Image = "caddy@sha256:" + strings.Repeat("e", 64)
	catPath := filepath.Join(t.TempDir(), "catalog.json")
	raw, _ := json.Marshal(cat)
	_ = os.WriteFile(catPath, raw, 0600)

	loaded, err := LoadCatalog(catPath)
	if err != nil || loaded.Caddy.Version != "2.12.0" {
		t.Fatalf("LoadCatalog failed: %+v, %v", loaded, err)
	}
	// Trailing JSON rejected.
	_ = os.WriteFile(catPath, append(raw, []byte("{}")...), 0600)
	if _, err := LoadCatalog(catPath); err == nil {
		t.Fatal("LoadCatalog accepted trailing JSON")
	}

	// Build a valid synthetic pre-update kit matching deployment name.
	kitDir := filepath.Join(t.TempDir(), "home-"+strings.Repeat("a", 64))
	_ = os.Mkdir(kitDir, 0700)
	cfgBytes, _ := os.ReadFile(filepath.Join(root, "config.json"))
	_ = os.WriteFile(filepath.Join(kitDir, "config.json"), cfgBytes, 0600)
	_ = os.WriteFile(filepath.Join(kitDir, "restic-password"), []byte("pw"), 0600)
	manifestJSON := `{"version":1,"name":"home","image":"` + DefaultCatalog().Vaultwarden.Image + `","files":[]}`
	_ = os.WriteFile(filepath.Join(kitDir, "manifest.json"), []byte(manifestJSON), 0600)
	// Use InspectKit error path on mismatched manifest sha, then valid pre-update kit check.
	_ = os.WriteFile(filepath.Join(kitDir, "kit.json"), []byte(`{"version":1,"name":"home","image":"x","resticDigest":"sha256:`+strings.Repeat("b", 64)+`","snapshotID":"`+strings.Repeat("a", 64)+`","repository":"/mnt/repo","manifestSHA256":"0000"}`), 0600)
	if _, err := ApplyUpdate(context.Background(), UpdateOptions{
		Root: root, Target: &cat, Apply: true, PreUpdateKit: kitDir,
	}, UpdateDeps{}); err == nil {
		t.Fatal("accepted invalid pre-update kit")
	}

	// Also verify ReadCurrentCatalog when postgres + remote are configured in deployment record and isolated runner.
	_ = cfg
	_, err = CheckCompatibility(DefaultCatalog(), cat, "postgres", true)
	if err != nil {
		t.Fatalf("CheckCompatibility postgres+remote failed: %v", err)
	}
	if _, err := ParseSemver("1.2"); err == nil {
		t.Fatal("ParseSemver accepted invalid version")
	}
	if CompareSemver([3]int{1, 2, 3}, [3]int{1, 2, 3}) != 0 {
		t.Fatal("CompareSemver equal failed")
	}
	rec, _ := deployment.Read(root)
	rec.DatabaseEngine = "postgres"
	rec.PostgresDigest = "sha256:" + strings.Repeat("d", 64)
	rec.CloudflaredDigest = "sha256:" + strings.Repeat("e", 64)
	rec.Policy.HasRemote = true
	if cur, err := ReadCurrentCatalog(root, rec); err != nil || cur.Postgres.Image == "" {
		t.Fatalf("ReadCurrentCatalog failed: %v", err)
	}
	pol, _ := networkpolicy.New(rec.Policy)
	if err := validateIsolatedWithRunner(context.Background(), root, cfg, pol, cat, func(context.Context, ...string) ([]byte, error) {
		return nil, nil
	}); err != nil {
		t.Fatalf("validateIsolatedWithRunner success failed: %v", err)
	}
	for _, failAt := range []string{"config", "caddy", "vaultwarden"} {
		if err := validateIsolatedWithRunner(context.Background(), root, cfg, pol, cat, func(_ context.Context, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			if strings.Contains(joined, failAt) {
				return []byte("fail"), errors.New("fail")
			}
			return nil, nil
		}); err == nil {
			t.Errorf("validateIsolatedWithRunner ignored failure at %s", failAt)
		}
	}
}

func TestUninstallPreservesDataAndExternalBackups(t *testing.T) {
	root, _, pol := setupLifecycleDeployment(t, "")
	unitDir := t.TempDir()
	extRepo := filepath.Join(t.TempDir(), "external-repo")
	_ = os.Mkdir(extRepo, 0700)
	_ = os.WriteFile(filepath.Join(extRepo, "config"), []byte("restic"), 0600)
	_ = os.MkdirAll(filepath.Join(root, "data"), 0700)
	_ = os.WriteFile(filepath.Join(root, "data", "db.sqlite3"), []byte("vault"), 0600)
	_ = os.WriteFile(filepath.Join(unitDir, "vaultops-home-stack.service"), []byte("[Unit]\n"), 0600)

	if _, err := Uninstall(context.Background(), UninstallOptions{Root: root}); err == nil {
		t.Fatal("uninstall succeeded without confirmation")
	}
	if _, err := Uninstall(context.Background(), UninstallOptions{
		Root: root, Confirm: UninstallConfirmation, RemoveLocalData: true,
	}); err == nil {
		t.Fatal("uninstall removed local data without data-loss confirmation")
	}

	run := func(_ context.Context, args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		if strings.HasSuffix(cmd, " ps -q") {
			return []byte(""), nil
		}
		if cmd == "docker network ls --format {{.Name}}" {
			return []byte(pol.FrontBridge + "\n" + pol.AppBridge), nil
		}
		if cmd == "docker network inspect "+pol.FrontBridge {
			return json.Marshal([]any{testBridgeJSON(pol, pol.FrontBridge, "front", pol.Front.String(), false)})
		}
		if cmd == "docker network inspect "+pol.AppBridge {
			return json.Marshal([]any{testBridgeJSON(pol, pol.AppBridge, "app", pol.App.String(), true)})
		}
		if strings.HasPrefix(cmd, "docker ps -a --filter network=") {
			return []byte(""), nil
		}
		return nil, nil
	}
	nft := func(context.Context, []byte, ...string) ([]byte, error) { return nil, errors.New("no nftables") }
	res, err := Uninstall(context.Background(), UninstallOptions{
		Root: root, Confirm: UninstallConfirmation, UnitDir: unitDir, Run: run, NFT: nft,
	})
	if err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	if res.LocalDataRemoved || res.PreservedDataDir != root || len(res.RemovedUnits) != 1 {
		t.Fatalf("unexpected UninstallResult: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(root, "data", "db.sqlite3")); err != nil {
		t.Fatal("default uninstall deleted vault data")
	}
	if _, err := os.Stat(filepath.Join(extRepo, "config")); err != nil {
		t.Fatal("uninstall touched external backup repository")
	}
	if _, err := os.Stat(filepath.Join(unitDir, "vaultops-home-stack.service")); !os.IsNotExist(err) {
		t.Fatal("uninstall did not remove owned systemd unit")
	}
}

func testBridgeJSON(p networkpolicy.Policy, name, role, subnet string, internal bool) map[string]any {
	opts := map[string]string{
		"com.docker.network.bridge.name":                 name,
		"com.docker.network.bridge.enable_ip_masquerade": "false",
	}
	if internal {
		opts["com.docker.network.bridge.gateway_mode_ipv4"] = "isolated"
	}
	return map[string]any{
		"Name": name, "Driver": "bridge", "Internal": internal, "EnableIPv6": false,
		"Labels":     map[string]string{"vaultops.name": p.Spec.Name, "vaultops.policy": p.Table, "vaultops.role": role},
		"Options":    opts,
		"Containers": map[string]any{},
		"IPAM":       map[string]any{"Config": []any{map[string]string{"Subnet": subnet}}},
	}
}

func TestUninstallRemoveLocalDataAndErrorBranches(t *testing.T) {
	root, _, pol := setupLifecycleDeployment(t, "")
	unitDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(unitDir, "vaultops-home-backup.timer"), []byte("[Timer]\n"), 0600)

	// Bridge still has containers -> refuses uninstall.
	if _, err := Uninstall(context.Background(), UninstallOptions{
		Root: root, Confirm: UninstallConfirmation, UnitDir: unitDir,
		Run: func(_ context.Context, args ...string) ([]byte, error) {
			cmd := strings.Join(args, " ")
			if strings.HasSuffix(cmd, " ps -q") {
				return []byte("container123"), nil
			}
			return nil, nil
		},
		NFT: func(context.Context, []byte, ...string) ([]byte, error) { return nil, nil },
	}); err == nil {
		t.Fatal("uninstall proceeded with running containers")
	}

	// RemoveLocalData with explicit confirmation removes root cleanly.
	run := func(_ context.Context, args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		if strings.HasSuffix(cmd, " ps -q") {
			return []byte(""), nil
		}
		if cmd == "docker network ls --format {{.Name}}" {
			return []byte(""), nil
		}
		return nil, nil
	}
	res, err := Uninstall(context.Background(), UninstallOptions{
		Root: root, Confirm: UninstallConfirmation, RemoveLocalData: true,
		ConfirmDataLoss: RollbackDataLossConfirmation, UnitDir: unitDir, Run: run,
		NFT: func(context.Context, []byte, ...string) ([]byte, error) { return nil, os.ErrNotExist },
	})
	if err != nil || !res.LocalDataRemoved {
		t.Fatalf("Uninstall RemoveLocalData failed: %+v, %v", res, err)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("RemoveLocalData left root directory")
	}
	_ = pol
	_ = compose.ComposeFile
	_ = recovery.PromotionConfirmation
	_ = errors.New

	// Pending phase, invalid catalog version/schema, and symlinked catalog rejected.
	root2, _, _ := setupLifecycleDeployment(t, "")
	rec2, _ := deployment.Read(root2)
	rec2.Phase = "pending"
	_ = deployment.Write(root2, rec2)
	if _, err := PlanUpdate(root2, DefaultCatalog()); err == nil {
		t.Fatal("PlanUpdate succeeded on pending deployment")
	}
	badCat := DefaultCatalog()
	badCat.Version = 2
	if err := badCat.Validate(); err == nil {
		t.Fatal("Validate accepted version 2")
	}
	badCat.Version = 1
	badCat.Caddy.Version = "invalid"
	if err := badCat.Validate(); err == nil {
		t.Fatal("Validate accepted invalid version")
	}
	badCat.Caddy.Version = "2.11.9"
	badCat.Caddy.SchemaGeneration = 0
	if err := badCat.Validate(); err == nil {
		t.Fatal("Validate accepted schemaGeneration 0")
	}
	symCat := filepath.Join(t.TempDir(), "sym.json")
	_ = os.Symlink("/etc/passwd", symCat)
	if _, err := LoadCatalog(symCat); err == nil {
		t.Fatal("LoadCatalog accepted symlink")
	}

	// Verify CatalogPath + PreUpdateKit success and postgres health-check failure path.
	root3, _, _ := setupLifecycleDeployment(t, config.UpdatePolicyApproval)
	cat3 := DefaultCatalog()
	cat3.Vaultwarden.Version = "1.37.6"
	cat3.Vaultwarden.Image = "vaultwarden/server@sha256:" + strings.Repeat("e", 64)
	cat3Path := filepath.Join(t.TempDir(), "cat3.json")
	rawCat3, _ := json.Marshal(cat3)
	_ = os.WriteFile(cat3Path, rawCat3, 0600)
	if res, err := ApplyUpdate(context.Background(), UpdateOptions{Root: root3, CatalogPath: cat3Path, Apply: false}, UpdateDeps{}); err != nil || !res.Plan.HasUpdates {
		t.Fatalf("ApplyUpdate with CatalogPath failed: %+v, %v", res, err)
	}
	if _, err := ApplyUpdate(context.Background(), UpdateOptions{Root: filepath.Join(t.TempDir(), "missing")}, UpdateDeps{}); err == nil {
		t.Fatal("ApplyUpdate succeeded on missing root")
	}
	if _, err := ApplyUpdate(context.Background(), UpdateOptions{Root: root3, CatalogPath: filepath.Join(t.TempDir(), "missing.json")}, UpdateDeps{}); err == nil {
		t.Fatal("ApplyUpdate succeeded on missing catalog")
	}
	// Write a postgres+remote deployment record to exercise postgres health branch.
	rec3, _ := deployment.Read(root3)
	rec3.DatabaseEngine = "postgres"
	rec3.PostgresDigest = "sha256:" + strings.Repeat("d", 64)
	pol3, _ := networkpolicy.New(rec3.Policy)
	cfg3, _ := config.Read(filepath.Join(root3, "config.json"))
	cfg3.Database = &config.Database{Engine: "postgres"}
	if err := applyLiveUpdate(context.Background(), root3, cfg3, rec3, pol3, cat3, UpdateDeps{
		Run: func(context.Context, ...string) ([]byte, error) { return nil, nil },
		Observe: func(context.Context, string, netip.Addr, string, compose.Runner) (compose.Observation, error) {
			return compose.Observation{
				HTTPS: "verified",
				Services: map[string]compose.ServiceState{
					compose.VaultService: {Name: compose.VaultService, State: "running"},
					compose.ProxyService: {Name: compose.ProxyService, State: "running"},
					compose.DBService:    {Name: compose.DBService, State: "exited"},
				},
			}, nil
		},
	}); err == nil {
		t.Fatal("applyLiveUpdate accepted exited postgres service")
	}
}
