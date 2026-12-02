package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/inventory"
	"vaultops.local/foundation/internal/lifecycle"
)

func TestMultihostCLIFlowAndRejections(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	now := time.Now().UTC()

	// Seed mixed AMD64 laptop + ARM64 Raspberry Pi inventory.
	laptopFacts := inventory.HostFacts{
		Platform: "linux/amd64", Arch: "amd64", CPUs: 4, MemoryTotalMiB: 4096, MemoryAvailableMiB: 4096, DiskFreeMiB: 30000,
		NetworkCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	piFacts := inventory.HostFacts{
		Platform: "linux/arm64", Arch: "arm64", CPUs: 4, MemoryTotalMiB: 2048, MemoryAvailableMiB: 2048, DiskFreeMiB: 30000,
		NetworkCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	kh := filepath.Join(dir, "known_hosts")
	key := filepath.Join(dir, "id_ed25519")
	_ = os.WriteFile(kh, []byte("192.168.1.102 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest\n"), 0600)
	_ = os.WriteFile(key, []byte("PRIVATE"), 0600)

	laptopSpec := config.NodeConfig{
		ID: "laptop", Address: "192.168.1.101", Local: true, Arch: "amd64", ReserveMemoryMiB: 2048,
		StorageClass: "nvme", FailureDomain: &config.FailureDomain{Power: "ups-1", Network: "sw-1"},
	}
	piSpec := config.NodeConfig{
		ID: "pi", Address: "192.168.1.102", Arch: "arm64", ReserveMemoryMiB: 512,
		StorageClass: "ssd", FailureDomain: &config.FailureDomain{Power: "ups-1", Network: "sw-2"},
		SSH: &config.NodeSSH{User: "ops", KeyFile: key, KnownHostsFile: kh, HostKeyFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
	}
	if _, err := inventory.EnrollNode(root, laptopSpec, laptopFacts, inventory.AuthLocal, "", now); err != nil {
		t.Fatal(err)
	}
	if _, err := inventory.EnrollNode(root, piSpec, piFacts, inventory.AuthSSH, "", now); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "vaultops.json")
	cfg := `{
		"apiVersion": "vaultops.io/v1alpha1",
		"metadata": {"name": "home"},
		"deployment": {"runtime": "compose", "location": "local"},
		"inventory": {
			"nodes": [
				{"id": "laptop", "address": "192.168.1.101", "local": true, "arch": "amd64", "reserveMemoryMiB": 2048, "storageClass": "nvme", "failureDomain": {"power": "ups-1", "network": "sw-1"}},
				{"id": "pi", "address": "192.168.1.102", "arch": "arm64", "reserveMemoryMiB": 512, "storageClass": "ssd", "failureDomain": {"power": "ups-1", "network": "sw-2"},
				 "ssh": {"user": "ops", "keyFile": "` + key + `", "knownHostsFile": "` + kh + `", "hostKeyFingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}
			]
		},
		"networking": {
			"lanAddress": "192.168.1.101",
			"multihost": {"transport": "wireguard", "overlayCIDR": "10.82.0.0/24", "listenPort": 51820}
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	// Test node token-create + node list + placement recommend CLI.
	var out bytes.Buffer
	if code := run([]string{"node", "token-create", "--root", root, "--id", "pi-new", "--json"}, &out); code != 0 {
		t.Fatalf("token-create failed (%d): %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"node", "list", "--root", root}, &out); code != 0 || !strings.Contains(out.String(), "pi") {
		t.Fatalf("node list failed (%d): %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"placement", "recommend", "--root", root, "--config", cfgPath, "--json"}, &out); code != 0 {
		t.Fatalf("placement recommend failed (%d): %s", code, out.String())
	}
	var pplan inventory.PlacementPlan
	if err := json.Unmarshal(out.Bytes(), &pplan); err != nil {
		t.Fatal(err)
	}
	if pplan.Assignments[inventory.CompVault] != "laptop" || pplan.Assignments[inventory.CompBackup] != "pi" || pplan.AggregateMemoryClaimed {
		t.Fatalf("unexpected placement plan: %+v", pplan)
	}

	// Test multi-host plan generation via fake preflight runner.
	c, err := config.Read(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	fakeRun := func(_ context.Context, args ...string) ([]byte, error) {
		if len(args) >= 3 && args[0] == "ip" && args[2] == "address" {
			return []byte(`[{"ifname":"eth0","addr_info":[{"family":"inet","local":"192.168.1.101","prefixlen":24}]}]`), nil
		}
		return nil, nil
	}
	mp, err := buildMultihostPlan(context.Background(), root, "", c, fakeRun)
	if err != nil {
		t.Fatalf("buildMultihostPlan failed: %v", err)
	}
	if mp.OverlayCIDR != "10.82.0.0/24" || mp.Bundles["laptop"].ComposeYAML == "" || mp.Bundles["pi"].WireGuardConf == "" {
		t.Fatalf("unexpected multihost plan: %+v", mp)
	}
	planFile := filepath.Join(dir, "mh-plan.json")
	if err := writeMultihostPlanFile(planFile, mp); err != nil {
		t.Fatal(err)
	}
	if _, err := readMultihostPlanFile(planFile); err != nil {
		t.Fatal(err)
	}

	// Incompatible image catalog (restic amd64-only pinned to pi) must be rejected.
	badCat := lifecycle.DefaultCatalog()
	badCat.Restic.Architectures = []string{"amd64"}
	badCatPath := filepath.Join(dir, "bad-catalog.json")
	rawCat, _ := json.Marshal(badCat)
	_ = os.WriteFile(badCatPath, rawCat, 0600)
	cPinned := c
	cPinned.Placement = &config.Placement{Backup: "pi"}
	if _, err := buildMultihostPlan(context.Background(), root, badCatPath, cPinned, fakeRun); err == nil {
		t.Fatal("expected incompatible architecture catalog rejection")
	}

	// Conflicting overlayCIDR overlapping 192.168.1.0/24 must be rejected.
	cConflict := c
	cConflict.Networking.Multihost = &config.MultihostNet{Transport: "wireguard", OverlayCIDR: "192.168.1.0/24"}
	if _, err := buildMultihostPlan(context.Background(), root, "", cConflict, fakeRun); err == nil {
		t.Fatal("expected conflicting overlayCIDR rejection")
	}

	// Test safe drain + removal of secondary node pi, and refusal of unsafe laptop drain.
	out.Reset()
	if code := run([]string{"node", "drain", "--root", root, "--config", cfgPath, "--id", "laptop"}, &out); code == 0 {
		t.Fatal("expected unsafe drain of active vault/db node laptop to be rejected")
	}
	// Seed verified backup detail matching recovery.ObserveDetail contract so pi drain is permitted.
	kitDir := filepath.Join(dir, "kit")
	_ = os.MkdirAll(kitDir, 0700)
	nowRFC := time.Now().UTC().Format(time.RFC3339)
	backupJSON := `{"snapshotID":"aaaaaaaa","kitPath":"` + kitDir + `","checkedAt":"` + nowRFC + `","retention":"succeeded","restoreVerifiedAt":"` + nowRFC + `","restoreVerifyStatus":"verified","restoreVerifyDurationMS":100,"measuredRPOSeconds":5}`
	_ = os.WriteFile(filepath.Join(root, "state", "backup.json"), []byte(backupJSON), 0600)
	out.Reset()
	if code := run([]string{"node", "drain", "--root", root, "--config", cfgPath, "--id", "pi"}, &out); code != 0 {
		t.Fatalf("node drain pi failed (%d): %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"node", "remove", "--root", root, "--config", cfgPath, "--id", "pi"}, &out); code != 0 {
		t.Fatalf("node remove pi failed (%d): %s", code, out.String())
	}
	if rev, err := inventory.IsRevoked(root, "pi", ""); err != nil || !rev {
		t.Fatalf("expected pi revoked after removal (%v, %v)", rev, err)
	}
}
