package inventory

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaultops.local/foundation/internal/config"
)

func boolPtr(v bool) *bool { return &v }

func TestMixedArchPlacementAndFailureDomains(t *testing.T) {
	c, err := config.NewLocal("home")
	if err != nil {
		t.Fatal(err)
	}
	laptop := NodeRecord{
		ID: "laptop", Address: "192.168.1.101", Local: true, Status: StatusEnrolled,
		Facts:        HostFacts{Platform: "linux/amd64", Arch: "amd64", CPUs: 4, MemoryAvailableMiB: 4096, DiskFreeMiB: 20000},
		Capacity:     Capacity{AllocatableCPUs: 3, AllocatableMemoryMiB: 2048, AllocatableDiskMiB: 15000},
		StorageClass: "nvme", WiredNetwork: boolPtr(true), AlwaysOn: boolPtr(true),
		FailureDomain: &config.FailureDomain{Power: "ups-1", Network: "sw-1"},
	}
	pi := NodeRecord{
		ID: "pi", Address: "192.168.1.102", Status: StatusEnrolled,
		Facts:        HostFacts{Platform: "linux/arm64", Arch: "arm64", CPUs: 4, MemoryAvailableMiB: 2048, DiskFreeMiB: 16000},
		Capacity:     Capacity{AllocatableCPUs: 3, AllocatableMemoryMiB: 1536, AllocatableDiskMiB: 15000},
		StorageClass: "ssd", WiredNetwork: boolPtr(true), AlwaysOn: boolPtr(true),
		FailureDomain: &config.FailureDomain{Power: "ups-1", Network: "sw-2"},
	}

	plan, err := RecommendPlacement(c, []NodeRecord{laptop, pi}, nil)
	if err != nil {
		t.Fatalf("RecommendPlacement failed: %v", err)
	}
	if plan.AggregateMemoryClaimed || plan.HardwareHA != "unsupported" {
		t.Fatalf("unexpected claims: %+v", plan)
	}
	if plan.Assignments[CompVault] != "laptop" || plan.Assignments[CompDB] != "laptop" || plan.Assignments[CompProxy] != "laptop" {
		t.Fatalf("expected core stack on laptop, got %+v", plan.Assignments)
	}
	if plan.Assignments[CompBackup] != "pi" || plan.Assignments[CompMonitoring] != "pi" {
		t.Fatalf("expected backup+monitoring distributed to pi, got %+v", plan.Assignments)
	}
	if len(plan.Warnings) == 0 || !strings.Contains(plan.Warnings[0], "shared power failure domain") {
		t.Fatalf("expected shared power domain warning, got %+v", plan.Warnings)
	}
}

func TestPlacementRejections(t *testing.T) {
	c, _ := config.NewLocal("home")
	pi := NodeRecord{
		ID: "pi", Address: "192.168.1.102", Status: StatusEnrolled,
		Facts:    HostFacts{Platform: "linux/arm64", Arch: "arm64", CPUs: 4, MemoryAvailableMiB: 768, DiskFreeMiB: 8000},
		Capacity: Capacity{AllocatableCPUs: 2, AllocatableMemoryMiB: 768, AllocatableDiskMiB: 8000},
	}
	pi2 := NodeRecord{
		ID: "pi2", Address: "192.168.1.103", Status: StatusEnrolled,
		Facts:    HostFacts{Platform: "linux/arm64", Arch: "arm64", CPUs: 4, MemoryAvailableMiB: 768, DiskFreeMiB: 8000},
		Capacity: Capacity{AllocatableCPUs: 2, AllocatableMemoryMiB: 768, AllocatableDiskMiB: 8000},
	}

	// Two 768 MiB nodes cannot aggregate memory to run vault(512)+proxy(256)+backup(256)+monitoring(128) if one node must fit vault+proxy or if pin overfills one node.
	c.Placement = &config.Placement{Vault: "pi", Proxy: "pi", Backup: "pi"}
	if _, err := RecommendPlacement(c, []NodeRecord{pi, pi2}, nil); err == nil {
		t.Fatal("expected single-node memory limit rejection when pin exceeds 768 MiB")
	}

	// Incompatible image architecture must be rejected.
	c.Placement = &config.Placement{Vault: "pi"}
	amdOnly := map[string][]string{CompVault: {"amd64"}}
	if _, err := RecommendPlacement(c, []NodeRecord{pi}, amdOnly); err == nil || !strings.Contains(err.Error(), "architecture") {
		t.Fatalf("expected architecture mismatch error, got %v", err)
	}

	// Unsupported arm32 node capacity computation must be rejected.
	badArch := HostFacts{Platform: "linux/arm", Arch: "armv7l", CPUs: 4, MemoryAvailableMiB: 1024, DiskFreeMiB: 4000}
	if _, err := ComputeCapacity(badArch, config.NodeConfig{ID: "old-pi", Address: "192.168.1.104"}); err == nil {
		t.Fatal("expected arm32 rejection")
	}
}

func TestSafeDrainAndRemoval(t *testing.T) {
	root := filepath.Join(t.TempDir(), "root")
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	c, _ := config.NewLocal("home")

	laptopFacts := HostFacts{Platform: "linux/amd64", Arch: "amd64", CPUs: 4, MemoryAvailableMiB: 4096, DiskFreeMiB: 20000}
	piFacts := HostFacts{Platform: "linux/arm64", Arch: "arm64", CPUs: 4, MemoryAvailableMiB: 2048, DiskFreeMiB: 20000}
	if _, err := EnrollNode(root, config.NodeConfig{ID: "laptop", Address: "192.168.1.101", Local: true}, laptopFacts, AuthLocal, "", now); err != nil {
		t.Fatal(err)
	}
	if _, err := EnrollNode(root, config.NodeConfig{ID: "pi", Address: "192.168.1.102"}, piFacts, AuthSSH, "", now); err != nil {
		t.Fatal(err)
	}
	st, err := LoadInventory(root)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := RecommendPlacement(c, st.Nodes, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Removing laptop while it hosts vault/db must be refused.
	if _, err := DrainNode(root, plan, "laptop", true, now); err == nil {
		t.Fatal("allowed unsafe drain of active vault/db node")
	}
	// Removing pi before draining must be refused.
	if err := RemoveNode(root, "pi", now); err == nil {
		t.Fatal("allowed removal of undrained node")
	}
	// Draining pi without verified alternate backup must be refused.
	if _, err := DrainNode(root, plan, "pi", false, now); err == nil {
		t.Fatal("allowed drain of sole backup node without verified backup")
	}
	// With verified backup, pi can drain and be removed safely, revoking identity.
	if _, err := DrainNode(root, plan, "pi", true, now); err != nil {
		t.Fatalf("DrainNode failed: %v", err)
	}
	if err := RemoveNode(root, "pi", now); err != nil {
		t.Fatalf("RemoveNode failed: %v", err)
	}
	if rev, err := IsRevoked(root, "pi", ""); err != nil || !rev {
		t.Fatalf("expected removed node pi to be revoked")
	}
	stAfter, err := LoadInventory(root)
	if err != nil || len(stAfter.Nodes) != 1 || stAfter.Nodes[0].ID != "laptop" {
		t.Fatalf("unexpected inventory after removal: %+v, %v", stAfter, err)
	}
}
