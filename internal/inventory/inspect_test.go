package inventory

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"vaultops.local/foundation/internal/config"
)

func TestInspectLocalAndCapacityBounds(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("linux amd64/arm64 host test")
	}
	probe := filepath.Join(t.TempDir(), "vaultops.json")
	run := func(_ context.Context, args ...string) ([]byte, error) {
		switch args[0] {
		case "docker":
			switch args[1] {
			case "version":
				return []byte("29.0.0\n"), nil
			case "compose":
				return []byte("5.0.0\n"), nil
			case "network":
				return nil, nil
			case "ps":
				return []byte("home-vault-1\nunrelated-app\n"), nil
			}
		case "ip":
			if slices.Contains(args, "route") {
				if slices.Contains(args, "-6") {
					return []byte(`[]`), nil
				}
				return []byte(`[{"dst":"192.168.1.0/24"}]`), nil
			}
			if slices.Contains(args, "address") {
				return []byte(`[{"addr_info":[{"local":"192.168.1.10","prefixlen":24}]}]`), nil
			}
			return nil, errors.New("not supported")
		}
		return nil, errors.New("unexpected command")
	}
	facts, err := InspectLocal(context.Background(), probe, "home", run)
	if err != nil {
		t.Fatalf("InspectLocal failed: %v", err)
	}
	if facts.Arch != runtime.GOARCH || len(facts.ExistingWorkloads) != 1 || facts.ExistingWorkloads[0] != "unrelated-app" {
		t.Fatalf("unexpected HostFacts: %+v", facts)
	}

	// Reservation exceeding observed memory clamps allocatable to 0 (no underflow).
	cap, err := ComputeCapacity(facts, config.NodeConfig{
		ID: "n1", Address: "192.168.1.10", ReserveCPUCores: 9999, ReserveMemoryMiB: 999999999, ReserveDiskMiB: 999999999,
	})
	if err != nil {
		t.Fatal(err)
	}
	if cap.AllocatableCPUs != 0 || cap.AllocatableMemoryMiB != 0 || cap.AllocatableDiskMiB != 0 {
		t.Fatalf("expected zeroed clamped capacity, got %+v", cap)
	}
	// Configured arch mismatch rejected.
	otherArch := "arm64"
	if runtime.GOARCH == "arm64" {
		otherArch = "amd64"
	}
	if _, err := ComputeCapacity(facts, config.NodeConfig{ID: "n1", Address: "192.168.1.10", Arch: otherArch}); err == nil {
		t.Fatal("expected arch mismatch error")
	}
}
