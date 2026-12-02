package transport

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"vaultops.local/foundation/internal/config"
)

func TestSSHClientEnforcesPinnedHostKeyAndAllowlistedCommands(t *testing.T) {
	dir := t.TempDir()
	kh := filepath.Join(dir, "known_hosts")
	key := filepath.Join(dir, "id_ed25519")
	_ = os.WriteFile(kh, []byte("192.168.1.102 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest\n"), 0600)
	_ = os.WriteFile(key, []byte("PRIVATE"), 0600)
	fp := "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	var recorded [][]string
	run := func(_ context.Context, args ...string) ([]byte, error) {
		recorded = append(recorded, args)
		switch args[0] {
		case "ssh-keygen":
			if args[1] == "-F" {
				return []byte("192.168.1.102 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest\n"), nil
			}
			return []byte("256 " + fp + " 192.168.1.102 (ED25519)\n"), nil
		case "ssh":
			return []byte(`{"platform":"linux/arm64","arch":"arm64","cpus":4,"memoryTotalMiB":4096,"memoryAvailableMiB":3000,"diskFreeMiB":10000,"dockerVersion":"29.0.0","composeVersion":"5.0.0"}`), nil
		case "scp":
			return nil, nil
		}
		return nil, errors.New("unexpected binary")
	}

	client, err := NewSSHClient("pi", "192.168.1.102", config.NodeSSH{
		User:               "vaultops",
		Port:               22,
		KeyFile:            key,
		KnownHostsFile:     kh,
		HostKeyFingerprint: fp,
	}, run)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	facts, err := client.Inspect(ctx)
	if err != nil || facts.Arch != "arm64" {
		t.Fatalf("Inspect = %+v, %v", facts, err)
	}
	var sawStrict bool
	for _, call := range recorded {
		if call[0] == "ssh" && slices.Contains(call, "StrictHostKeyChecking=yes") && slices.Contains(call, "BatchMode=yes") {
			sawStrict = true
		}
	}
	if !sawStrict {
		t.Fatalf("expected StrictHostKeyChecking=yes and BatchMode=yes in SSH args: %+v", recorded)
	}

	// Tampered bundle digest must fail before touching SSH.
	bundle := NodeBundle{DeploymentName: "home", NodeID: "pi", Root: "/srv/vaultops/home", Components: []string{"backup"}}
	if err := client.ApplyBundle(ctx, bundle); err == nil {
		t.Fatal("accepted bundle without matching digest")
	}
	bundle.Digest, _ = bundle.ComputeDigest()
	if err := client.ApplyBundle(ctx, bundle); err != nil {
		t.Fatalf("valid ApplyBundle failed: %v", err)
	}

	// Wrong host key fingerprint must block RemoveOwned.
	badClient, _ := NewSSHClient("pi", "192.168.1.102", config.NodeSSH{
		User:               "vaultops",
		KeyFile:            key,
		KnownHostsFile:     kh,
		HostKeyFingerprint: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
	}, run)
	if err := badClient.RemoveOwned(ctx, "home", "/srv/vaultops/home"); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected host key mismatch rejection, got %v", err)
	}
}
