package inventory

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaultops.local/foundation/internal/config"
)

func TestOptInDiscovery(t *testing.T) {
	ctx := context.Background()
	if _, err := Discover(ctx, []string{"8.8.8.8"}, 22, nil, nil); err == nil {
		t.Fatal("expected public IP discovery to fail")
	}
	if _, err := Discover(ctx, []string{"127.0.0.1"}, 22, nil, nil); err == nil {
		t.Fatal("expected loopback discovery to fail")
	}
	probe := func(_ context.Context, addr string) error {
		if strings.HasPrefix(addr, "192.168.1.102:") {
			return nil
		}
		return errors.New("connection refused")
	}
	run := func(_ context.Context, args ...string) ([]byte, error) {
		switch args[0] {
		case "ssh-keyscan":
			return []byte("192.168.1.102 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest\n"), nil
		case "ssh-keygen":
			return []byte("256 SHA256:TestFingerprintValue123456789012345678901234 192.168.1.102 (ED25519)\n"), nil
		}
		return nil, errors.New("unexpected")
	}
	res, err := Discover(ctx, []string{"192.168.1.102", "192.168.1.103"}, 22, probe, run)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if len(res) != 2 || !res[0].Reachable || res[0].HostKeyFingerprint == "" || res[1].Reachable {
		t.Fatalf("unexpected discovery results: %+v", res)
	}
}

func TestTokenLifecycleReplayExpiryAndRevocation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "root")
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	plain, rec, err := CreateToken(root, "pi", 10*time.Minute, now)
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "state", tokensFile))
	if err != nil || strings.Contains(string(raw), plain) {
		t.Fatalf("plaintext token leaked into state file")
	}
	if err := ConsumeToken(root, "other", plain, now.Add(time.Minute)); err == nil {
		t.Fatal("accepted token for wrong node")
	}
	if err := ConsumeToken(root, "pi", plain, now.Add(11*time.Minute)); err == nil {
		t.Fatal("accepted expired token")
	}
	if err := ConsumeToken(root, "pi", plain, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if err := ConsumeToken(root, "pi", plain, now.Add(3*time.Minute)); err == nil {
		t.Fatal("accepted replayed single-use token")
	}
	_ = rec

	plain2, _, err := CreateToken(root, "pi2", 10*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := RevokeNode(root, "pi2", "compromised", now); err != nil {
		t.Fatal(err)
	}
	if err := ConsumeToken(root, "pi2", plain2, now.Add(time.Minute)); err == nil {
		t.Fatal("accepted token for revoked node")
	}
}

func TestSSHHostKeyPinning(t *testing.T) {
	dir := t.TempDir()
	kh := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(kh, []byte("192.168.1.102 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest\n"), 0600); err != nil {
		t.Fatal(err)
	}
	wantFP := "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	run := func(_ context.Context, args ...string) ([]byte, error) {
		switch args[1] {
		case "-F":
			if args[2] == "192.168.1.102" {
				return []byte("192.168.1.102 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest\n"), nil
			}
			return nil, errors.New("not found")
		case "-lf":
			return []byte("256 " + wantFP + " 192.168.1.102 (ED25519)\n"), nil
		}
		return nil, errors.New("unexpected")
	}
	ctx := context.Background()
	if err := VerifySSHHostKey(ctx, kh, "192.168.1.102", 22, wantFP, run); err != nil {
		t.Fatalf("VerifySSHHostKey failed: %v", err)
	}
	if err := VerifySSHHostKey(ctx, kh, "192.168.1.102", 22, "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", run); err == nil {
		t.Fatal("accepted mismatched SSH host key fingerprint")
	}
	if err := VerifySSHHostKey(ctx, kh, "192.168.1.109", 22, wantFP, run); err == nil {
		t.Fatal("accepted unknown SSH host key")
	}
	sym := filepath.Join(dir, "sym_hosts")
	_ = os.Symlink(kh, sym)
	if err := VerifySSHHostKey(ctx, sym, "192.168.1.102", 22, wantFP, run); err == nil {
		t.Fatal("accepted symlinked known_hosts")
	}
}

func TestClusterCAAndNodeCertRevocation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "root")
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	caPEM, _, _, err := EnsureClusterCA(root, now)
	if err != nil {
		t.Fatalf("EnsureClusterCA failed: %v", err)
	}
	certPEM, _, serial, err := IssueNodeCert(root, "pi", netip.MustParseAddr("192.168.1.102"), false, now)
	if err != nil {
		t.Fatalf("IssueNodeCert failed: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse CA PEM")
	}
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now.Add(time.Hour)}); err != nil {
		t.Fatalf("node cert failed CA verification: %v", err)
	}

	facts := HostFacts{Platform: "linux/arm64", Arch: "arm64", CPUs: 4, MemoryTotalMiB: 4096, MemoryAvailableMiB: 3000, DiskFreeMiB: 10000}
	spec := config.NodeConfig{ID: "pi", Address: "192.168.1.102", Arch: "arm64", ReserveMemoryMiB: 512}
	rec, err := EnrollNode(root, spec, facts, AuthTokenAgent, serial, now)
	if err != nil || rec.Capacity.AllocatableMemoryMiB != 2488 {
		t.Fatalf("EnrollNode = %+v, %v", rec, err)
	}
	if err := RevokeNode(root, "pi", "lost device", now); err != nil {
		t.Fatal(err)
	}
	if rev, err := IsRevoked(root, "", serial); err != nil || !rev {
		t.Fatalf("expected cert serial %s revoked (%v, %v)", serial, rev, err)
	}
	if _, err := EnrollNode(root, spec, facts, AuthTokenAgent, serial, now); err == nil {
		t.Fatal("re-enrolled revoked node without clearing revocation")
	}
}
