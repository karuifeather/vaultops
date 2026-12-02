package management

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaultops.local/foundation/internal/access"
	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/operations"
)

func setupTestDeployment(t *testing.T, remote bool) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := deployment.PrepareRoot(root); err != nil {
		t.Fatal(err)
	}
	rec := deployment.Record{
		Name:           "home",
		ConfigDigest:   deployment.Digest([]byte("{}")),
		ImageDigest:    "sha256:" + strings.Repeat("a", 64),
		ResticDigest:   "sha256:" + strings.Repeat("b", 64),
		Phase:          "applied",
		DatabaseEngine: "sqlite",
		Policy: networkpolicy.Spec{
			Name:       "home",
			Private:    netip.MustParsePrefix("10.80.0.0/23"),
			LAN:        netip.MustParsePrefix("192.168.40.0/24"),
			LANAddress: netip.MustParseAddr("192.168.40.10"),
			LANDevice:  "eno1",
			HasRemote:  remote,
		},
	}
	if remote {
		rec.CloudflaredDigest = "sha256:" + strings.Repeat("c", 64)
	}
	if err := deployment.Write(root, rec); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		APIVersion: config.Version,
		Metadata:   config.Metadata{Name: "home"},
		Deployment: config.Deployment{Runtime: "compose", Location: "local"},
		Networking: config.Networking{
			Local: &config.LocalNet{Hostname: "vault.home.arpa"},
		},
	}
	if remote {
		cfg.Networking.Local = &config.LocalNet{Hostname: "vault.example.com"}
		cfg.Networking.Remote = config.Remote{
			Enabled:   true,
			Provider:  "cloudflare",
			Hostname:  "vault.example.com",
			TunnelID:  "11111111-1111-1111-1111-111111111111",
			TokenFile: "/etc/vaultops/cf-token",
		}
	}
	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config.json"), rawCfg, 0600); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestStatusReportSemantics(t *testing.T) {
	root := setupTestDeployment(t, false)
	svc := NewService(root, "", Deps{
		NFT: func(context.Context, []byte, ...string) ([]byte, error) {
			return nil, os.ErrNotExist
		},
		Observe: func(context.Context, string, netip.Addr, string, compose.Runner) (compose.Observation, error) {
			return compose.Observation{
				Services: map[string]compose.ServiceState{
					compose.VaultService: {Name: compose.VaultService, State: "running", Health: "healthy"},
					compose.ProxyService: {Name: compose.ProxyService, State: "running", Health: "healthy"},
				},
				Listener: "verified",
				HTTPS:    "verified",
				DNS:      "verified",
				Data:     "present",
				CA:       "present",
			}, nil
		},
		BackupObserve: func(string) (string, error) {
			return "verified encrypted snapshot; restore not verified", nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC) },
	})
	svc.Deps.BackupDetail = nil

	rep, err := svc.Status(context.Background(), true)
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if rep.Healthy {
		t.Fatal("expected Healthy=false when nftables policy verification fails")
	}
	if rep.Mode != "single-host-compose" || rep.Policy != "unsafe or unknown" || rep.HardwareHA != "unsupported" || rep.AggregateMemoryClaimed {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if len(rep.Issues) == 0 {
		t.Fatal("expected diagnostic issues when degraded")
	}
}

func TestServiceLogsValidationAndRedaction(t *testing.T) {
	root := setupTestDeployment(t, false)
	if err := os.WriteFile(filepath.Join(root, compose.ComposeFile), []byte("services:\n  vault: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	svc := NewService(root, "", Deps{
		ComposeRun: func(context.Context, ...string) ([]byte, error) {
			return []byte("Authorization: Bearer super-secret-canary\ntoken=abc123\nok line\n"), nil
		},
	})
	if _, err := svc.ServiceLogs(context.Background(), "../etc/passwd", 10); err == nil {
		t.Fatal("expected unsupported service name to be rejected")
	}
	lines, err := svc.ServiceLogs(context.Background(), "vault", 10)
	if err != nil {
		t.Fatalf("ServiceLogs failed: %v", err)
	}
	if len(lines) != 3 {
		t.Fatalf("expected 3 log lines, got %d", len(lines))
	}
	for _, l := range lines {
		if strings.Contains(l, "super-secret-canary") || strings.Contains(l, "abc123") {
			t.Fatalf("secret leaked in log line: %q", l)
		}
	}
}

func TestAccessLockConflictAndActorAudit(t *testing.T) {
	root := setupTestDeployment(t, true)
	if err := os.WriteFile(filepath.Join(root, compose.ComposeFile), []byte("services:\n  vault: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	unlock, err := deployment.AcquireLock(root)
	if err != nil {
		t.Fatal(err)
	}
	closedSnapshot := remoteClosedNFT("vaultops_4ea14058_remote", "vaultops:home:remote:v1")
	svc := NewService(root, "", Deps{
		NFT: func(_ context.Context, input []byte, args ...string) ([]byte, error) {
			if len(args) >= 2 && args[1] == "-j" {
				return closedSnapshot, nil
			}
			return nil, nil
		},
		ComposeRun: func(context.Context, ...string) ([]byte, error) { return nil, nil },
		CheckLocal: func(context.Context) error { return nil },
	})
	if _, err := svc.AccessLockdown(context.Background(), "api:alice"); !IsConflict(err) {
		unlock()
		t.Fatalf("expected conflict error while lock held, got %v", err)
	}
	unlock()

	rec, err := svc.AccessLockdown(context.Background(), "api:alice")
	if err != nil {
		t.Fatalf("AccessLockdown failed: %v", err)
	}
	if rec.State != access.StateLockdown {
		t.Fatalf("expected lockdown state, got %s", rec.State)
	}
	entries, err := operations.ReadAudit(root, 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.Actor == "api:alice" && e.Action == "access-lockdown" && e.EffectiveState == access.StateLockdown {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected api:alice audit entry, got %+v", entries)
	}
}

func remoteClosedNFT(table, marker string) []byte {
	items := []any{
		map[string]any{"metainfo": map[string]any{"version": "1"}},
		map[string]any{"table": map[string]any{"family": "inet", "name": table, "handle": 1}},
		map[string]any{"chain": map[string]any{"family": "inet", "table": table, "name": "forward", "handle": 2}},
		map[string]any{"chain": map[string]any{"family": "inet", "table": table, "name": "input", "handle": 3}},
		map[string]any{"chain": map[string]any{"family": "inet", "table": table, "name": "output", "handle": 4}},
	}
	for i := 0; i < 8; i++ {
		r := map[string]any{"family": "inet", "table": table, "chain": "forward", "handle": 10 + i, "comment": marker}
		items = append(items, map[string]any{"rule": r})
	}
	b, _ := json.Marshal(map[string]any{"nftables": items})
	return b
}
