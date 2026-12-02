package api

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/management"
	"vaultops.local/foundation/internal/networkpolicy"
)

func TestUserStoreAndTokenAuth(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	if _, err := UpsertUser(root, "BAD", RoleAdmin, "very-long-password", now); err == nil {
		t.Fatal("accepted invalid uppercase username")
	}
	if _, err := UpsertUser(root, "alice", "superuser", "very-long-password", now); err == nil {
		t.Fatal("accepted invalid role")
	}
	if _, err := UpsertUser(root, "alice", RoleAdmin, "short", now); err == nil {
		t.Fatal("accepted weak short password")
	}

	u, err := UpsertUser(root, "alice", RoleAdmin, "correct-horse-battery", now)
	if err != nil {
		t.Fatalf("UpsertUser failed: %v", err)
	}
	if u.Username != "alice" || u.Role != RoleAdmin {
		t.Fatalf("unexpected summary: %+v", u)
	}
	if _, ok := AuthenticatePassword(root, "alice", "wrong-password-123"); ok {
		t.Fatal("authenticated wrong password")
	}
	if got, ok := AuthenticatePassword(root, "alice", "correct-horse-battery"); !ok || got.Role != RoleAdmin {
		t.Fatalf("failed valid password auth: %+v %v", got, ok)
	}

	tok, err := IssueUserToken(root, "alice", now)
	if err != nil {
		t.Fatalf("IssueUserToken failed: %v", err)
	}
	rawUsers, err := os.ReadFile(UsersPath(root))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawUsers), "correct-horse-battery") || strings.Contains(string(rawUsers), tok) {
		t.Fatal("plaintext password or token stored in api-users.json")
	}
	if got, ok := AuthenticateToken(root, tok); !ok || got.Username != "alice" {
		t.Fatalf("failed valid token auth: %+v %v", got, ok)
	}
	if err := RevokeUser(root, "alice", now); err != nil {
		t.Fatal(err)
	}
	if _, ok := AuthenticatePassword(root, "alice", "correct-horse-battery"); ok {
		t.Fatal("revoked user still authenticated via password")
	}
	if _, ok := AuthenticateToken(root, tok); ok {
		t.Fatal("revoked user still authenticated via token")
	}
}

func TestValidateListenPolicy(t *testing.T) {
	if _, err := ValidateListenPolicy(Config{ListenAddr: "0.0.0.0:8443", AllowHTTP: true}); err == nil {
		t.Fatal("allowed non-loopback HTTP bind without TLS")
	}
	if _, err := ValidateListenPolicy(Config{ListenAddr: "192.168.1.10:8443", AllowHTTP: true}); err == nil {
		t.Fatal("allowed LAN IP HTTP bind without TLS")
	}
	if _, err := ValidateListenPolicy(Config{ListenAddr: "127.0.0.1:8443", AllowHTTP: false}); err == nil {
		t.Fatal("allowed loopback HTTP without explicit AllowHTTP")
	}
	if _, err := ValidateListenPolicy(Config{ListenAddr: "127.0.0.1:8443", AllowHTTP: true}); err != nil {
		t.Fatalf("rejected explicit loopback HTTP: %v", err)
	}
}

func setupAPIFixture(t *testing.T) (string, *management.Service) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := deployment.PrepareRoot(root); err != nil {
		t.Fatal(err)
	}
	rec := deployment.Record{
		Name:              "home",
		ConfigDigest:      deployment.Digest([]byte("{}")),
		ImageDigest:       "sha256:" + strings.Repeat("a", 64),
		ResticDigest:      "sha256:" + strings.Repeat("b", 64),
		CloudflaredDigest: "sha256:" + strings.Repeat("c", 64),
		Phase:             "applied",
		DatabaseEngine:    "sqlite",
		Policy: networkpolicy.Spec{
			Name:       "home",
			Private:    netip.MustParsePrefix("10.80.0.0/23"),
			LAN:        netip.MustParsePrefix("192.168.40.0/24"),
			LANAddress: netip.MustParseAddr("192.168.40.10"),
			LANDevice:  "eno1",
			HasRemote:  true,
		},
	}
	if err := deployment.Write(root, rec); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, compose.ComposeFile), []byte("services:\n  vault: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfgRaw := `{"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},"networking":{"local":{"hostname":"vault.example.com"},"remote":{"enabled":true,"provider":"cloudflare","hostname":"vault.example.com","tunnelID":"11111111-1111-1111-1111-111111111111","tokenFile":"/etc/vaultops/cf-token"}}}`
	if err := os.WriteFile(filepath.Join(root, "config.json"), []byte(cfgRaw), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Read(filepath.Join(root, "config.json")); err != nil {
		t.Fatal(err)
	}
	svc := management.NewService(root, "", management.Deps{
		NFT: func(context.Context, []byte, ...string) ([]byte, error) {
			return []byte(`{"nftables":[]}`), nil
		},
		Observe: func(context.Context, string, netip.Addr, string, compose.Runner) (compose.Observation, error) {
			return compose.Observation{
				Services: map[string]compose.ServiceState{
					compose.VaultService:  {Name: compose.VaultService, State: "running", Health: "healthy"},
					compose.ProxyService:  {Name: compose.ProxyService, State: "running", Health: "healthy"},
					compose.OriginService: {Name: compose.OriginService, State: "running", Health: "healthy"},
				},
				Listener: "verified", HTTPS: "verified", DNS: "verified", Data: "present", CA: "present",
			}, nil
		},
		ComposeRun:    func(context.Context, ...string) ([]byte, error) { return []byte("token=canary-secret\n"), nil },
		BackupObserve: func(string) (string, error) { return "verified encrypted snapshot; restore not verified", nil },
		CheckLocal:    func(context.Context) error { return nil },
		Now:           func() time.Time { return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC) },
	})
	svc.Deps.BackupDetail = nil
	return root, svc
}
