package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaultops.local/foundation/internal/access"
	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
)

func setupRemoteRoot(t *testing.T) (string, *bool, *bool) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	spec := networkpolicy.Spec{
		Name: "home", Private: netip.MustParsePrefix("10.80.0.0/23"),
		LAN: netip.MustParsePrefix("192.168.40.0/24"), LANAddress: netip.MustParseAddr("192.168.40.10"),
		LANDevice: "eno1", HasRemote: true,
	}
	policy, err := networkpolicy.New(spec)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		APIVersion: config.Version,
		Metadata:   config.Metadata{Name: "home"},
		Deployment: config.Deployment{Runtime: "compose", Location: "local"},
		Networking: config.Networking{
			LANAddress: strPtr("192.168.40.10"),
			Remote: config.Remote{
				Enabled: true, Provider: "cloudflare", Hostname: "vault.example.com",
				TunnelID: "11111111-2222-3333-4444-555555555555", TokenFile: "/etc/vaultops/cf.tok",
			},
		},
	}
	digest, err := cfg.Digest()
	if err != nil {
		t.Fatal(err)
	}
	rec := deployment.Record{
		Name: "home", ConfigDigest: digest,
		ImageDigest:       "sha256:" + strings.Repeat("a", 64),
		ResticDigest:      "sha256:" + strings.Repeat("c", 64),
		CloudflaredDigest: "sha256:" + strings.Repeat("e", 64),
		Policy:            spec, Phase: "applied",
	}
	if err := deployment.Write(root, rec); err != nil {
		t.Fatal(err)
	}
	rawCfg, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(root, "config.json"), rawCfg, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "compose.yaml"), []byte("name: \"home\"\nservices:\n  tunnel:\n    image: x\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_ = policy
	fenceOpen := false
	tunnelRunning := false
	return root, &fenceOpen, &tunnelRunning
}

func strPtr(s string) *string { return &s }

type testProv struct{ fail bool }

func (p testProv) ReconcileEnable(context.Context) error { return nil }
func (p testProv) VerifyExternal(_ context.Context, _ bool) (string, error) {
	if p.fail {
		return access.ExternalUnverified, errors.New("provider timeout")
	}
	return access.ExternalVerified, nil
}

func TestAccessCLIAndAuditFlow(t *testing.T) {
	root, fenceOpen, tunnelRunning := setupRemoteRoot(t)
	nft := func(_ context.Context, input []byte, args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		switch {
		case cmd == "nft -c -f -":
			return nil, nil
		case cmd == "nft -f -":
			*fenceOpen = strings.Contains(string(input), "tcp dport { 443, 7844, 53 }")
			return nil, nil
		case strings.HasPrefix(cmd, "nft -j -a list table inet "):
			wantRules := 8
			if *fenceOpen {
				wantRules = 14
			}
			var items []any
			for _, n := range []string{"forward", "input", "output"} {
				items = append(items, map[string]any{"chain": map[string]any{"name": n}})
			}
			for i := 0; i < wantRules; i++ {
				items = append(items, map[string]any{"rule": map[string]any{"comment": "vaultops:home:remote:v1"}})
			}
			return json.Marshal(map[string]any{"nftables": items})
		}
		return nil, errors.New("unexpected nft: " + cmd)
	}
	run := func(_ context.Context, args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		switch {
		case strings.Contains(cmd, "up -d tunnel"):
			*tunnelRunning = true
			return nil, nil
		case strings.Contains(cmd, "stop -t 5 tunnel"):
			*tunnelRunning = false
			return nil, nil
		case strings.Contains(cmd, "ps -a --format json"):
			st := "exited"
			if *tunnelRunning {
				st = "running"
			}
			return json.Marshal([]map[string]any{{"Service": "tunnel", "State": st}})
		}
		return nil, nil
	}
	deps := accessDeps{
		nft: nft, run: run, provider: testProv{},
		local: func(context.Context) error { return nil },
		now:   func() time.Time { return time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC) },
	}

	var out, errBuf bytes.Buffer
	if code := runAccessWithDeps("enable", []string{"--root", root}, streams{out: &out, err: &errBuf}, deps); code != 0 || !*fenceOpen || !*tunnelRunning {
		t.Fatalf("enable failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Disable during provider outage still succeeds and closes origin fence.
	deps.provider = testProv{fail: true}
	out.Reset()
	errBuf.Reset()
	if code := runAccessWithDeps("disable", []string{"--root", root}, streams{out: &out, err: &errBuf}, deps); code != 0 || *fenceOpen || *tunnelRunning {
		t.Fatalf("disable failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Lockdown, reconcile --boot stays locked down, unlock clears to disabled.
	out.Reset()
	if code := runAccessWithDeps("lockdown", []string{"--root", root}, streams{out: &out, err: &errBuf}, deps); code != 0 {
		t.Fatalf("lockdown failed: %d", code)
	}
	out.Reset()
	if code := runAccessWithDeps("reconcile", []string{"--root", root, "--boot"}, streams{out: &out, err: &errBuf}, deps); code != 0 || !strings.Contains(out.String(), "lockdown") {
		t.Fatalf("reconcile did not preserve lockdown: code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := runAccessWithDeps("unlock", []string{"--root", root, "--confirm", access.UnlockConfirmation}, streams{out: &out, err: &errBuf}, deps); code != 0 || !strings.Contains(out.String(), "disabled") {
		t.Fatalf("unlock failed: code=%d out=%q", code, out.String())
	}

	out.Reset()
	if code := runAccessWithDeps("status", []string{"--root", root, "--json"}, streams{out: &out, err: &errBuf}, deps); code != 0 || !strings.Contains(out.String(), `"state": "disabled"`) {
		t.Fatalf("status json failed: code=%d out=%q", code, out.String())
	}

	out.Reset()
	if code := runAuditStreams([]string{"--root", root, "--limit", "10"}, streams{out: &out, err: &errBuf}); code != 0 || !strings.Contains(out.String(), "action=access-lockdown") {
		t.Fatalf("audit failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}
