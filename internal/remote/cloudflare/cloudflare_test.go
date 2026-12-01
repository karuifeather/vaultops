package cloudflare

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vaultops.local/foundation/internal/access"
)

func TestRenderConfigAndTokenSecurity(t *testing.T) {
	cfg, err := RenderConfig("11111111-2222-3333-4444-555555555555", "vault.example.com", netip.MustParseAddr("10.80.1.170"), 8444)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"tunnel: 11111111-2222-3333-4444-555555555555", "http://10.80.1.170:8444", "httpHostHeader: vault.example.com", "http_status:404"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("missing %q in config", want)
		}
	}
	tokPath := filepath.Join(t.TempDir(), "cf.token")
	if err := os.WriteFile(tokPath, []byte("secret-token\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readTokenFile(tokPath); err == nil {
		t.Fatal("accepted world-readable API token file")
	}
}

func TestCloudflareAPIReconcileAndExternalVerify(t *testing.T) {
	var createdDNS bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/cfd_tunnel/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"deleted_at": nil}})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/dns_records"):
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/dns_records"):
			createdDNS = true
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tokPath := filepath.Join(t.TempDir(), "cf.token")
	if err := os.WriteFile(tokPath, []byte("cf-api-tok\n"), 0600); err != nil {
		t.Fatal(err)
	}
	adapter := NewAdapter(Options{
		Hostname: "vault.example.com", TunnelID: "11111111-2222-3333-4444-555555555555",
		AccountID: "0123456789abcdef0123456789abcdef", ZoneID: "fedcba9876543210fedcba9876543210",
		APITokenFile: tokPath, APIBase: srv.URL, HTTPClient: srv.Client(),
	})
	if err := adapter.ReconcileEnable(context.Background()); err != nil || !createdDNS {
		t.Fatalf("ReconcileEnable failed: created=%v err=%v", createdDNS, err)
	}

	// VerifyExternal expects unreachable when disabled and fails if HTTP 200 still leaks.
	extSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/alive" {
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer extSrv.Close()
	a2 := NewAdapter(Options{Hostname: strings.TrimPrefix(extSrv.URL, "https://"), ExternalVerify: true, HTTPClient: extSrv.Client()})
	if st, err := a2.VerifyExternal(context.Background(), false); err != nil || st != access.ExternalVerified {
		t.Fatalf("VerifyExternal(false) on 502 = %s, %v", st, err)
	}
	if st, err := a2.VerifyExternal(context.Background(), true); err == nil || st != access.ExternalFailed {
		t.Fatalf("VerifyExternal(true) on 502 = %s, %v", st, err)
	}

	// Update existing CNAME record when target differs, and fail if ExternalVerify detects 200 after disable.
	var updatedDNS bool
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/dns_records"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []any{map[string]any{"id": "rec1", "content": "old.cfargotunnel.com", "proxied": false}},
			})
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/dns_records/rec1"):
			updatedDNS = true
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv2.Close()
	a3 := NewAdapter(Options{
		Hostname: "vault.example.com", TunnelID: "11111111-2222-3333-4444-555555555555",
		ZoneID: "fedcba9876543210fedcba9876543210", APITokenFile: tokPath, APIBase: srv2.URL, HTTPClient: srv2.Client(),
	})
	if err := a3.ReconcileEnable(context.Background()); err != nil || !updatedDNS {
		t.Fatalf("CNAME update failed: updated=%v err=%v", updatedDNS, err)
	}

	extOK := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer extOK.Close()
	a4 := NewAdapter(Options{Hostname: strings.TrimPrefix(extOK.URL, "https://"), ExternalVerify: true, HTTPClient: extOK.Client()})
	if st, err := a4.VerifyExternal(context.Background(), false); err == nil || st != access.ExternalFailed {
		t.Fatalf("expected ExternalFailed when 200 leaked after disable, got %s (%v)", st, err)
	}
	if st, err := a4.VerifyExternal(context.Background(), true); err != nil || st != access.ExternalVerified {
		t.Fatalf("expected ExternalVerified on 200, got %s (%v)", st, err)
	}
}

func TestCloudflareErrorAndEdgeCases(t *testing.T) {
	if _, err := RenderConfig("", "vault.example.com", netip.MustParseAddr("10.80.1.170"), 8444); err == nil {
		t.Fatal("RenderConfig accepted empty tunnelID")
	}
	// Empty APITokenFile skips API calls; ExternalVerify=false returns ExternalUnverified.
	aNoToken := NewAdapter(Options{Hostname: "vault.example.com", ExternalVerify: false})
	if err := aNoToken.ReconcileEnable(context.Background()); err != nil {
		t.Fatalf("ReconcileEnable without APITokenFile failed: %v", err)
	}
	if st, err := aNoToken.VerifyExternal(context.Background(), true); err != nil || st != access.ExternalUnverified {
		t.Fatalf("VerifyExternal disabled = %s, %v", st, err)
	}

	// Empty token file and missing token file fail.
	emptyTok := filepath.Join(t.TempDir(), "empty.token")
	_ = os.WriteFile(emptyTok, []byte("  \n"), 0600)
	if _, err := readTokenFile(emptyTok); err == nil {
		t.Fatal("readTokenFile accepted empty token")
	}
	if _, err := readTokenFile(emptyTok + ".missing"); err == nil {
		t.Fatal("readTokenFile accepted missing file")
	}

	// Unreachable ExternalVerify: expectReachable=true -> ExternalFailed; expectReachable=false -> ExternalUnverified.
	closedSrv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := strings.TrimPrefix(closedSrv.URL, "https://")
	closedClient := closedSrv.Client()
	closedSrv.Close()
	aDown := NewAdapter(Options{Hostname: closedURL, ExternalVerify: true, HTTPClient: closedClient})
	if st, err := aDown.VerifyExternal(context.Background(), true); err == nil || st != access.ExternalFailed {
		t.Fatalf("expected ExternalFailed on unreachable endpoint, got %s, %v", st, err)
	}
	if st, err := aDown.VerifyExternal(context.Background(), false); err != nil || st != access.ExternalUnverified {
		t.Fatalf("expected ExternalUnverified on unreachable disabled endpoint, got %s, %v", st, err)
	}

	// Deleted tunnel and matching CNAME no-op + API HTTP error paths.
	tokPath := filepath.Join(t.TempDir(), "cf.token")
	_ = os.WriteFile(tokPath, []byte("cf-api-tok\n"), 0600)
	deleted := "2026-01-01T00:00:00Z"
	srvDeleted := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"deleted_at": deleted}})
	}))
	defer srvDeleted.Close()
	aDel := NewAdapter(Options{
		Hostname: "vault.example.com", TunnelID: "11111111-2222-3333-4444-555555555555",
		AccountID: "0123456789abcdef0123456789abcdef", APITokenFile: tokPath, APIBase: srvDeleted.URL, HTTPClient: srvDeleted.Client(),
	})
	if err := aDel.ReconcileEnable(context.Background()); err == nil {
		t.Fatal("expected deleted tunnel error")
	}

	srvMatch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/dns_records") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []any{map[string]any{"id": "rec1", "content": "11111111-2222-3333-4444-555555555555.cfargotunnel.com", "proxied": true}},
			})
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srvMatch.Close()
	aMatch := NewAdapter(Options{
		Hostname: "vault.example.com", TunnelID: "11111111-2222-3333-4444-555555555555",
		ZoneID: "fedcba9876543210fedcba9876543210", APITokenFile: tokPath, APIBase: srvMatch.URL, HTTPClient: srvMatch.Client(),
	})
	if err := aMatch.ReconcileEnable(context.Background()); err != nil {
		t.Fatalf("matching CNAME should succeed without PUT: %v", err)
	}
	aHTTP500 := NewAdapter(Options{
		Hostname: "vault.example.com", TunnelID: "11111111-2222-3333-4444-555555555555",
		AccountID: "0123456789abcdef0123456789abcdef", APITokenFile: tokPath, APIBase: srvMatch.URL, HTTPClient: srvMatch.Client(),
	})
	if err := aHTTP500.ReconcileEnable(context.Background()); err == nil {
		t.Fatal("expected HTTP 400 error from verifyTunnel")
	}
}
