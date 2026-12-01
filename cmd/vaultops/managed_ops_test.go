package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/lifecycle"
	"vaultops.local/foundation/internal/observability"
	"vaultops.local/foundation/internal/recovery"
)

func TestLogsCommandRedactsCanarySecrets(t *testing.T) {
	root, _ := setupObservedRoot(t, "applied")
	var out, errBuf bytes.Buffer
	code := runLogsWith([]string{"--root", root, "--service", "vault", "--tail", "50"}, streams{out: &out, err: &errBuf},
		func(context.Context, ...string) ([]byte, error) {
			return []byte("vault | Authorization: Bearer CANARY_LOG_TOKEN\nvault | DATABASE_URL=postgres://u:CANARY_DB_PW@10.80.1.5:5432/db\n"), nil
		})
	if code != 0 || errBuf.Len() != 0 {
		t.Fatalf("logs returned %d err=%q", code, errBuf.String())
	}
	if strings.Contains(out.String(), "CANARY_LOG_TOKEN") || strings.Contains(out.String(), "CANARY_DB_PW") {
		t.Fatalf("canary secret leaked in logs output: %s", out.String())
	}
	if !strings.Contains(out.String(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in logs output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runLogsWith([]string{"--root", root, "--service", "invalid"}, streams{out: &out, err: &errBuf}, nil); code != 2 {
		t.Fatalf("invalid service returned %d, want 2", code)
	}
}

func TestHealthCheckEventsNotifyAndSchedules(t *testing.T) {
	root, f := setupObservedRoot(t, "applied")
	caDir := filepath.Join(root, "caddy-data", "caddy", "pki", "authorities", "local")
	_ = os.MkdirAll(caDir, 0700)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	writeTestCertFile(t, filepath.Join(caDir, "root.crt"), now.Add(60*24*time.Hour))

	obs := healthyObservation()
	deps := obsDeps{
		nft: f.nft,
		observe: func(context.Context, string, netip.Addr, string, compose.Runner) (compose.Observation, error) {
			return obs, nil
		},
		run:    f.run,
		backup: func(string) (string, error) { return recovery.StatusVerifiedSnapshot, nil },
	}
	disp := observability.Dispatcher{Now: func() time.Time { return now }}

	var out, errBuf bytes.Buffer
	code := runHealthCheckWith([]string{"--root", root, "--min-disk-mib", "1"}, streams{out: &out, err: &errBuf}, deps, disp)
	if code != 0 || !strings.Contains(out.String(), "Health check OK") {
		t.Fatalf("healthy health-check returned %d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Degraded HTTPS triggers non-zero exit and records sanitized local event.
	obs.HTTPS = "failed"
	out.Reset()
	code = runHealthCheckWith([]string{"--root", root, "--min-disk-mib", "1", "--json"}, streams{out: &out, err: &errBuf}, deps, disp)
	if code != 1 || !strings.Contains(out.String(), `"healthy": false`) {
		t.Fatalf("degraded health-check returned %d out=%q", code, out.String())
	}

	out.Reset()
	if code := runEventsStreams([]string{"--root", root}, streams{out: &out, err: &errBuf}); code != 0 || !strings.Contains(out.String(), "deployment health check failed") {
		t.Fatalf("events returned %d out=%q", code, out.String())
	}

	out.Reset()
	if code := runNotifyTestWith([]string{"--root", root}, streams{out: &out, err: &errBuf}, disp); code != 0 || !strings.Contains(out.String(), "Local event recorded") {
		t.Fatalf("notify-test returned %d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	code = runHealthScheduleWith([]string{"--root", root}, streams{out: &out, err: &errBuf}, func(context.Context, recovery.SimpleScheduleOptions) (string, error) {
		return "vaultops-home-health.timer", nil
	})
	if code != 0 || !strings.Contains(out.String(), "vaultops-home-health.timer") {
		t.Fatalf("health-schedule returned %d out=%q", code, out.String())
	}
}

func TestRestoreVerifyAndLifecycleCLIStubs(t *testing.T) {
	root, _ := setupObservedRoot(t, "applied")
	var out, errBuf bytes.Buffer

	code := runRestoreVerifyWith([]string{"--root", root}, streams{out: &out, err: &errBuf}, func(context.Context, recovery.VerifyRestoreOptions) (recovery.VerifyRestoreResult, error) {
		return recovery.VerifyRestoreResult{
			SnapshotID: strings.Repeat("a", 64), DatabaseEngine: "sqlite",
			DurationMS: 42, SnapshotAgeSeconds: 120,
		}, nil
	})
	if code != 0 || !strings.Contains(out.String(), "rpo=120s, rto=42ms") {
		t.Fatalf("restore-verify returned %d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	code = runRestoreVerifyScheduleWith([]string{"--root", root}, streams{out: &out, err: &errBuf}, func(context.Context, recovery.SimpleScheduleOptions) (string, error) {
		return "vaultops-home-restore-verify.timer", nil
	})
	if code != 0 || !strings.Contains(out.String(), "vaultops-home-restore-verify.timer") {
		t.Fatalf("restore-verify-schedule returned %d out=%q", code, out.String())
	}

	out.Reset()
	if code := runUpdateWith("plan", []string{"--root", root}, streams{out: &out, err: &errBuf}, lifecycle.UpdateDeps{}); code != 0 || !strings.Contains(out.String(), "Update plan for home") {
		t.Fatalf("update plan returned %d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	code = runUninstallWith([]string{"--root", root, "--confirm", lifecycle.UninstallConfirmation}, streams{out: &out, err: &errBuf},
		func(context.Context, lifecycle.UninstallOptions) (lifecycle.UninstallResult, error) {
			return lifecycle.UninstallResult{Deployment: "home", PreservedDataDir: root, RemovedUnits: []string{"u1"}}, nil
		})
	if code != 0 || !strings.Contains(out.String(), "External backup repositories and recovery kits remain untouched") {
		t.Fatalf("uninstall returned %d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	code = runUpdateScheduleWith([]string{"--root", root, "--repository", "/mnt/repo", "--password-file", "/etc/pw", "--kit-parent", "/mnt/kits"}, streams{out: &out, err: &errBuf},
		func(context.Context, recovery.ScheduleOptions) (string, error) {
			return "vaultops-home-update.timer", nil
		})
	if code != 0 || !strings.Contains(out.String(), "vaultops-home-update.timer") {
		t.Fatalf("update-schedule returned %d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func writeTestCertFile(t *testing.T, path string, notAfter time.Time) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: notAfter.Add(-24 * time.Hour), NotAfter: notAfter, IsCA: true,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	_ = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
}
