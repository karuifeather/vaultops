package observability

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
)

func TestCanarySecretRedaction(t *testing.T) {
	canaries := []string{
		"CANARY_MASTER_PW_987",
		"CANARY_BEARER_TOKEN_XYZ",
		"CANARY_DB_PASS_123",
		"CANARY_CF_TUNNEL_SECRET",
		"CANARY_AWS_SECRET_KEY",
		"CANARY_RESTIC_PW_456",
	}
	raw := strings.Join([]string{
		"\x1b[31mERROR\x1b[0m masterPassword=" + canaries[0],
		"Authorization: Bearer " + canaries[1],
		"DATABASE_URL=postgres://vaultwarden:" + canaries[2] + "@10.80.1.5:5432/vaultwarden",
		`{"TunnelSecret":"` + canaries[3] + `","AccountTag":"abc"}`,
		"AWS_SECRET_ACCESS_KEY=" + canaries[4],
		`RESTIC_PASSWORD: "` + canaries[5] + `"`,
	}, "\n")

	redacted := RedactLines(raw)
	if strings.Contains(redacted, "\x1b[") {
		t.Fatalf("ANSI escape leaked: %q", redacted)
	}
	for _, c := range canaries {
		if strings.Contains(redacted, c) {
			t.Fatalf("canary secret %q leaked in redacted lines: %s", c, redacted)
		}
	}
	single := RedactSingleLine(raw)
	if strings.Contains(single, "\n") {
		t.Fatalf("single-line redaction preserved newline: %q", single)
	}
	for _, c := range canaries {
		if strings.Contains(single, c) {
			t.Fatalf("canary secret %q leaked in single-line redaction: %s", c, single)
		}
	}
}

func TestEventsPersistenceRotationAndCooldown(t *testing.T) {
	root := filepath.Join(t.TempDir(), "vault")
	if err := deployment.PrepareRoot(root); err != nil {
		t.Fatal(err)
	}
	if err := RecordEvent(root, Event{
		Severity: SeverityWarning,
		Category: "health",
		Summary:  "low disk; token=SECRET_CANARY_1",
		Detail:   `{"password":"SECRET_CANARY_2"}`,
	}); err != nil {
		t.Fatal(err)
	}
	events, err := ReadEvents(root, 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("ReadEvents() = %+v, %v", events, err)
	}
	if strings.Contains(events[0].Summary, "SECRET_CANARY_1") || strings.Contains(events[0].Detail, "SECRET_CANARY_2") {
		t.Fatalf("secret leaked into events.jsonl: %+v", events[0])
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if !AllowNotify(root, "disk-low", time.Hour, now) {
		t.Fatal("first notification should be allowed")
	}
	if AllowNotify(root, "disk-low", time.Hour, now.Add(10*time.Minute)) {
		t.Fatal("notification should be suppressed within cooldown")
	}
	if !AllowNotify(root, "disk-low", time.Hour, now.Add(2*time.Hour)) {
		t.Fatal("notification should be allowed after cooldown")
	}
}

func TestCheckDiskSpaceAndLocalCA(t *testing.T) {
	dir := t.TempDir()
	free, err := CheckDiskSpace(dir, 1)
	if err != nil || free == 0 {
		t.Fatalf("CheckDiskSpace() = %d, %v", free, err)
	}
	if _, err := CheckDiskSpace(dir, 1<<40); err == nil {
		t.Fatal("CheckDiskSpace accepted absurd minimum requirement")
	}

	root := filepath.Join(dir, "root")
	caDir := filepath.Join(root, "caddy-data", "caddy", "pki", "authorities", "local")
	if err := os.MkdirAll(caDir, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	writeTestCert(t, filepath.Join(caDir, "root.crt"), now.Add(30*24*time.Hour))
	st, err := CheckLocalCA(root, 14*24*time.Hour, now)
	if err != nil || st.State != "valid" {
		t.Fatalf("expected valid CA, got %+v, %v", st, err)
	}

	writeTestCert(t, filepath.Join(caDir, "root.crt"), now.Add(5*24*time.Hour))
	st, err = CheckLocalCA(root, 14*24*time.Hour, now)
	if err == nil || st.State != "expiring-soon" {
		t.Fatalf("expected expiring-soon CA, got %+v, %v", st, err)
	}

	writeTestCert(t, filepath.Join(caDir, "root.crt"), now.Add(-time.Hour))
	st, err = CheckLocalCA(root, 14*24*time.Hour, now)
	if err == nil || st.State != "expired" {
		t.Fatalf("expected expired CA, got %+v, %v", st, err)
	}

	// Invalid PEM and missing cert checks.
	_ = os.WriteFile(filepath.Join(caDir, "root.crt"), []byte("not-pem"), 0600)
	if st, err := CheckLocalCA(root, 14*24*time.Hour, now); err == nil || st.State != "invalid" {
		t.Fatalf("expected invalid CA, got %+v, %v", st, err)
	}
	_ = os.Remove(filepath.Join(caDir, "root.crt"))
	if st, err := CheckLocalCA(root, 14*24*time.Hour, now); err == nil || st.State != "missing" {
		t.Fatalf("expected missing CA, got %+v, %v", st, err)
	}
	if _, err := CheckDiskSpace(filepath.Join(dir, "nonexistent"), 1); err == nil {
		t.Fatal("CheckDiskSpace succeeded on missing path")
	}
}

func TestDispatcherOutboundPolicyAndAdapters(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	if err := deployment.PrepareRoot(root); err != nil {
		t.Fatal(err)
	}
	tokFile := filepath.Join(dir, "ntfy.tok")
	pwFile := filepath.Join(dir, "smtp.pw")
	_ = os.WriteFile(tokFile, []byte("CANARY_NTFY_TOKEN\n"), 0600)
	_ = os.WriteFile(pwFile, []byte("CANARY_SMTP_PASS\n"), 0600)

	var gotNtfyAuth, gotNtfyBody string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotNtfyAuth = r.Header.Get("Authorization")
		b := make([]byte, 1024)
		n, _ := r.Body.Read(b)
		gotNtfyBody = string(b[:n])
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var gotSMTPMsg string
	disp := Dispatcher{
		HTTPClient: srv.Client(),
		SMTPSend: func(_ string, _ smtp.Auth, _ string, _ []string, msg []byte, _ bool, _ string) error {
			gotSMTPMsg = string(msg)
			return nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC) },
	}

	cfg := config.Config{
		APIVersion: config.Version,
		Metadata:   config.Metadata{Name: "home"},
		Deployment: config.Deployment{Runtime: "compose", Location: "local"},
		Notifications: &config.Notifications{
			Ntfy: &config.NtfyConfig{URL: srv.URL, Topic: "vaultops", TokenFile: tokFile},
			SMTP: &config.SMTPConfig{Host: "smtp.example.test", Port: 587, From: "v@example.test", To: "o@example.test", PasswordFile: pwFile},
		},
	}

	// Default outbound.notifications=false suppresses external calls while recording locally.
	res := disp.Dispatch(context.Background(), root, cfg, Event{
		Severity: SeverityCritical, Category: "backup", Summary: "backup failed token=CANARY_ERR_SECRET",
	}, false)
	if !res.LocalRecorded || res.Outbound != "suppressed-by-outbound-policy" || gotNtfyBody != "" || gotSMTPMsg != "" {
		t.Fatalf("outbound notification ran when policy disabled: %+v", res)
	}

	allow := true
	cfg.Networking.Outbound = &config.Outbound{Notifications: &allow}
	res = disp.Dispatch(context.Background(), root, cfg, Event{
		Severity: SeverityCritical, Category: "backup", Summary: "backup failed token=CANARY_ERR_SECRET",
	}, false)
	if !res.LocalRecorded || res.Outbound != "sent:ntfy,smtp" {
		t.Fatalf("expected sent:ntfy,smtp, got %+v", res)
	}
	if gotNtfyAuth != "Bearer CANARY_NTFY_TOKEN" {
		t.Fatalf("expected bearer token header, got %q", gotNtfyAuth)
	}
	for _, body := range []string{gotNtfyBody, gotSMTPMsg} {
		if strings.Contains(body, "CANARY_ERR_SECRET") || strings.Contains(body, "CANARY_NTFY_TOKEN") || strings.Contains(body, "CANARY_SMTP_PASS") {
			t.Fatalf("secret leaked in notification payload: %s", body)
		}
	}

	// Second call within cooldown is suppressed.
	res2 := disp.Dispatch(context.Background(), root, cfg, Event{
		Severity: SeverityCritical, Category: "backup", Summary: "backup failed token=CANARY_ERR_SECRET",
	}, false)
	if res2.Outbound != "suppressed-by-cooldown" {
		t.Fatalf("expected cooldown suppression, got %+v", res2)
	}

	// Delivery failure is reported sanitized without dropping local event.
	failDisp := Dispatcher{
		HTTPClient: srv.Client(),
		SMTPSend: func(string, smtp.Auth, string, []string, []byte, bool, string) error {
			return os.ErrPermission
		},
		Now: func() time.Time { return time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC) },
	}
	cfg.Notifications.Ntfy.TokenFile = filepath.Join(dir, "missing-token")
	resFail := failDisp.Dispatch(context.Background(), root, cfg, Event{
		Severity: SeverityWarning, Category: "health", Summary: "disk warning",
	}, true)
	if !resFail.LocalRecorded || resFail.Outbound != "failed" || resFail.Error == "" {
		t.Fatalf("expected failed outbound with local record, got %+v", resFail)
	}

	// Unconfigured adapters report unconfigured when outbound policy is enabled.
	cfg.Notifications = nil
	resNone := disp.Dispatch(context.Background(), root, cfg, Event{
		Severity: SeverityInfo, Category: "health", Summary: "ok",
	}, true)
	if resNone.Outbound != "unconfigured" {
		t.Fatalf("expected unconfigured, got %+v", resNone)
	}
}

func writeTestCert(t *testing.T, path string, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-local-ca"},
		NotBefore:    notAfter.Add(-365 * 24 * time.Hour),
		NotAfter:     notAfter,
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0600); err != nil {
		t.Fatal(err)
	}
}
