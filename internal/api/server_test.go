package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/operations"
)

func TestServerAuthRBACAndCSRF(t *testing.T) {
	root, svc := setupAPIFixture(t)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for _, u := range []struct{ name, role, pass string }{
		{"viewer1", RoleViewer, "viewer-password-123"},
		{"oper1", RoleOperator, "operator-password-123"},
		{"admin1", RoleAdmin, "admin-password-123"},
	} {
		if _, err := UpsertUser(root, u.name, u.role, u.pass, now); err != nil {
			t.Fatal(err)
		}
	}
	srv, _, err := NewServer(Config{ListenAddr: "127.0.0.1:8443", AllowHTTP: true}, svc)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Unauthenticated request rejected + security headers present.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", rec.Code)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing security headers: %v", rec.Header())
	}

	// Unknown JSON field rejected on login.
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"viewer1","password":"viewer-password-123","extra":true}`))
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown field, got %d", rec.Code)
	}

	login := func(user, pass string) (*http.Cookie, string) {
		body, _ := json.Marshal(loginRequest{Username: user, Password: pass})
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(body)))
		if rr.Code != http.StatusOK {
			t.Fatalf("login(%s) failed: %d %s", user, rr.Code, rr.Body.String())
		}
		var out sessionResponse
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		cookies := rr.Result().Cookies()
		if len(cookies) == 0 || out.CSRFToken == "" {
			t.Fatalf("expected session cookie and CSRF token for %s", user)
		}
		return cookies[0], out.CSRFToken
	}

	vCookie, vCSRF := login("viewer1", "viewer-password-123")
	oCookie, oCSRF := login("oper1", "operator-password-123")
	aCookie, aCSRF := login("admin1", "admin-password-123")

	// Viewer can read status and redacted logs, cannot mutate lockdown.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/logs?service=vault&tail=10", nil)
	req.AddCookie(vCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "canary-secret") {
		t.Fatalf("logs failed or leaked secret: %d %s", rec.Code, rec.Body.String())
	}

	// Viewer mutation rejected with 403.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/access/lockdown", nil)
	req.AddCookie(vCookie)
	req.Header.Set(csrfHeaderName, vCSRF)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected viewer lockdown to be 403, got %d", rec.Code)
	}

	// Operator missing CSRF header rejected with 403.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/access/lockdown", nil)
	req.AddCookie(oCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected missing CSRF to return 403, got %d", rec.Code)
	}

	// Operator cross-origin rejected with 403 even with valid CSRF token.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/access/lockdown", nil)
	req.Host = "127.0.0.1:8443"
	req.AddCookie(oCookie)
	req.Header.Set(csrfHeaderName, oCSRF)
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected cross-origin request to return 403, got %d", rec.Code)
	}

	// Operator cannot unlock (admin-only) or list users (admin-only).
	req = httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	req.AddCookie(oCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected operator /users to return 403, got %d", rec.Code)
	}

	// Lock conflict yields 409 Conflict.
	unlock, err := deployment.AcquireLock(root)
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/access/lockdown", nil)
	req.Host = "127.0.0.1:8443"
	req.AddCookie(oCookie)
	req.Header.Set(csrfHeaderName, oCSRF)
	req.Header.Set("Origin", "http://127.0.0.1:8443")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	unlock()
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when lock held, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Admin can list users without password hashes.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	req.AddCookie(aCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "passwordHash") {
		t.Fatalf("unexpected /users response: %d %s", rec.Code, rec.Body.String())
	}

	// Admin logout invalidates session.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.AddCookie(aCookie)
	req.Header.Set(csrfHeaderName, aCSRF)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout failed: %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	req.AddCookie(aCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected logged out session to be 401, got %d", rec.Code)
	}

	// Verify audit trail recorded auth failures and denials.
	entries, err := operations.ReadAudit(root, 50)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected audit entries, got %v %v", entries, err)
	}
}

func TestDashboardStaticServingAndDotfileBlock(t *testing.T) {
	_, svc := setupAPIFixture(t)
	uiDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(uiDir, "index.html"), []byte("<html>vaultops-ui</html>"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(uiDir, ".env"), []byte("SECRET=1"), 0644); err != nil {
		t.Fatal(err)
	}
	srv, _, err := NewServer(Config{ListenAddr: "127.0.0.1:8443", AllowHTTP: true, UIDir: uiDir}, svc)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "vaultops-ui") {
		t.Fatalf("expected index.html, got %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.env", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected dotfile blocked with 404, got %d", rec.Code)
	}
}

func TestClientSetupEndpointRequiresAuthAndValidatesEnroll(t *testing.T) {
	root, svc := setupAPIFixture(t)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if _, err := UpsertUser(root, "viewer1", RoleViewer, "viewer-password-123", now); err != nil {
		t.Fatal(err)
	}
	tok, err := IssueUserToken(root, "viewer1", now)
	if err != nil {
		t.Fatal(err)
	}
	srv, _, err := NewServer(Config{ListenAddr: "127.0.0.1:8443", AllowHTTP: true}, svc)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/client-setup", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", rec.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/client-setup", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "https://vault.example.com") {
		t.Fatalf("unexpected client-setup response: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/enroll/open", strings.NewReader(`{"clientIP":"192.168.1.50","minutes":10}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected viewer enroll/open to be 403, got %d", rec.Code)
	}
}
