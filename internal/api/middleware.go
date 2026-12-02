package api

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vaultops.local/foundation/internal/management"
	"vaultops.local/foundation/internal/observability"
	"vaultops.local/foundation/internal/operations"
)

const maxRequestBodyBytes = 1 << 20

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) require(minRole string, fn func(http.ResponseWriter, *http.Request, principal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.authenticate(r)
		if !ok {
			s.auditAuthEvent("anonymous", r.Method+" "+r.URL.Path, "denied", "unauthenticated")
			writeAPIError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if p.ViaCookie && isMutatingMethod(r.Method) && !verifyCSRFAndOrigin(r, p.Session) {
			s.auditAuthEvent("api:"+p.Username, r.Method+" "+r.URL.Path, "denied", "csrf-or-origin-rejected")
			writeAPIError(w, http.StatusForbidden, "CSRF or origin check failed")
			return
		}
		if !RoleAllows(p.Role, minRole) {
			s.auditAuthEvent("api:"+p.Username, r.Method+" "+r.URL.Path, "denied", "insufficient-role")
			writeAPIError(w, http.StatusForbidden, "insufficient role permissions")
			return
		}
		fn(w, r, p)
	}
}

func (s *Server) authenticate(r *http.Request) (principal, bool) {
	if authz := r.Header.Get("Authorization"); strings.HasPrefix(authz, "Bearer ") {
		tok := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		if u, ok := AuthenticateToken(s.svc.Root, tok); ok {
			return principal{Username: u.Username, Role: u.Role}, true
		}
		return principal{}, false
	}
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return principal{}, false
	}
	sess, ok := s.sessions.get(cookie.Value)
	if !ok {
		return principal{}, false
	}
	return principal{Username: sess.Username, Role: sess.Role, ViaCookie: true, Session: sess}, true
}

func (s *Server) auditAuthEvent(actor, action, result, detail string) {
	_ = operations.AppendAudit(s.svc.Root, operations.AuditEntry{
		Timestamp: s.now(),
		Actor:     actor,
		Action:    action,
		Result:    result,
		Detail:    detail,
	})
}

func (s *Server) now() time.Time {
	if s.svc != nil && s.svc.Deps.Now != nil {
		return s.svc.Deps.Now()
	}
	return time.Now().UTC()
}

func (s *Server) serveDashboard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.cfg.UIDir == "" {
		writeAPIError(w, http.StatusNotFound, "dashboard assets not configured; API is available under /api/v1/")
		return
	}
	clean := filepath.Clean("/" + r.URL.Path)
	for _, seg := range strings.Split(clean, "/") {
		if strings.HasPrefix(seg, ".") && seg != "" {
			writeAPIError(w, http.StatusNotFound, "not found")
			return
		}
	}
	target := filepath.Join(s.cfg.UIDir, strings.TrimPrefix(clean, "/"))
	if info, err := os.Stat(target); err == nil && !info.IsDir() {
		http.ServeFile(w, r, target)
		return
	}
	index := filepath.Join(s.cfg.UIDir, "index.html")
	if _, err := os.Stat(index); err != nil {
		writeAPIError(w, http.StatusNotFound, "dashboard bundle not built")
		return
	}
	http.ServeFile(w, r, index)
}

func isMutatingMethod(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any, allowEmpty bool) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "request body too large or unreadable")
		return false
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		if allowEmpty {
			return true
		}
		writeAPIError(w, http.StatusBadRequest, "JSON request body is required")
		return false
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON request body")
		return false
	}
	if dec.More() {
		writeAPIError(w, http.StatusBadRequest, "unexpected trailing JSON data")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": observability.RedactSingleLine(msg)})
}

func writeServiceError(w http.ResponseWriter, err error) {
	if management.IsConflict(err) {
		writeAPIError(w, http.StatusConflict, err.Error())
		return
	}
	writeAPIError(w, http.StatusBadRequest, err.Error())
}
