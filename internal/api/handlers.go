package api

import (
	"context"
	"net/http"
	"strconv"
	"time"
)

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type sessionResponse struct {
	Username  string    `json:"username"`
	Role      string    `json:"role"`
	CSRFToken string    `json:"csrfToken,omitempty"`
	ExpiresAt time.Time `json:"expiresAt,omitempty"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if !decodeStrictJSON(w, r, &req, false) {
		return
	}
	if req.Username == "" || req.Password == "" {
		writeAPIError(w, http.StatusBadRequest, "username and password are required")
		return
	}
	if s.sessions.isLocked(req.Username) {
		s.auditAuthEvent("api:"+req.Username, "api-login", "denied", "rate-limited")
		writeAPIError(w, http.StatusTooManyRequests, "too many failed login attempts; retry later")
		return
	}
	u, ok := AuthenticatePassword(s.svc.Root, req.Username, req.Password)
	if !ok {
		s.sessions.recordFailure(req.Username)
		s.auditAuthEvent("api:"+req.Username, "api-login", "failed", "invalid-credentials")
		writeAPIError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	s.sessions.clearFailures(req.Username)
	sess, err := s.sessions.create(u.Username, u.Role)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	s.sessions.setCookie(w, sess)
	s.auditAuthEvent("api:"+u.Username, "api-login", "succeeded", u.Role)
	writeJSON(w, http.StatusOK, sessionResponse{
		Username:  sess.Username,
		Role:      sess.Role,
		CSRFToken: sess.CSRFToken,
		ExpiresAt: sess.ExpiresAt,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, p principal) {
	if p.Session != nil {
		s.sessions.delete(p.Session.ID)
	}
	s.sessions.clearCookie(w)
	s.auditAuthEvent("api:"+p.Username, "api-logout", "succeeded", "")
	writeJSON(w, http.StatusOK, map[string]bool{"loggedOut": true})
}

func (s *Server) handleSession(w http.ResponseWriter, _ *http.Request, p principal) {
	resp := sessionResponse{Username: p.Username, Role: p.Role}
	if p.Session != nil {
		resp.CSRFToken = p.Session.CSRFToken
		resp.ExpiresAt = p.Session.ExpiresAt
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request, _ principal) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	rep, err := s.svc.Status(ctx, false)
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request, _ principal) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	rep, err := s.svc.Status(ctx, true)
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleDoctorRepair(w http.ResponseWriter, r *http.Request, p principal) {
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	msg, err := s.svc.Repair(ctx, "api:"+p.Username)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": msg})
}

func (s *Server) handleOperation(w http.ResponseWriter, _ *http.Request, _ principal) {
	op, err := s.svc.Operation()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if op == nil {
		writeJSON(w, http.StatusOK, map[string]any{"operation": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"operation": op})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request, _ principal) {
	limit := parseLimit(r, 50)
	events, err := s.svc.Events(limit)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, _ principal) {
	limit := parseLimit(r, 50)
	entries, err := s.svc.Audit(limit)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request, _ principal) {
	service := r.URL.Query().Get("service")
	tail := parseLimit(r, 200)
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	lines, err := s.svc.ServiceLogs(ctx, service, tail)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"service": service, "lines": lines})
}

func (s *Server) handleUsersList(w http.ResponseWriter, _ *http.Request, _ principal) {
	users, err := ListUsers(s.svc.Root)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func parseLimit(r *http.Request, def int) int {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		raw = r.URL.Query().Get("tail")
	}
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return def
	}
	return n
}
