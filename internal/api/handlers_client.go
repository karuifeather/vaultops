package api

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"time"
)

var safeFilename = regexp.MustCompile(`[^a-zA-Z0-9._-]`)

type enrollOpenRequest struct {
	ClientIP string `json:"clientIP"`
	Minutes  int    `json:"minutes"`
}

func (s *Server) handleClientSetup(w http.ResponseWriter, _ *http.Request, _ principal) {
	writeJSON(w, http.StatusOK, s.svc.ClientSetup())
}

func (s *Server) handleClientSetupCA(w http.ResponseWriter, _ *http.Request, _ principal) {
	raw, _, err := s.svc.ReadLocalCACert()
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "local CA certificate unavailable")
		return
	}
	info := s.svc.ClientSetup()
	name := safeFilename.ReplaceAllString(info.Deployment, "-")
	if name == "" {
		name = "vaultops"
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-root-ca.crt"`, name))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) handleEnrollOpen(w http.ResponseWriter, r *http.Request, p principal) {
	var req enrollOpenRequest
	if !decodeStrictJSON(w, r, &req, false) {
		return
	}
	if req.Minutes == 0 {
		req.Minutes = 10
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	st, err := s.svc.EnrollOpen(ctx, req.ClientIP, req.Minutes, "api:"+p.Username)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleEnrollClose(w http.ResponseWriter, r *http.Request, p principal) {
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	st, err := s.svc.EnrollClose(ctx, "api:"+p.Username)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}
