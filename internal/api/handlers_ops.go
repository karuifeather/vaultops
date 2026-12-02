package api

import (
	"context"
	"net/http"
	"time"

	"vaultops.local/foundation/internal/management"
)

type unlockRequest struct {
	Confirm string `json:"confirm"`
}

type kitInspectRequest struct {
	KitPath string `json:"kitPath"`
}

type updatePlanRequest struct {
	CatalogPath string `json:"catalogPath,omitempty"`
	Unattended  bool   `json:"unattended,omitempty"`
}

type discoverRequest struct {
	Targets []string `json:"targets"`
	Port    int      `json:"port,omitempty"`
}

type tokenRequest struct {
	NodeID     string `json:"nodeID"`
	TTLMinutes int    `json:"ttlMinutes,omitempty"`
}

type drainRequest struct {
	NodeID string `json:"nodeID"`
}

func (s *Server) handleAccessStatus(w http.ResponseWriter, r *http.Request, _ principal) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	rec, err := s.svc.AccessStatus(ctx)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleAccessEnable(w http.ResponseWriter, r *http.Request, p principal) {
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	rec, err := s.svc.AccessEnable(ctx, "api:"+p.Username)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleAccessDisable(w http.ResponseWriter, r *http.Request, p principal) {
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	rec, err := s.svc.AccessDisable(ctx, "api:"+p.Username)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleAccessLockdown(w http.ResponseWriter, r *http.Request, p principal) {
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	rec, err := s.svc.AccessLockdown(ctx, "api:"+p.Username)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleAccessUnlock(w http.ResponseWriter, r *http.Request, p principal) {
	var req unlockRequest
	if !decodeStrictJSON(w, r, &req, false) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	rec, err := s.svc.AccessUnlock(ctx, req.Confirm, "api:"+p.Username)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleBackupStatus(w http.ResponseWriter, _ *http.Request, _ principal) {
	rep, err := s.svc.BackupStatus()
	if err != nil {
		writeJSON(w, http.StatusOK, rep)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleBackupRun(w http.ResponseWriter, r *http.Request, p principal) {
	var req management.BackupRequest
	if !decodeStrictJSON(w, r, &req, false) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Minute)
	defer cancel()
	res, err := s.svc.RunBackup(ctx, req, "api:"+p.Username)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRestoreVerify(w http.ResponseWriter, r *http.Request, p principal) {
	var req management.RestoreVerifyRequest
	if !decodeStrictJSON(w, r, &req, true) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()
	res, err := s.svc.RunRestoreVerify(ctx, req, "api:"+p.Username)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleKitInspect(w http.ResponseWriter, r *http.Request, _ principal) {
	var req kitInspectRequest
	if !decodeStrictJSON(w, r, &req, false) {
		return
	}
	summary, err := s.svc.InspectKit(req.KitPath)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleUpdatePlan(w http.ResponseWriter, r *http.Request, _ principal) {
	var req updatePlanRequest
	if !decodeStrictJSON(w, r, &req, true) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	plan, err := s.svc.UpdatePlan(ctx, req.CatalogPath, req.Unattended)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

func (s *Server) handleUpdateApply(w http.ResponseWriter, r *http.Request, p principal) {
	var req management.UpdateApplyRequest
	if !decodeStrictJSON(w, r, &req, false) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()
	res, err := s.svc.UpdateApply(ctx, req, "api:"+p.Username)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleNodesList(w http.ResponseWriter, _ *http.Request, _ principal) {
	st, err := s.svc.ListNodes()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleNodesDiscover(w http.ResponseWriter, r *http.Request, _ principal) {
	var req discoverRequest
	if !decodeStrictJSON(w, r, &req, false) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	results, err := s.svc.DiscoverNodes(ctx, req.Targets, req.Port)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

func (s *Server) handleNodesToken(w http.ResponseWriter, r *http.Request, p principal) {
	var req tokenRequest
	if !decodeStrictJSON(w, r, &req, false) {
		return
	}
	ttl := time.Duration(req.TTLMinutes) * time.Minute
	issued, err := s.svc.CreateToken(req.NodeID, ttl, "api:"+p.Username)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, issued)
}

func (s *Server) handleNodesDrain(w http.ResponseWriter, r *http.Request, p principal) {
	var req drainRequest
	if !decodeStrictJSON(w, r, &req, false) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	dp, err := s.svc.DrainNode(ctx, req.NodeID, "api:"+p.Username)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, dp)
}

func (s *Server) handlePlacementRecommend(w http.ResponseWriter, r *http.Request, _ principal) {
	catalog := r.URL.Query().Get("catalog")
	plan, err := s.svc.RecommendPlacement(catalog)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, plan)
}
