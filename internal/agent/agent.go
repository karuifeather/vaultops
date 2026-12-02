// Package agent implements an optional, narrowly scoped mTLS node agent
// for bounded VaultOps multi-host inspection, bundle apply, and removal.
package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"vaultops.local/foundation/internal/inventory"
	"vaultops.local/foundation/internal/transport"
)

type Backend interface {
	Inspect(ctx context.Context) (inventory.HostFacts, error)
	ApplyBundle(ctx context.Context, bundle transport.NodeBundle) error
	Observe(ctx context.Context, deploymentName, root string) (transport.NodeHealth, error)
	RemoveOwned(ctx context.Context, deploymentName, root string) error
}

type ServerConfig struct {
	NodeID          string
	ListenAddr      string
	CAFile          string
	CertFile        string
	KeyFile         string
	AllowedClientCN string
	RevokedSerials  map[string]bool
	Backend         Backend
}

type Server struct {
	cfg ServerConfig
	mu  sync.RWMutex
}

func NewServer(cfg ServerConfig) (*Server, *tls.Config, error) {
	if cfg.NodeID == "" || cfg.Backend == nil {
		return nil, nil, errors.New("agent requires nodeID and backend")
	}
	if cfg.AllowedClientCN == "" {
		cfg.AllowedClientCN = "vaultops-coordinator"
	}
	caPEM, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, nil, errors.New("invalid agent CA certificate")
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, nil, err
	}
	s := &Server{cfg: cfg}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		Certificates: []tls.Certificate{cert},
	}
	return s, tlsCfg, nil
}

func (s *Server) RevokeSerial(serialHex string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.RevokedSerials == nil {
		s.cfg.RevokedSerials = map[string]bool{}
	}
	s.cfg.RevokedSerials[serialHex] = true
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/inspect", s.authz(s.handleInspect))
	mux.HandleFunc("/v1/health", s.authz(s.handleHealth))
	mux.HandleFunc("/v1/apply-bundle", s.authz(s.handleApplyBundle))
	mux.HandleFunc("/v1/remove", s.authz(s.handleRemove))
	return mux
}

func (s *Server) authz(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		leaf := r.TLS.PeerCertificates[0]
		if leaf.Subject.CommonName != s.cfg.AllowedClientCN {
			http.Error(w, "unauthorized client identity", http.StatusForbidden)
			return
		}
		serialHex := fmt.Sprintf("%x", leaf.SerialNumber)
		s.mu.RLock()
		revoked := s.cfg.RevokedSerials[serialHex]
		s.mu.RUnlock()
		if revoked {
			http.Error(w, "client certificate revoked", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (s *Server) handleInspect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	facts, err := s.cfg.Backend.Inspect(r.Context())
	if err != nil {
		http.Error(w, "inspection failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, facts)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := r.URL.Query().Get("name")
	root := r.URL.Query().Get("root")
	if name == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		http.Error(w, "valid name and canonical root required", http.StatusBadRequest)
		return
	}
	h, err := s.cfg.Backend.Observe(r.Context(), name, root)
	if err != nil {
		http.Error(w, "health check failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, h)
}

func (s *Server) handleApplyBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var bundle transport.NodeBundle
	if err := decodeStrictJSON(w, r, &bundle); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if bundle.NodeID != s.cfg.NodeID {
		http.Error(w, "bundle nodeID does not match this agent", http.StatusForbidden)
		return
	}
	if err := bundle.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.cfg.Backend.ApplyBundle(r.Context(), bundle); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]string{"status": "applied"})
}

func (s *Server) handleRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		DeploymentName string `json:"deploymentName"`
		Root           string `json:"root"`
	}
	if err := decodeStrictJSON(w, r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.DeploymentName == "" || !filepath.IsAbs(req.Root) || filepath.Clean(req.Root) != req.Root {
		http.Error(w, "valid deploymentName and canonical root required", http.StatusBadRequest)
		return
	}
	if err := s.cfg.Backend.RemoveOwned(r.Context(), req.DeploymentName, req.Root); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]string{"status": "removed"})
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errors.New("invalid JSON request body")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data in JSON body")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func ListenAndServeTLS(ctx context.Context, srv *Server, tlsCfg *tls.Config) error {
	httpSrv := &http.Server{
		Addr:              srv.cfg.ListenAddr,
		Handler:           srv.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()
	err := httpSrv.ListenAndServeTLS("", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
