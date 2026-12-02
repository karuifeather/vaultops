package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"vaultops.local/foundation/internal/management"
)

// Config configures the optional management HTTP/TLS server.
type Config struct {
	ListenAddr string
	CertFile   string
	KeyFile    string
	UIDir      string
	AllowHTTP  bool
}

// Server exposes authenticated OpenAPI management routes and optional dashboard assets.
type Server struct {
	cfg      Config
	svc      *management.Service
	sessions *sessionManager
}

type principal struct {
	Username  string
	Role      string
	ViaCookie bool
	Session   *session
}

// ValidateListenPolicy enforces TLS on any non-loopback listen address.
func ValidateListenPolicy(cfg Config) (*tls.Config, error) {
	addr := cfg.ListenAddr
	if addr == "" {
		return nil, errors.New("listen address is required")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	hasTLS := cfg.CertFile != "" || cfg.KeyFile != ""
	if hasTLS && (cfg.CertFile == "" || cfg.KeyFile == "") {
		return nil, errors.New("both tls-cert and tls-key are required when TLS is enabled")
	}
	ip, parseErr := netip.ParseAddr(host)
	isLoopback := (parseErr == nil && ip.IsLoopback()) || strings.EqualFold(host, "localhost")
	if !hasTLS {
		if !isLoopback || !cfg.AllowHTTP {
			return nil, errors.New("TLS is required for non-loopback addresses (or pass --allow-insecure-loopback-http on 127.0.0.1)")
		}
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS keypair: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}, nil
}

// NewServer constructs a management API server backed by the shared Service.
func NewServer(cfg Config, svc *management.Service) (*Server, *tls.Config, error) {
	if svc == nil || svc.Root == "" {
		return nil, nil, errors.New("management service with deployment root is required")
	}
	tlsCfg, err := ValidateListenPolicy(cfg)
	if err != nil {
		return nil, nil, err
	}
	return &Server{
		cfg:      cfg,
		svc:      svc,
		sessions: newSessionManager(tlsCfg != nil, svc.Deps.Now),
	}, tlsCfg, nil
}

// Handler builds the HTTP router with security headers, RBAC, and optional SPA serving.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.require(RoleViewer, s.handleLogout))
	mux.HandleFunc("GET /api/v1/auth/session", s.require(RoleViewer, s.handleSession))

	mux.HandleFunc("GET /api/v1/status", s.require(RoleViewer, s.handleStatus))
	mux.HandleFunc("GET /api/v1/doctor", s.require(RoleViewer, s.handleDoctor))
	mux.HandleFunc("POST /api/v1/doctor", s.require(RoleOperator, s.handleDoctorRepair))
	mux.HandleFunc("GET /api/v1/operation", s.require(RoleViewer, s.handleOperation))

	mux.HandleFunc("GET /api/v1/access", s.require(RoleViewer, s.handleAccessStatus))
	mux.HandleFunc("POST /api/v1/access/enable", s.require(RoleOperator, s.handleAccessEnable))
	mux.HandleFunc("POST /api/v1/access/disable", s.require(RoleOperator, s.handleAccessDisable))
	mux.HandleFunc("POST /api/v1/access/lockdown", s.require(RoleOperator, s.handleAccessLockdown))
	mux.HandleFunc("POST /api/v1/access/unlock", s.require(RoleAdmin, s.handleAccessUnlock))

	mux.HandleFunc("GET /api/v1/backup/status", s.require(RoleViewer, s.handleBackupStatus))
	mux.HandleFunc("POST /api/v1/backup/run", s.require(RoleOperator, s.handleBackupRun))
	mux.HandleFunc("POST /api/v1/backup/restore-verify", s.require(RoleOperator, s.handleRestoreVerify))
	mux.HandleFunc("POST /api/v1/backup/kit-inspect", s.require(RoleViewer, s.handleKitInspect))

	mux.HandleFunc("POST /api/v1/updates/plan", s.require(RoleViewer, s.handleUpdatePlan))
	mux.HandleFunc("POST /api/v1/updates/apply", s.require(RoleOperator, s.handleUpdateApply))

	mux.HandleFunc("GET /api/v1/events", s.require(RoleViewer, s.handleEvents))
	mux.HandleFunc("GET /api/v1/audit", s.require(RoleViewer, s.handleAudit))
	mux.HandleFunc("GET /api/v1/logs", s.require(RoleViewer, s.handleLogs))

	mux.HandleFunc("GET /api/v1/nodes", s.require(RoleViewer, s.handleNodesList))
	mux.HandleFunc("POST /api/v1/nodes/discover", s.require(RoleOperator, s.handleNodesDiscover))
	mux.HandleFunc("POST /api/v1/nodes/token", s.require(RoleAdmin, s.handleNodesToken))
	mux.HandleFunc("POST /api/v1/nodes/drain", s.require(RoleOperator, s.handleNodesDrain))
	mux.HandleFunc("GET /api/v1/placement/recommend", s.require(RoleViewer, s.handlePlacementRecommend))
	mux.HandleFunc("GET /api/v1/users", s.require(RoleAdmin, s.handleUsersList))
	mux.HandleFunc("GET /api/v1/client-setup", s.require(RoleViewer, s.handleClientSetup))
	mux.HandleFunc("GET /api/v1/client-setup/ca.crt", s.require(RoleViewer, s.handleClientSetupCA))
	mux.HandleFunc("POST /api/v1/enroll/open", s.require(RoleOperator, s.handleEnrollOpen))
	mux.HandleFunc("POST /api/v1/enroll/close", s.require(RoleOperator, s.handleEnrollClose))

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeAPIError(w, http.StatusNotFound, "unknown API endpoint")
	})
	mux.HandleFunc("/", s.serveDashboard)
	return s.withSecurityHeaders(mux)
}

// ListenAndServe starts the API server until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context, tlsCfg *tls.Config) error {
	srv := &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           s.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	if tlsCfg != nil {
		err = srv.ServeTLS(ln, "", "")
	} else {
		err = srv.Serve(ln)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
