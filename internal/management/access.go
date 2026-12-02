package management

import (
	"context"
	"fmt"
	"path/filepath"

	"vaultops.local/foundation/internal/access"
	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/remote/cloudflare"
)

// AccessStatus reads durable remote access state for the deployment.
func (s *Service) AccessStatus(ctx context.Context) (access.Record, error) {
	mgr, err := s.buildAccessManager()
	if err != nil {
		return access.Record{}, err
	}
	rec, err := access.Read(s.Root)
	if err != nil {
		return access.DefaultRecord(mgr.ProviderName, mgr.Hostname), nil
	}
	return rec, nil
}

// AccessEnable opens the origin fence and starts the configured remote connector.
func (s *Service) AccessEnable(ctx context.Context, actor string) (access.Record, error) {
	return s.runAccessMutation(ctx, "access-enable", actor, func(mgr access.Manager) (access.Record, error) {
		return mgr.Enable(ctx)
	})
}

// AccessDisable closes the origin fence, cuts remote streams, and stops the connector.
func (s *Service) AccessDisable(ctx context.Context, actor string) (access.Record, error) {
	return s.runAccessMutation(ctx, "access-disable", actor, func(mgr access.Manager) (access.Record, error) {
		return mgr.Disable(ctx)
	})
}

// AccessLockdown engages durable emergency lockdown, blocking reconciliation.
func (s *Service) AccessLockdown(ctx context.Context, actor string) (access.Record, error) {
	return s.runAccessMutation(ctx, "access-lockdown", actor, func(mgr access.Manager) (access.Record, error) {
		return mgr.Lockdown(ctx)
	})
}

// AccessUnlock clears emergency lockdown to disabled after confirmation validation.
func (s *Service) AccessUnlock(ctx context.Context, confirm, actor string) (access.Record, error) {
	return s.runAccessMutation(ctx, "access-unlock", actor, func(mgr access.Manager) (access.Record, error) {
		return mgr.Unlock(ctx, confirm)
	})
}

// AccessReconcileBoot reconciles the origin fence and connector on startup.
func (s *Service) AccessReconcileBoot(ctx context.Context, actor string) (access.Record, error) {
	return s.runAccessMutation(ctx, "access-reconcile", actor, func(mgr access.Manager) (access.Record, error) {
		return mgr.ReconcileBoot(ctx)
	})
}

func (s *Service) runAccessMutation(ctx context.Context, action, actor string, fn func(access.Manager) (access.Record, error)) (access.Record, error) {
	unlock, err := deployment.AcquireLock(s.Root)
	if err != nil {
		return access.Record{}, err
	}
	defer unlock()
	mgr, err := s.buildAccessManager()
	if err != nil {
		return access.Record{}, err
	}
	rec, err := fn(mgr)
	if err != nil {
		s.appendActorAudit(actor, rec.OperationID, action, "failed", rec.State, err.Error())
		return rec, err
	}
	s.appendActorAudit(actor, rec.OperationID, action, "succeeded", rec.State, "")
	return rec, nil
}

func (s *Service) buildAccessManager() (access.Manager, error) {
	rec, err := deployment.Read(s.Root)
	if err != nil {
		return access.Manager{}, err
	}
	policy, err := networkpolicy.New(rec.Policy)
	if err != nil {
		return access.Manager{}, err
	}
	cfg, err := s.readConfig()
	if err != nil {
		return access.Manager{}, err
	}
	provider := s.Deps.RemoteProvider
	if provider == nil && cfg.Networking.Remote.Provider == "cloudflare" {
		provider = cloudflare.NewAdapter(cloudflare.Options{
			Hostname:       cfg.Networking.Remote.Hostname,
			TunnelID:       cfg.Networking.Remote.TunnelID,
			AccountID:      cfg.Networking.Remote.AccountID,
			ZoneID:         cfg.Networking.Remote.ZoneID,
			APITokenFile:   cfg.Networking.Remote.APITokenFile,
			ExternalVerify: cfg.Networking.Remote.ExternalVerify,
		})
	}
	checkLocal := s.Deps.CheckLocal
	if checkLocal == nil {
		caPath := filepath.Join(s.Root, "caddy-data", "caddy", "pki", "authorities", "local", "root.crt")
		host := cfg.EffectiveHostname()
		addr := policy.Spec.LANAddress
		checkLocal = func(ctx context.Context) error {
			return compose.ProbeHTTPS(ctx, addr, host, caPath)
		}
	}
	return access.Manager{
		Root:          s.Root,
		ConfigEnabled: cfg.Networking.Remote.Enabled && policy.Spec.HasRemote,
		ProviderName:  cfg.Networking.Remote.Provider,
		Hostname:      cfg.EffectiveHostname(),
		Fence:         nftFence{policy: policy, exec: s.Deps.NFT, run: s.Deps.ComposeRun},
		Connector:     composeConnector{root: s.Root, run: s.Deps.ComposeRun},
		Provider:      provider,
		CheckLocal:    checkLocal,
		Now:           s.Deps.Now,
	}, nil
}

type nftFence struct {
	policy networkpolicy.Policy
	exec   networkpolicy.Executor
	run    compose.Runner
}

func (f nftFence) OpenRemote(ctx context.Context) error {
	if !f.policy.Spec.HasRemote {
		return fmt.Errorf("remote network policy is not configured")
	}
	return networkpolicy.ApplyScopedTable(ctx, f.policy.RemoteRules(true), f.exec)
}

func (f nftFence) CloseRemote(ctx context.Context) error {
	if !f.policy.Spec.HasRemote {
		return nil
	}
	if err := networkpolicy.ApplyScopedTable(ctx, f.policy.RemoteRules(false), f.exec); err != nil {
		return err
	}
	if f.run != nil {
		_, _ = f.run(ctx, "conntrack", "-D", "-s", f.policy.TunnelRemote.String())
		_, _ = f.run(ctx, "conntrack", "-D", "-d", f.policy.ProxyOrigin.String())
	}
	return nil
}

func (f nftFence) VerifyRemoteClosed(ctx context.Context) error {
	if !f.policy.Spec.HasRemote {
		return nil
	}
	marker := "vaultops:" + f.policy.Spec.Name + ":remote:v1"
	return networkpolicy.VerifyScopedTable(ctx, f.policy.RemoteTable, marker, 8, f.exec)
}

func (f nftFence) VerifyRemoteOpen(ctx context.Context) error {
	if !f.policy.Spec.HasRemote {
		return fmt.Errorf("remote network policy is not configured")
	}
	marker := "vaultops:" + f.policy.Spec.Name + ":remote:v1"
	return networkpolicy.VerifyScopedTable(ctx, f.policy.RemoteTable, marker, 14, f.exec)
}

type composeConnector struct {
	root string
	run  compose.Runner
}

func (c composeConnector) Start(ctx context.Context) error {
	return compose.StartTunnel(ctx, c.root, c.run)
}
func (c composeConnector) Stop(ctx context.Context) error {
	return compose.StopTunnel(ctx, c.root, c.run)
}
func (c composeConnector) Running(ctx context.Context) (bool, error) {
	return compose.TunnelRunning(ctx, c.root, c.run)
}
