package management

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"vaultops.local/foundation/internal/access"
	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/inventory"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/observability"
	"vaultops.local/foundation/internal/operations"
	"vaultops.local/foundation/internal/recovery"
	"vaultops.local/foundation/internal/transport"
)

// StatusReport summarizes observed single-host or multi-host deployment health.
type StatusReport struct {
	Deployment             string                          `json:"deployment"`
	Mode                   string                          `json:"mode"`
	Phase                  string                          `json:"phase"`
	DatabaseEngine         string                          `json:"databaseEngine"`
	Healthy                bool                            `json:"healthy"`
	Services               map[string]compose.ServiceState `json:"services,omitempty"`
	Policy                 string                          `json:"policy,omitempty"`
	Remote                 *access.Record                  `json:"remote,omitempty"`
	LANListener            string                          `json:"lanListener,omitempty"`
	HTTPS                  string                          `json:"https,omitempty"`
	DNS                    string                          `json:"dns,omitempty"`
	Storage                string                          `json:"storage,omitempty"`
	LocalCA                string                          `json:"localCA,omitempty"`
	LocalCAStatus          *observability.CertStatus       `json:"localCAStatus,omitempty"`
	DiskFreeMiB            *uint64                         `json:"diskFreeMiB,omitempty"`
	Backup                 string                          `json:"backup,omitempty"`
	EndToEndRestore        string                          `json:"endToEndRestore,omitempty"`
	MeasuredRPO            *int64                          `json:"measuredRPOSeconds,omitempty"`
	LastRestoreRTO         *int64                          `json:"lastRestoreDurationMS,omitempty"`
	CurrentOperation       *operations.Operation           `json:"currentOperation,omitempty"`
	Placement              *inventory.PlacementPlan        `json:"placement,omitempty"`
	Nodes                  map[string]transport.NodeHealth `json:"nodes,omitempty"`
	AggregateMemoryClaimed bool                            `json:"aggregateMemoryClaimed"`
	HardwareHA             string                          `json:"hardwareHA"`
	Issues                 []string                        `json:"issues,omitempty"`
}

// Status observes deployment health, services, network isolation, TLS, backups, and operations.
func (s *Service) Status(ctx context.Context, diagnose bool) (StatusReport, error) {
	if rep, ok, err := s.observeMultihost(ctx); ok {
		if err != nil {
			return StatusReport{}, err
		}
		s.enrichHealthExtras(&rep, diagnose)
		return rep, nil
	}
	record, err := deployment.Read(s.Root)
	if err != nil {
		return StatusReport{}, fmt.Errorf("deployment state unavailable: %w", err)
	}
	policy, err := networkpolicy.New(record.Policy)
	if err != nil {
		return StatusReport{}, fmt.Errorf("deployment policy invalid: %w", err)
	}
	policyState := "verified"
	if err := networkpolicy.Verify(ctx, policy, deployment.PolicyDir(s.Root), s.Deps.NFT); err != nil {
		policyState = "unsafe or unknown"
	}
	observed, err := s.Deps.Observe(ctx, s.Root, record.Policy.LANAddress, s.hostname(record.Name), s.Deps.ComposeRun)
	if err != nil {
		return StatusReport{}, fmt.Errorf("service observation unavailable: %w; policy: %s", err, policyState)
	}
	detail, backupErr := s.observeBackupDetail()
	backup := detail.SnapshotStatus
	if backupErr != nil {
		backup = "unknown"
	}
	remoteRec, remoteHealthy := ObserveRemoteState(ctx, s.Root, policy, observed, s.Deps.NFT)
	dbEngine := record.DatabaseEngine
	if dbEngine == "" {
		dbEngine = "sqlite"
	}
	dbHealthy := dbEngine != "postgres" || ServiceRunning(observed.Services, compose.DBService)
	backupOK := backupErr == nil && (backup == recovery.StatusVerifiedSnapshot || backup == recovery.StatusVerifiedLocalRemote)
	restoreOK := detail.EndToEndRestore != "failed"
	healthy := record.Phase == "applied" && policyState == "verified" && observed.Listener == "verified" &&
		observed.HTTPS == "verified" && observed.DNS == "verified" && observed.Data == "present" &&
		observed.CA == "present" && backupOK && restoreOK && dbHealthy && remoteHealthy &&
		ServiceRunning(observed.Services, compose.VaultService) && ServiceRunning(observed.Services, compose.ProxyService)

	rep := StatusReport{
		Deployment: record.Name, Mode: "single-host-compose", Phase: record.Phase, DatabaseEngine: dbEngine,
		Healthy: healthy, Services: observed.Services, Policy: policyState, Remote: remoteRec,
		LANListener: observed.Listener, HTTPS: observed.HTTPS, DNS: observed.DNS, Storage: observed.Data,
		LocalCA: observed.CA, Backup: backup, EndToEndRestore: detail.EndToEndRestore,
		AggregateMemoryClaimed: false, HardwareHA: "unsupported",
	}
	if detail.RestoreVerifiedAt != nil {
		rpo, rto := detail.MeasuredRPOSeconds, detail.LastRestoreDurationMS
		rep.MeasuredRPO = &rpo
		rep.LastRestoreRTO = &rto
	}
	if op, err := operations.ReadCurrent(s.Root); err == nil {
		rep.CurrentOperation = &op
	}
	s.enrichHealthExtras(&rep, diagnose)
	return rep, nil
}

// Repair performs bounded service remediation when a single-host deployment is degraded.
func (s *Service) Repair(ctx context.Context, actor string) (string, error) {
	record, err := deployment.Read(s.Root)
	if err != nil {
		return "", fmt.Errorf("repair refused: %w", err)
	}
	policy, err := networkpolicy.New(record.Policy)
	if err != nil {
		return "", fmt.Errorf("repair refused: %w", err)
	}
	if err := networkpolicy.Verify(ctx, policy, deployment.PolicyDir(s.Root), s.Deps.NFT); err != nil || record.Phase != "applied" {
		return "", errors.New("repair refused: policy or deployment is unverified")
	}
	unlock, err := deployment.AcquireLock(s.Root)
	if err != nil {
		return "", err
	}
	defer unlock()
	observed, err := s.Deps.Observe(ctx, s.Root, record.Policy.LANAddress, s.hostname(record.Name), s.Deps.ComposeRun)
	if err != nil {
		return "", fmt.Errorf("repair failed: %w", err)
	}
	candidates := []string{compose.VaultService, compose.ProxyService}
	if record.Policy.HasRemote {
		candidates = append(candidates, compose.OriginService)
	}
	if record.DatabaseEngine == "postgres" {
		candidates = append([]string{compose.DBService}, candidates...)
	}
	for _, name := range candidates {
		service, ok := observed.Services[name]
		if ok && (service.Health == "unhealthy" || service.State == "exited") {
			if err := s.Deps.Remediate(ctx, s.Root, name, s.Deps.ComposeRun); err != nil {
				s.appendActorAudit(actor, name, "doctor-repair", "failed", "degraded", err.Error())
				return "", fmt.Errorf("repair failed: %w", err)
			}
			s.appendActorAudit(actor, name, "doctor-repair", "succeeded", "repair-attempted", name)
			return "repair attempted for " + name + "; verify health again", nil
		}
	}
	if observed.CA == "present" && observed.HTTPS == "failed" &&
		ServiceRunning(observed.Services, compose.VaultService) && ServiceRunning(observed.Services, compose.ProxyService) {
		if err := s.Deps.Remediate(ctx, s.Root, compose.ProxyService, s.Deps.ComposeRun); err != nil {
			s.appendActorAudit(actor, compose.ProxyService, "doctor-repair", "failed", "degraded", err.Error())
			return "", fmt.Errorf("repair failed: %w", err)
		}
		s.appendActorAudit(actor, compose.ProxyService, "doctor-repair", "succeeded", "repair-attempted", compose.ProxyService)
		return "repair attempted for proxy; verify health again", nil
	}
	return "", errors.New("repair skipped: no bounded service remedy is supported for these observations")
}

func (s *Service) observeMultihost(ctx context.Context) (StatusReport, bool, error) {
	raw, err := os.ReadFile(filepath.Join(deployment.StateDir(s.Root), "multihost-applied.json"))
	if err != nil {
		return StatusReport{}, false, nil
	}
	var plan inventory.PlacementPlan
	if json.Unmarshal(raw, &plan) != nil {
		return StatusReport{}, false, nil
	}
	c, err := s.readConfig()
	if err != nil || !c.IsMultihost() {
		return StatusReport{}, false, nil
	}
	nodes := map[string]transport.NodeHealth{}
	for _, n := range c.Inventory.Nodes {
		if n.Local {
			if h, herr := transport.ObserveNodeLocally(ctx, n.ID, c.Metadata.Name, s.Root); herr == nil {
				nodes[n.ID] = h
			}
			continue
		}
		client, cerr := buildNodeClient(n, s.Deps.Runner)
		if cerr != nil {
			continue
		}
		if h, herr := client.Observe(ctx, c.Metadata.Name, s.Root); herr == nil {
			nodes[n.ID] = h
		} else {
			nodes[n.ID] = transport.NodeHealth{NodeID: n.ID, Healthy: false, Detail: herr.Error()}
		}
	}
	healthy := len(nodes) > 0
	for _, h := range nodes {
		if !h.Healthy {
			healthy = false
		}
	}
	detail, backupErr := s.observeBackupDetail()
	backup := detail.SnapshotStatus
	if backupErr != nil {
		backup = "unknown"
	}
	dbEngine := c.Database.Engine
	if dbEngine == "" {
		dbEngine = "sqlite"
	}
	rep := StatusReport{
		Deployment: c.Metadata.Name, Mode: "multihost-compose", Phase: "applied", DatabaseEngine: dbEngine,
		Healthy: healthy, Backup: backup, EndToEndRestore: detail.EndToEndRestore,
		Placement: &plan, Nodes: nodes, AggregateMemoryClaimed: false, HardwareHA: "unsupported",
	}
	if op, err := operations.ReadCurrent(s.Root); err == nil {
		rep.CurrentOperation = &op
	}
	return rep, true, nil
}

func (s *Service) enrichHealthExtras(rep *StatusReport, diagnose bool) {
	if free, err := observability.CheckDiskSpace(s.Root, 0); err == nil {
		rep.DiskFreeMiB = &free
		if diagnose && free < 512 {
			rep.Issues = append(rep.Issues, fmt.Sprintf("low free disk space: %d MiB", free))
		}
	}
	ca, caErr := observability.CheckLocalCA(s.Root, 14*24*time.Hour, s.Deps.Now())
	rep.LocalCAStatus = &ca
	if diagnose {
		if caErr != nil && ca.State != "missing" {
			rep.Issues = append(rep.Issues, caErr.Error())
		}
		if !rep.Healthy && len(rep.Issues) == 0 {
			rep.Issues = append(rep.Issues, "one or more deployment health checks are degraded")
		}
	}
}

func (s *Service) observeBackupDetail() (recovery.BackupStatusDetail, error) {
	if s.Deps.BackupDetail != nil {
		return s.Deps.BackupDetail(s.Root)
	}
	status, err := s.Deps.BackupObserve(s.Root)
	return recovery.BackupStatusDetail{SnapshotStatus: status, EndToEndRestore: "unverified"}, err
}

// ObserveRemoteState checks remote origin fence, connector, and access record consistency.
func ObserveRemoteState(ctx context.Context, root string, policy networkpolicy.Policy, observed compose.Observation, nft networkpolicy.Executor) (*access.Record, bool) {
	if !policy.Spec.HasRemote {
		return nil, true
	}
	rec, err := access.Read(root)
	if err != nil {
		def := access.DefaultRecord("", "")
		def.State = access.StateDegraded
		def.OriginFence = access.FenceUnknown
		return &def, false
	}
	marker := "vaultops:" + policy.Spec.Name + ":remote:v1"
	tSvc, hasTunnel := observed.Services[compose.TunnelService]
	tunnelUp := hasTunnel && tSvc.State == "running"
	originUp := ServiceRunning(observed.Services, compose.OriginService)
	switch rec.State {
	case access.StateEnabled:
		fenceErr := networkpolicy.VerifyScopedTable(ctx, policy.RemoteTable, marker, 14, nft)
		return &rec, fenceErr == nil && tunnelUp && originUp
	case access.StateDisabled, access.StateLockdown:
		fenceErr := networkpolicy.VerifyScopedTable(ctx, policy.RemoteTable, marker, 8, nft)
		return &rec, fenceErr == nil && !tunnelUp && originUp
	default:
		return &rec, false
	}
}

// ServiceRunning reports whether a Compose service is running and not unhealthy.
func ServiceRunning(services map[string]compose.ServiceState, name string) bool {
	service, ok := services[name]
	return ok && service.State == "running" && service.Health != "unhealthy"
}
