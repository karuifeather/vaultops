package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"time"

	"vaultops.local/foundation/internal/access"
	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/recovery"
)

type obsDeps struct {
	nft          networkpolicy.Executor
	observe      func(context.Context, string, netip.Addr, string, compose.Runner) (compose.Observation, error)
	run          compose.Runner
	remediate    func(context.Context, string, string, compose.Runner) error
	backup       func(string) (string, error)
	backupDetail func(string) (recovery.BackupStatusDetail, error)
}

type statusReport struct {
	Deployment      string                          `json:"deployment"`
	Phase           string                          `json:"phase"`
	DatabaseEngine  string                          `json:"databaseEngine"`
	Healthy         bool                            `json:"healthy"`
	Services        map[string]compose.ServiceState `json:"services"`
	Policy          string                          `json:"policy"`
	Remote          *access.Record                  `json:"remote,omitempty"`
	LANListener     string                          `json:"lanListener"`
	HTTPS           string                          `json:"https"`
	DNS             string                          `json:"dns"`
	Storage         string                          `json:"storage"`
	LocalCA         string                          `json:"localCA"`
	Backup          string                          `json:"backup"`
	EndToEndRestore string                          `json:"endToEndRestore"`
	MeasuredRPO     *int64                          `json:"measuredRPOSeconds,omitempty"`
	LastRestoreRTO  *int64                          `json:"lastRestoreDurationMS,omitempty"`
	HardwareHA      string                          `json:"hardwareHA"`
}

var statusHelp = cmdHelp{
	summary: "Show current deployment, service, network, TLS, and backup status",
	usage:   "usage: vaultops status --root DIR [--json]",
	example: "vaultops status --root /srv/vaultops/home",
}

var doctorHelp = cmdHelp{
	summary: "Verify deployment health and safety (exits 1 if degraded; optional bounded --repair)",
	usage:   "usage: vaultops doctor --root DIR [--repair] [--json]",
	example: "vaultops doctor --root /srv/vaultops/home",
}

func realObsDeps() obsDeps {
	return obsDeps{
		nft:          nftCommand,
		observe:      compose.Observe,
		run:          compose.CommandOutput,
		remediate:    compose.Remediate,
		backup:       recovery.Observe,
		backupDetail: recovery.ObserveDetail,
	}
}

func runStatusStreams(args []string, s streams) int {
	return runObservationStreams(args, s, false, realObsDeps())
}
func runDoctorStreams(args []string, s streams) int {
	return runObservationStreams(args, s, true, realObsDeps())
}

func runObservationWith(args []string, out io.Writer, diagnose bool, deps obsDeps) int {
	return runObservationStreams(args, bothStreams(out), diagnose, deps)
}

func runObservationStreams(args []string, s streams, diagnose bool, deps obsDeps) int {
	command, meta := "status", statusHelp
	if diagnose {
		command, meta = "doctor", doctorHelp
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	root := flags.String("root", "", "deployment root")
	jsonOut := flags.Bool("json", false, "output structured JSON")
	repair := false
	if diagnose {
		flags.BoolVar(&repair, "repair", false, "restart one unhealthy owned service within cooldown")
	}
	if done, code := parseFlags(flags, args, meta, map[string]bool{"root": true}, s); done {
		return code
	}
	if *root == "" {
		return writeUsageError(s.err, command, "missing required flag(s): --root", meta.usage)
	}
	if !repair {
		mctx, mcancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer mcancel()
		if handled, code := tryMultihostObservation(mctx, *root, diagnose, *jsonOut, s); handled {
			return code
		}
	}
	record, err := deployment.Read(*root)
	if err != nil {
		return write(s.err, fmt.Sprintf("deployment state unavailable: %s", err), 1)
	}
	policy, err := networkpolicy.New(record.Policy)
	if err != nil {
		return write(s.err, fmt.Sprintf("deployment policy invalid: %s", err), 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	policyState := "verified"
	if err := networkpolicy.Verify(ctx, policy, deployment.PolicyDir(*root), deps.nft); err != nil {
		policyState = "unsafe or unknown"
	}
	hostname := enrollmentHostname(*root, record.Name)
	observed, err := deps.observe(ctx, *root, record.Policy.LANAddress, hostname, deps.run)
	if err != nil {
		return write(s.err, fmt.Sprintf("service observation unavailable: %s; policy: %s", err, policyState), 1)
	}
	detail, backupErr := observeBackupDetail(*root, deps)
	backup := detail.SnapshotStatus
	if backupErr != nil {
		backup = "unknown"
	}
	remoteRec, remoteHealthy := observeRemoteState(ctx, *root, policy, observed, deps.nft)
	dbEngine := record.DatabaseEngine
	if dbEngine == "" {
		dbEngine = "sqlite"
	}
	dbHealthy := dbEngine != "postgres" || running(observed.Services, compose.DBService)
	backupOK := backupErr == nil && (backup == recovery.StatusVerifiedSnapshot || backup == recovery.StatusVerifiedLocalRemote)
	restoreOK := detail.EndToEndRestore != "failed"
	healthy := record.Phase == "applied" && policyState == "verified" && observed.Listener == "verified" &&
		observed.HTTPS == "verified" && observed.DNS == "verified" && observed.Data == "present" &&
		observed.CA == "present" && backupOK && restoreOK && dbHealthy && remoteHealthy &&
		running(observed.Services, compose.VaultService) && running(observed.Services, compose.ProxyService)

	if *jsonOut && !repair {
		if code := writeStatusJSON(s.out, record, dbEngine, remoteRec, observed, policyState, detail, healthy); code != 0 {
			return code
		}
		if diagnose && !healthy {
			return 1
		}
		return 0
	}
	if code := writeStatusText(s.out, record, dbEngine, remoteRec, observed, policyState, detail); code != 0 {
		return code
	}
	if repair {
		return attemptRepair(ctx, *root, record, policyState, observed, deps, s)
	}
	if diagnose && !healthy {
		return 1
	}
	return 0
}

func observeRemoteState(ctx context.Context, root string, policy networkpolicy.Policy, observed compose.Observation, nft networkpolicy.Executor) (*access.Record, bool) {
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
	originUp := running(observed.Services, compose.OriginService)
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

func observeBackupDetail(root string, deps obsDeps) (recovery.BackupStatusDetail, error) {
	if deps.backupDetail != nil {
		return deps.backupDetail(root)
	}
	status, err := deps.backup(root)
	return recovery.BackupStatusDetail{SnapshotStatus: status, EndToEndRestore: "unverified"}, err
}

func writeStatusJSON(out io.Writer, record deployment.Record, dbEngine string, remote *access.Record, observed compose.Observation, policyState string, detail recovery.BackupStatusDetail, healthy bool) int {
	report := statusReport{
		Deployment: record.Name, Phase: record.Phase, DatabaseEngine: dbEngine, Healthy: healthy,
		Services: observed.Services, Policy: policyState, Remote: remote,
		LANListener: observed.Listener, HTTPS: observed.HTTPS, DNS: observed.DNS,
		Storage: observed.Data, LocalCA: observed.CA, Backup: detail.SnapshotStatus,
		EndToEndRestore: detail.EndToEndRestore, HardwareHA: "unsupported",
	}
	if detail.RestoreVerifiedAt != nil {
		rpo, rto := detail.MeasuredRPOSeconds, detail.LastRestoreDurationMS
		report.MeasuredRPO = &rpo
		report.LastRestoreRTO = &rto
	}
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return 1
	}
	return write(out, string(encoded), 0)
}

func writeStatusText(out io.Writer, record deployment.Record, dbEngine string, remote *access.Record, observed compose.Observation, policyState string, detail recovery.BackupStatusDetail) int {
	if code := write(out, fmt.Sprintf("Deployment %s: %s (db: %s)", record.Name, record.Phase, dbEngine), 0); code != 0 {
		return code
	}
	svcs := []string{compose.VaultService, compose.ProxyService}
	if dbEngine == "postgres" {
		svcs = append(svcs, compose.DBService)
	}
	if remote != nil {
		svcs = append(svcs, compose.OriginService, compose.TunnelService)
	}
	for _, name := range svcs {
		service, ok := observed.Services[name]
		state := "missing"
		if ok {
			state = service.State
			if service.Health != "" {
				state += " (" + service.Health + ")"
			}
		}
		if code := write(out, name+": "+state, 0); code != 0 {
			return code
		}
	}
	if remote != nil {
		if code := write(out, fmt.Sprintf("remote: %s (fence: %s, connector: %s, external: %s)",
			remote.State, remote.OriginFence, remote.Connector, remote.ExternalCheck), 0); code != 0 {
			return code
		}
	}
	if code := write(out, fmt.Sprintf("policy: %s; LAN listener: %s; HTTPS: %s; DNS: %s; storage: %s; local CA: %s",
		policyState, observed.Listener, observed.HTTPS, observed.DNS, observed.Data, observed.CA), 0); code != 0 {
		return code
	}
	return write(out, fmt.Sprintf("backup: %s; end-to-end restore: %s; hardware HA: unsupported", detail.SnapshotStatus, detail.EndToEndRestore), 0)
}

func attemptRepair(ctx context.Context, root string, record deployment.Record, policyState string, observed compose.Observation, deps obsDeps, s streams) int {
	if policyState != "verified" || record.Phase != "applied" {
		return write(s.err, "repair refused: policy or deployment is unverified", 1)
	}
	unlock, err := deployment.AcquireLock(root)
	if err != nil {
		return write(s.err, fmt.Sprintf("repair refused: %s", err), 1)
	}
	defer unlock()
	candidates := []string{compose.VaultService, compose.ProxyService}
	if policyHasRemote(record) {
		candidates = append(candidates, compose.OriginService)
	}
	if record.DatabaseEngine == "postgres" {
		candidates = append([]string{compose.DBService}, candidates...)
	}
	for _, name := range candidates {
		service, ok := observed.Services[name]
		if ok && (service.Health == "unhealthy" || service.State == "exited") {
			if err := deps.remediate(ctx, root, name, deps.run); err != nil {
				return write(s.err, fmt.Sprintf("repair failed: %s", err), 1)
			}
			return write(s.out, "repair attempted for "+name+"; run doctor again to verify", 1)
		}
	}
	if observed.CA == "present" && observed.HTTPS == "failed" &&
		running(observed.Services, compose.VaultService) && running(observed.Services, compose.ProxyService) {
		if err := deps.remediate(ctx, root, compose.ProxyService, deps.run); err != nil {
			return write(s.err, fmt.Sprintf("repair failed: %s", err), 1)
		}
		return write(s.out, "repair attempted for proxy; run doctor again to verify", 1)
	}
	return write(s.out, "repair skipped: no bounded service remedy is supported for these observations", 1)
}

func running(services map[string]compose.ServiceState, name string) bool {
	service, ok := services[name]
	return ok && service.State == "running" && service.Health != "unhealthy"
}

func policyHasRemote(record deployment.Record) bool {
	return record.Policy.HasRemote
}
