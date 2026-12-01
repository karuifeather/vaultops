package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"time"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/recovery"
)

type obsDeps struct {
	nft       networkpolicy.Executor
	observe   func(context.Context, string, netip.Addr, string, compose.Runner) (compose.Observation, error)
	run       compose.Runner
	remediate func(context.Context, string, string, compose.Runner) error
	backup    func(string) (string, error)
}

type statusReport struct {
	Deployment      string                          `json:"deployment"`
	Phase           string                          `json:"phase"`
	Healthy         bool                            `json:"healthy"`
	Services        map[string]compose.ServiceState `json:"services"`
	Policy          string                          `json:"policy"`
	LANListener     string                          `json:"lanListener"`
	HTTPS           string                          `json:"https"`
	DNS             string                          `json:"dns"`
	Storage         string                          `json:"storage"`
	LocalCA         string                          `json:"localCA"`
	Backup          string                          `json:"backup"`
	EndToEndRestore string                          `json:"endToEndRestore"`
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
		nft:       nftCommand,
		observe:   compose.Observe,
		run:       compose.CommandOutput,
		remediate: compose.Remediate,
		backup:    recovery.Observe,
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
	observed, err := deps.observe(ctx, *root, record.Policy.LANAddress, compose.Hostname(record.Name), deps.run)
	if err != nil {
		return write(s.err, fmt.Sprintf("service observation unavailable: %s; policy: %s", err, policyState), 1)
	}
	backup, backupErr := deps.backup(*root)
	if backupErr != nil {
		backup = "unknown"
	}
	healthy := record.Phase == "applied" && policyState == "verified" && observed.Listener == "verified" &&
		observed.HTTPS == "verified" && observed.DNS == "verified" && observed.Data == "present" &&
		observed.CA == "present" && backupErr == nil && backup == recovery.StatusVerifiedSnapshot &&
		running(observed.Services, compose.VaultService) && running(observed.Services, compose.ProxyService)

	if *jsonOut && !repair {
		if code := writeStatusJSON(s.out, record, observed, policyState, backup, healthy); code != 0 {
			return code
		}
		if diagnose && !healthy {
			return 1
		}
		return 0
	}
	if code := writeStatusText(s.out, record, observed, policyState, backup); code != 0 {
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

func writeStatusJSON(out io.Writer, record deployment.Record, observed compose.Observation, policyState, backup string, healthy bool) int {
	report := statusReport{
		Deployment: record.Name, Phase: record.Phase, Healthy: healthy, Services: observed.Services,
		Policy: policyState, LANListener: observed.Listener, HTTPS: observed.HTTPS, DNS: observed.DNS,
		Storage: observed.Data, LocalCA: observed.CA, Backup: backup,
		EndToEndRestore: "unverified", HardwareHA: "unsupported",
	}
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return 1
	}
	return write(out, string(encoded), 0)
}

func writeStatusText(out io.Writer, record deployment.Record, observed compose.Observation, policyState, backup string) int {
	if code := write(out, fmt.Sprintf("Deployment %s: %s", record.Name, record.Phase), 0); code != 0 {
		return code
	}
	for _, name := range []string{compose.VaultService, compose.ProxyService} {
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
	if code := write(out, fmt.Sprintf("policy: %s; LAN listener: %s; HTTPS: %s; DNS: %s; storage: %s; local CA: %s",
		policyState, observed.Listener, observed.HTTPS, observed.DNS, observed.Data, observed.CA), 0); code != 0 {
		return code
	}
	return write(out, "backup: "+backup+"; end-to-end restore: unverified; hardware HA: unsupported", 0)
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
	for _, name := range []string{compose.VaultService, compose.ProxyService} {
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
