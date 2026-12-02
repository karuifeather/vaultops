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
	"vaultops.local/foundation/internal/management"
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
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	svc := management.NewService(*root, "", management.Deps{
		NFT:           deps.nft,
		Observe:       deps.observe,
		ComposeRun:    deps.run,
		Remediate:     deps.remediate,
		BackupObserve: deps.backup,
		BackupDetail:  deps.backupDetail,
	})
	rep, err := svc.Status(ctx, diagnose)
	if err != nil {
		return write(s.err, err.Error(), 1)
	}
	if *jsonOut && !repair {
		if code := writeReportJSON(s.out, rep); code != 0 {
			return code
		}
		if diagnose && !rep.Healthy {
			return 1
		}
		return 0
	}
	if code := writeReportText(s.out, rep); code != 0 {
		return code
	}
	if repair {
		msg, rerr := svc.Repair(ctx, "")
		if rerr != nil {
			if msg == "" {
				return write(s.err, rerr.Error(), 1)
			}
			return write(s.out, msg, 1)
		}
		return write(s.out, msg, 1)
	}
	if diagnose && !rep.Healthy {
		return 1
	}
	return 0
}

func writeReportJSON(out io.Writer, rep management.StatusReport) int {
	encoded, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return 1
	}
	return write(out, string(encoded), 0)
}

func writeReportText(out io.Writer, rep management.StatusReport) int {
	if code := write(out, fmt.Sprintf("Deployment %s: %s (db: %s)", rep.Deployment, rep.Phase, rep.DatabaseEngine), 0); code != 0 {
		return code
	}
	svcs := []string{compose.VaultService, compose.ProxyService}
	if rep.DatabaseEngine == "postgres" {
		svcs = append(svcs, compose.DBService)
	}
	if rep.Remote != nil {
		svcs = append(svcs, compose.OriginService, compose.TunnelService)
	}
	for _, name := range svcs {
		service, ok := rep.Services[name]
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
	if rep.Remote != nil {
		if code := write(out, fmt.Sprintf("remote: %s (fence: %s, connector: %s, external: %s)",
			rep.Remote.State, rep.Remote.OriginFence, rep.Remote.Connector, rep.Remote.ExternalCheck), 0); code != 0 {
			return code
		}
	}
	if code := write(out, fmt.Sprintf("policy: %s; LAN listener: %s; HTTPS: %s; DNS: %s; storage: %s; local CA: %s",
		rep.Policy, rep.LANListener, rep.HTTPS, rep.DNS, rep.Storage, rep.LocalCA), 0); code != 0 {
		return code
	}
	return write(out, fmt.Sprintf("backup: %s; end-to-end restore: %s; hardware HA: unsupported", rep.Backup, rep.EndToEndRestore), 0)
}
