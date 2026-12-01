package main

import (
	"context"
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

func realObsDeps() obsDeps {
	return obsDeps{
		nft:       nftCommand,
		observe:   compose.Observe,
		run:       compose.CommandOutput,
		remediate: compose.Remediate,
		backup:    recovery.Observe,
	}
}

func runStatus(args []string, out io.Writer) int {
	return runObservationWith(args, out, false, realObsDeps())
}
func runDoctor(args []string, out io.Writer) int {
	return runObservationWith(args, out, true, realObsDeps())
}

func runObservationWith(args []string, out io.Writer, diagnose bool, deps obsDeps) int {
	command := "status"
	if diagnose {
		command = "doctor"
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("root", "", "deployment root")
	repair := false
	if diagnose {
		flags.BoolVar(&repair, "repair", false, "restart one unhealthy owned service within cooldown")
	}
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *root == "" {
		usage := "usage: vaultops " + command + " --root DIR"
		if diagnose {
			usage += " [--repair]"
		}
		return write(out, usage, 2)
	}
	record, err := deployment.Read(*root)
	if err != nil {
		return write(out, fmt.Sprintf("deployment state unavailable: %s", err), 1)
	}
	policy, err := networkpolicy.New(record.Policy)
	if err != nil {
		return write(out, fmt.Sprintf("deployment policy invalid: %s", err), 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	policyState := "verified"
	if err := networkpolicy.Verify(ctx, policy, deployment.PolicyDir(*root), deps.nft); err != nil {
		policyState = "unsafe or unknown"
	}
	observed, err := deps.observe(ctx, *root, record.Policy.LANAddress,
		compose.Hostname(record.Name), deps.run)
	if err != nil {
		return write(out, fmt.Sprintf("service observation unavailable: %s; policy: %s", err, policyState), 1)
	}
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
	backup, backupErr := deps.backup(*root)
	if backupErr != nil {
		backup = "unknown"
	}
	if code := write(out, "backup: "+backup+"; end-to-end restore: unverified; hardware HA: unsupported", 0); code != 0 {
		return code
	}
	if repair {
		if policyState != "verified" || record.Phase != "applied" {
			return write(out, "repair refused: policy or deployment is unverified", 1)
		}
		unlock, err := deployment.AcquireLock(*root)
		if err != nil {
			return write(out, fmt.Sprintf("repair refused: %s", err), 1)
		}
		defer unlock()
		for _, name := range []string{compose.VaultService, compose.ProxyService} {
			service, ok := observed.Services[name]
			if ok && (service.Health == "unhealthy" || service.State == "exited") {
				if err := deps.remediate(ctx, *root, name, deps.run); err != nil {
					return write(out, fmt.Sprintf("repair failed: %s", err), 1)
				}
				return write(out, "repair attempted for "+name+"; run doctor again to verify", 1)
			}
		}
		if observed.CA == "present" && observed.HTTPS == "failed" &&
			running(observed.Services, compose.VaultService) &&
			running(observed.Services, compose.ProxyService) {
			if err := deps.remediate(ctx, *root, compose.ProxyService, deps.run); err != nil {
				return write(out, fmt.Sprintf("repair failed: %s", err), 1)
			}
			return write(out, "repair attempted for proxy; run doctor again to verify", 1)
		}
		return write(out, "repair skipped: no bounded service remedy is supported for these observations", 1)
	}
	if !diagnose {
		return 0
	}
	if record.Phase != "applied" || policyState != "verified" || observed.Listener != "verified" ||
		observed.HTTPS != "verified" || observed.DNS != "verified" || observed.Data != "present" ||
		observed.CA != "present" || backupErr != nil || backup != recovery.StatusVerifiedSnapshot ||
		!running(observed.Services, compose.VaultService) ||
		!running(observed.Services, compose.ProxyService) {
		return 1
	}
	return 0
}

func running(services map[string]compose.ServiceState, name string) bool {
	service, ok := services[name]
	return ok && service.State == "running" && service.Health != "unhealthy"
}
