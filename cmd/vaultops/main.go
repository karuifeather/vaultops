// Command vaultops prepares and manages a local Vaultwarden deployment.
package main

import (
	"fmt"
	"io"
	"os"
)

func run(args []string, out io.Writer) int {
	return runStreams(args, bothStreams(out))
}

func runStreams(args []string, s streams) int {
	if len(args) == 0 {
		return write(s.err, topHelp, 2)
	}
	switch args[0] {
	case "--help", "-h":
		if len(args) > 1 {
			return write(s.err, topHelp, 2)
		}
		return write(s.out, topHelp, 0)
	case "help":
		if len(args) == 1 {
			return write(s.out, topHelp, 0)
		}
		if len(args) == 2 {
			if code, handled := dispatch(args[1], []string{"--help"}, s); handled {
				return code
			}
			_ = write(s.err, fmt.Sprintf("unknown command: %s", args[1]), 2)
		}
		return write(s.err, topHelp, 2)
	case "--version", "version":
		if len(args) > 1 {
			return write(s.err, "usage: vaultops version", 2)
		}
		return write(s.out, cliVersion, 0)
	default:
		if code, handled := dispatch(args[0], args[1:], s); handled {
			return code
		}
		_ = write(s.err, fmt.Sprintf("unknown command: %s", args[0]), 2)
		return write(s.err, topHelp, 2)
	}
}

func dispatch(cmd string, args []string, s streams) (int, bool) {
	switch cmd {
	case "init":
		return runInit(args, s), true
	case "validate":
		return runValidate(args, s), true
	case "plan":
		return runPlanStreams(args, s), true
	case "apply":
		return runApplyStreams(args, s), true
	case "update":
		return runUpdateStreams(args, s), true
	case "update-schedule":
		return runUpdateScheduleStreams(args, s), true
	case "uninstall":
		return runUninstallStreams(args, s), true
	case "status":
		return runStatusStreams(args, s), true
	case "doctor":
		return runDoctorStreams(args, s), true
	case "health-check":
		return runHealthCheckStreams(args, s), true
	case "health-schedule":
		return runHealthScheduleStreams(args, s), true
	case "events":
		return runEventsStreams(args, s), true
	case "notify-test":
		return runNotifyTestStreams(args, s), true
	case "logs":
		return runLogsStreams(args, s), true
	case "access":
		return runAccessStreams(args, s), true
	case "audit":
		return runAuditStreams(args, s), true
	case "enroll":
		return runEnrollStreams(args, s), true
	case "enroll-close":
		return runEnrollCloseStreams(args, s), true
	case "policy-restore":
		return runPolicyRestoreStreams(args, s), true
	case "backup":
		return runBackupStreams(args, s), true
	case "backup-schedule":
		return runBackupScheduleStreams(args, s), true
	case "restore-verify":
		return runRestoreVerifyStreams(args, s), true
	case "restore-verify-schedule":
		return runRestoreVerifyScheduleStreams(args, s), true
	case "kit-inspect":
		return runKitInspectStreams(args, s), true
	case "restore":
		return runRestoreStreams(args, s), true
	case "promote":
		return runPromoteStreams(args, s), true
	case "node":
		return runNodeStreams(args, s), true
	case "placement":
		return runPlacementStreams(args, s), true
	case "node-probe":
		return runNodeProbeStreams(args, s), true
	case "node-apply":
		return runNodeApplyStreams(args, s), true
	case "node-health":
		return runNodeHealthStreams(args, s), true
	case "node-cleanup":
		return runNodeCleanupStreams(args, s), true
	case "api":
		return runAPIStreams(args, s), true
	default:
		return 0, false
	}
}

func write(out io.Writer, message string, code int) int {
	if _, err := fmt.Fprintln(out, message); err != nil {
		return 1
	}
	return code
}

func main() {
	os.Exit(runStreams(os.Args[1:], streams{out: os.Stdout, err: os.Stderr, in: os.Stdin}))
}
