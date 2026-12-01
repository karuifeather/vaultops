// Command vaultops prepares a local Vaultwarden deployment.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"vaultops.local/foundation/internal/config"
)

const usage = "VaultOps: init --config FILE --name NAME | validate --config FILE | plan --config FILE --out FILE | apply --config FILE --plan FILE --root DIR | status --root DIR | doctor --root DIR [--repair] | enroll --root DIR --client-ip IPv4 [--minutes 1..15] | enroll-close --root DIR | backup --root DIR --repository DIR --password-file FILE --kit-parent DIR | backup-schedule --root DIR --repository DIR --password-file FILE --kit-parent DIR [--on-calendar hourly] | restore --kit DIR --stage NEW_DIR [--repository DIR] | promote --stage DIR --root DIR --confirm promote-restored-vault | policy-restore --root DIR"

func run(args []string, out io.Writer) int {
	if len(args) == 1 && args[0] == "--help" {
		return write(out, usage, 0)
	}
	if len(args) == 0 {
		return write(out, usage, 2)
	}
	switch args[0] {
	case "init":
		return runInit(args[1:], out)
	case "validate":
		return runValidate(args[1:], out)
	case "plan":
		return runPlan(args[1:], out)
	case "apply":
		return runApply(args[1:], out)
	case "status":
		return runStatus(args[1:], out)
	case "doctor":
		return runDoctor(args[1:], out)
	case "enroll":
		return runEnroll(args[1:], out)
	case "enroll-close":
		return runEnrollClose(args[1:], out)
	case "policy-restore":
		return runPolicyRestore(args[1:], out)
	case "backup":
		return runBackup(args[1:], out)
	case "backup-schedule":
		return runBackupSchedule(args[1:], out)
	case "restore":
		return runRestore(args[1:], out)
	case "promote":
		return runPromote(args[1:], out)
	default:
		return write(out, usage, 2)
	}
}

func runInit(args []string, out io.Writer) int {
	flags := flag.NewFlagSet("init", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "configuration file")
	name := flags.String("name", "", "deployment name")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *path == "" || *name == "" {
		return write(out, "usage: vaultops init --config FILE --name NAME", 2)
	}
	if err := config.WriteInitial(*path, *name); err != nil {
		return write(out, fmt.Sprintf("init failed: %s", err), 1)
	}
	return write(out, "Configuration created. Deployment has not been applied.", 0)
}

func runValidate(args []string, out io.Writer) int {
	flags := flag.NewFlagSet("validate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "configuration file")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *path == "" {
		return write(out, "usage: vaultops validate --config FILE", 2)
	}
	c, err := config.Read(*path)
	if err != nil {
		return write(out, fmt.Sprintf("configuration invalid: %s", err), 1)
	}
	return write(out, fmt.Sprintf("Configuration valid for %s. Deployment has not been applied.", c.Metadata.Name), 0)
}

func write(out io.Writer, message string, code int) int {
	if _, err := fmt.Fprintln(out, message); err != nil {
		return 1
	}
	return code
}

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}
