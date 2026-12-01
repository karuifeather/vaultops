package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"vaultops.local/foundation/internal/lifecycle"
	"vaultops.local/foundation/internal/recovery"
)

var updateHelp = cmdHelp{
	summary: "Plan, safely apply, or stage recovery for pinned component updates",
	usage:   "usage: vaultops update <plan|apply|rollback> --root DIR [options]",
	example: "sudo vaultops update apply --root /srv/vaultops/home --repository /mnt/backup/restic --password-file /etc/vaultops/restic-pw --kit-parent /mnt/backup/kits",
}

var updateScheduleHelp = cmdHelp{
	summary: "Install a systemd timer for unattended patch updates (only when updates.policy=unattended-patch)",
	usage:   "usage: vaultops update-schedule --root DIR --repository DIR --password-file FILE --kit-parent DIR [--on-calendar daily]",
	example: "sudo vaultops update-schedule --root /srv/vaultops/home --repository /mnt/backup/restic --password-file /etc/vaultops/restic-pw --kit-parent /mnt/backup/kits --on-calendar daily",
}

var uninstallHelp = cmdHelp{
	summary: "Safely stop and remove VaultOps-owned services, firewall rules, and systemd units while preserving backups",
	usage:   "usage: vaultops uninstall --root DIR --confirm uninstall-vaultops-deployment [--remove-local-data --confirm-data-loss accept-post-update-data-loss]",
	example: "sudo vaultops uninstall --root /srv/vaultops/home --confirm uninstall-vaultops-deployment",
}

func runUpdateStreams(args []string, s streams) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		code := 0
		out := s.out
		if len(args) == 0 {
			code = 2
			out = s.err
		}
		return write(out, updateHelp.summary+"\n\nUsage:\n  "+updateHelp.usage+"\n\nSubcommands:\n  plan      Inspect compatibility and preview update changes (read-only)\n  apply     Create pre-update backup, validate candidate in isolation, and apply\n  rollback  Stage pre-update recovery point after explicit --confirm-data-loss\n", code)
	}
	return runUpdateWith(args[0], args[1:], s, lifecycle.UpdateDeps{NFT: nftCommand})
}

func runUpdateWith(sub string, args []string, s streams, deps lifecycle.UpdateDeps) int {
	flags := flag.NewFlagSet("update "+sub, flag.ContinueOnError)
	root := flags.String("root", "", "deployment root")
	catalog := flags.String("catalog", "", "candidate component catalog JSON file")
	repo := flags.String("repository", "", "Restic repository for pre-update backup or rollback")
	password := flags.String("password-file", "", "Restic password file for pre-update backup")
	kitParent := flags.String("kit-parent", "", "recovery kit directory for pre-update backup")
	preKit := flags.String("pre-update-kit", "", "existing verified recovery kit to use instead of new backup")
	unattended := flags.Bool("unattended", false, "enforce unattended-patch policy guard")
	stage := flags.String("stage", "", "clean staging directory (for rollback)")
	creds := flags.String("credentials-file", "", "S3/R2 credentials file (for remote rollback)")
	remotePW := flags.String("remote-password-file", "", "remote Restic password file (for remote rollback)")
	confirmLoss := flags.String("confirm-data-loss", "", "must equal "+lifecycle.RollbackDataLossConfirmation+" for rollback")
	jsonOut := flags.Bool("json", false, "output JSON")
	if done, code := parseFlags(flags, args, updateHelp, map[string]bool{"root": true}, s); done {
		return code
	}
	if !requireFlags(s, "update", updateHelp.usage, reqFlag{"root", *root}) {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	switch sub {
	case "plan":
		res, err := lifecycle.ApplyUpdate(ctx, lifecycle.UpdateOptions{
			Root: *root, CatalogPath: *catalog, Apply: false, Unattended: *unattended,
		}, deps)
		if err != nil {
			return write(s.err, fmt.Sprintf("update plan failed: %s", err), 1)
		}
		if *jsonOut {
			raw, _ := json.MarshalIndent(res.Plan, "", "  ")
			return write(s.out, string(raw), 0)
		}
		return write(s.out, fmt.Sprintf("Update plan for %s: policy=%s hasUpdates=%v majorOrSchema=%v unattendedAllowed=%v",
			res.Plan.Deployment, res.Plan.Policy, res.Plan.HasUpdates, res.Plan.MajorOrSchemaChange, res.Plan.UnattendedAllowed), 0)
	case "apply":
		if os.Geteuid() != 0 && deps.Run == nil {
			return write(s.err, "update apply requires root privileges", 1)
		}
		res, err := lifecycle.ApplyUpdate(ctx, lifecycle.UpdateOptions{
			Root: *root, CatalogPath: *catalog, Repository: *repo, PasswordFile: *password,
			KitParent: *kitParent, PreUpdateKit: *preKit, Apply: true, Unattended: *unattended,
		}, deps)
		if err != nil {
			return write(s.err, fmt.Sprintf("update apply failed: %s", err), 1)
		}
		if *jsonOut {
			raw, _ := json.MarshalIndent(res, "", "  ")
			return write(s.out, string(raw), 0)
		}
		if !res.Applied {
			return write(s.out, "Deployment is already up to date with the target catalog.", 0)
		}
		return write(s.out, fmt.Sprintf("Update applied and verified for %s. Pre-update kit: %s", res.Plan.Deployment, res.RecoveryPlan.PreUpdateKitPath), 0)
	case "rollback":
		if *stage == "" {
			return writeUsageError(s.err, "update rollback", "missing required flag: --stage", updateHelp.usage)
		}
		rPlan, err := lifecycle.RollbackUpdate(ctx, lifecycle.RollbackOptions{
			Root: *root, Stage: *stage, Repository: *repo, CredentialsFile: *creds,
			RemotePassword: *remotePW, ConfirmDataLoss: *confirmLoss,
		})
		if err != nil {
			return write(s.err, fmt.Sprintf("update rollback blocked: %s", err), 1)
		}
		return write(s.out, fmt.Sprintf("Pre-update recovery point %s staged at %s.\nWarning: %s\nNext:\n  %s",
			rPlan.PreUpdateSnapshotID, *stage, rPlan.DataLossWarning, strings.Join(rPlan.Commands, "\n  ")), 0)
	default:
		return writeUsageError(s.err, "update", "unknown update subcommand: "+sub, updateHelp.usage)
	}
}

func runUninstallStreams(args []string, s streams) int {
	return runUninstallWith(args, s, lifecycle.Uninstall)
}

func runUninstallWith(args []string, s streams, fn func(context.Context, lifecycle.UninstallOptions) (lifecycle.UninstallResult, error)) int {
	flags := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	root := flags.String("root", "", "owned deployment root")
	confirm := flags.String("confirm", "", "must equal "+lifecycle.UninstallConfirmation)
	removeData := flags.Bool("remove-local-data", false, "delete local deployment root after removing services (external backups never deleted)")
	confirmLoss := flags.String("confirm-data-loss", "", "required with --remove-local-data: "+lifecycle.RollbackDataLossConfirmation)
	if done, code := parseFlags(flags, args, uninstallHelp, map[string]bool{"root": true, "confirm": true}, s); done {
		return code
	}
	if !requireFlags(s, "uninstall", uninstallHelp.usage, reqFlag{"root", *root}, reqFlag{"confirm", *confirm}) {
		return 2
	}
	if os.Geteuid() != 0 && fn == nil {
		return write(s.err, "uninstall requires root privileges", 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := fn(ctx, lifecycle.UninstallOptions{
		Root: *root, Confirm: *confirm, RemoveLocalData: *removeData, ConfirmDataLoss: *confirmLoss, NFT: nftCommand,
	})
	if err != nil {
		return write(s.err, fmt.Sprintf("uninstall blocked: %s", err), 1)
	}
	msg := fmt.Sprintf("Uninstalled VaultOps services/rules/units (%d units removed) for %s. External backup repositories and recovery kits remain untouched.", len(res.RemovedUnits), res.Deployment)
	if res.PreservedDataDir != "" {
		msg += fmt.Sprintf(" Local data preserved at %s.", res.PreservedDataDir)
	}
	return write(s.out, msg, 0)
}

func runUpdateScheduleStreams(args []string, s streams) int {
	return runUpdateScheduleWith(args, s, recovery.ScheduleUpdate)
}

func runUpdateScheduleWith(args []string, s streams, schedule func(context.Context, recovery.ScheduleOptions) (string, error)) int {
	flags := flag.NewFlagSet("update-schedule", flag.ContinueOnError)
	root := flags.String("root", "", "owned deployment root")
	repo := flags.String("repository", "", "initialized local Restic repository")
	password := flags.String("password-file", "", "private Restic password file")
	kitParent := flags.String("kit-parent", "", "independent recovery kit directory")
	onCalendar := flags.String("on-calendar", "daily", "systemd OnCalendar schedule")
	required := map[string]bool{"root": true, "repository": true, "password-file": true, "kit-parent": true}
	if done, code := parseFlags(flags, args, updateScheduleHelp, required, s); done {
		return code
	}
	if !requireFlags(s, "update-schedule", updateScheduleHelp.usage, reqFlag{"root", *root}, reqFlag{"repository", *repo}, reqFlag{"password-file", *password}, reqFlag{"kit-parent", *kitParent}) {
		return 2
	}
	if os.Geteuid() != 0 && schedule == nil {
		return write(s.err, "update-schedule requires root privileges", 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	timer, err := schedule(ctx, recovery.ScheduleOptions{
		Root: *root, Repository: *repo, PasswordFile: *password, KitParent: *kitParent, OnCalendar: *onCalendar,
	})
	if err != nil {
		return write(s.err, fmt.Sprintf("update schedule failed: %s", err), 1)
	}
	return write(s.out, fmt.Sprintf("Scheduled unattended update timer %s enabled (%s).", timer, *onCalendar), 0)
}
