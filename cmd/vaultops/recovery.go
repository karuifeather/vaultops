package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"vaultops.local/foundation/internal/recovery"
)

var backupHelp = cmdHelp{
	summary: "Create a verified encrypted Restic snapshot and independent recovery kit",
	usage:   "usage: vaultops backup --root DIR --repository DIR --password-file FILE --kit-parent DIR [--pause-seconds 120]",
	example: "sudo vaultops backup --root /srv/vaultops/home --repository /mnt/backup/restic --password-file /etc/vaultops/restic-pw --kit-parent /mnt/backup/kits",
}

var restoreHelp = cmdHelp{
	summary: "Decrypt, stage, and integrity-check a recovery kit on a clean directory",
	usage:   "usage: vaultops restore --kit DIR --stage NEW_DIR [--repository DIR|s3:URL] [--credentials-file FILE] [--remote-password-file FILE]",
	example: "vaultops restore --kit /mnt/backup/kits/home-SNAPSHOT --repository /mnt/backup/restic --stage /srv/vaultops/staged-home",
}

var promoteHelp = cmdHelp{
	summary: "Promote verified staged recovery data into a new deployment root",
	usage:   "usage: vaultops promote --stage DIR --root NEW_DIR --confirm promote-restored-vault",
	example: "sudo vaultops promote --stage /srv/vaultops/staged-home --root /srv/vaultops/home --confirm promote-restored-vault",
}

var backupScheduleHelp = cmdHelp{
	summary: "Install and enable a systemd timer for scheduled encrypted backups",
	usage:   "usage: vaultops backup-schedule --root DIR --repository DIR --password-file FILE --kit-parent DIR [--on-calendar hourly]",
	example: "sudo vaultops backup-schedule --root /srv/vaultops/home --repository /mnt/backup/restic --password-file /etc/vaultops/restic-pw --kit-parent /mnt/backup/kits --on-calendar hourly",
}

func runBackupStreams(args []string, s streams) int {
	flags := flag.NewFlagSet("backup", flag.ContinueOnError)
	root := flags.String("root", "", "owned deployment root")
	repo := flags.String("repository", "", "initialized local Restic repository")
	password := flags.String("password-file", "", "private Restic password file")
	kitParent := flags.String("kit-parent", "", "independent recovery kit directory")
	pause := flags.Int("pause-seconds", 120, "maximum write pause in seconds")
	remoteTimeout := flags.Int("remote-timeout-seconds", 300, "maximum offsite backup sync duration in seconds")
	required := map[string]bool{"root": true, "repository": true, "password-file": true, "kit-parent": true}
	if done, code := parseFlags(flags, args, backupHelp, required, s); done {
		return code
	}
	if !requireFlags(s, "backup", backupHelp.usage, reqFlag{"root", *root}, reqFlag{"repository", *repo}, reqFlag{"password-file", *password}, reqFlag{"kit-parent", *kitParent}) {
		return 2
	}
	if *remoteTimeout < 1 || *remoteTimeout > 1800 {
		return writeUsageError(s.err, "backup", "--remote-timeout-seconds must be between 1 and 1800", backupHelp.usage)
	}
	stepProgress(s.out, "Capturing consistent vault data, running integrity checks, and verifying Restic snapshot...")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	result, err := recovery.Backup(ctx, recovery.BackupOptions{
		Root: *root, ConfigPath: filepath.Join(*root, "config.json"), Repository: *repo,
		PasswordFile: *password, KitParent: *kitParent, PauseLimit: time.Duration(*pause) * time.Second,
		RemoteTimeout: time.Duration(*remoteTimeout) * time.Second, NFT: nftCommand,
	})
	if err != nil {
		return write(s.err, fmt.Sprintf("backup failed: %s", err), 1)
	}
	remoteNote := ""
	if result.RemoteStatus != "" && result.RemoteStatus != "none" {
		remoteNote = " (offsite: " + result.RemoteStatus + ")"
	}
	return write(s.out, fmt.Sprintf("Encrypted snapshot %s checked%s; recovery kit: %s. Clean-host restore remains unverified.\nNext: copy the kit and repository off-host and test clean-host restore:\n  vaultops restore --kit %s --repository %s --stage /tmp/vaultops-restore-test", result.SnapshotID, remoteNote, result.KitPath, result.KitPath, *repo), 0)
}

func runRestoreStreams(args []string, s streams) int {
	flags := flag.NewFlagSet("restore", flag.ContinueOnError)
	kit := flags.String("kit", "", "independent recovery kit directory")
	stage := flags.String("stage", "", "new private staging directory")
	repo := flags.String("repository", "", "repository path or s3: URL")
	creds := flags.String("credentials-file", "", "private S3/R2 credentials env file (0600) when restoring from s3:")
	remotePW := flags.String("remote-password-file", "", "separate remote Restic password file if distinct from kit")
	required := map[string]bool{"kit": true, "stage": true}
	if done, code := parseFlags(flags, args, restoreHelp, required, s); done {
		return code
	}
	if !requireFlags(s, "restore", restoreHelp.usage, reqFlag{"kit", *kit}, reqFlag{"stage", *stage}) {
		return 2
	}
	stepProgress(s.out, "Restoring snapshot from Restic repository and verifying manifest/database integrity...")
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if err := recovery.Restore(ctx, recovery.RestoreOptions{
		KitPath: *kit, Stage: *stage, Repository: *repo,
		RemoteCredentialsFile: *creds, RemotePasswordFile: *remotePW,
	}); err != nil {
		return write(s.err, fmt.Sprintf("restore failed: %s", err), 1)
	}
	elapsed := time.Since(started).Milliseconds()
	rpoText := ""
	if summary, sErr := recovery.InspectKit(*kit); sErr == nil {
		rpoText = fmt.Sprintf(" (measured rpo=%ds, stage rto=%dms)", summary.AgeSeconds, elapsed)
	}
	return write(s.out, fmt.Sprintf("Restore staged and integrity checked in %s%s. The restored data is not serving.\nNext: inspect staged files, then promote:\n  vaultops promote --stage %s --root /srv/vaultops/restored --confirm promote-restored-vault", *stage, rpoText, *stage), 0)
}

func runPromoteStreams(args []string, s streams) int {
	flags := flag.NewFlagSet("promote", flag.ContinueOnError)
	stage := flags.String("stage", "", "verified staging directory")
	root := flags.String("root", "", "new deployment root")
	confirm := flags.String("confirm", "", "must equal promote-restored-vault")
	required := map[string]bool{"stage": true, "root": true, "confirm": true}
	if done, code := parseFlags(flags, args, promoteHelp, required, s); done {
		return code
	}
	if !requireFlags(s, "promote", promoteHelp.usage, reqFlag{"stage", *stage}, reqFlag{"root", *root}) {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := recovery.Promote(ctx, *stage, *root, *confirm, nil); err != nil {
		return write(s.err, fmt.Sprintf("promotion blocked: %s", err), 1)
	}
	return write(s.out, fmt.Sprintf("Restored data promoted into %s. Source data remains intact.\nNext: generate and apply a plan for this host before serving:\n  vaultops plan --config %s/config.json --out /tmp/vaultops-plan.json\n  vaultops apply --config %s/config.json --plan /tmp/vaultops-plan.json --root %s", *root, *root, *root, *root), 0)
}

func runBackupScheduleStreams(args []string, s streams) int {
	return runBackupScheduleWithStreams(args, s, recovery.ScheduleBackup)
}

func runBackupScheduleWith(args []string, out io.Writer, schedule func(context.Context, recovery.ScheduleOptions) (string, error)) int {
	return runBackupScheduleWithStreams(args, bothStreams(out), schedule)
}

func runBackupScheduleWithStreams(args []string, s streams, schedule func(context.Context, recovery.ScheduleOptions) (string, error)) int {
	flags := flag.NewFlagSet("backup-schedule", flag.ContinueOnError)
	root := flags.String("root", "", "owned deployment root")
	repo := flags.String("repository", "", "initialized local Restic repository")
	password := flags.String("password-file", "", "private Restic password file")
	kitParent := flags.String("kit-parent", "", "independent recovery kit directory")
	onCalendar := flags.String("on-calendar", "hourly", "systemd OnCalendar schedule")
	required := map[string]bool{"root": true, "repository": true, "password-file": true, "kit-parent": true}
	if done, code := parseFlags(flags, args, backupScheduleHelp, required, s); done {
		return code
	}
	if !requireFlags(s, "backup-schedule", backupScheduleHelp.usage, reqFlag{"root", *root}, reqFlag{"repository", *repo}, reqFlag{"password-file", *password}, reqFlag{"kit-parent", *kitParent}) {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	timer, err := schedule(ctx, recovery.ScheduleOptions{
		Root: *root, Repository: *repo, PasswordFile: *password, KitParent: *kitParent, OnCalendar: *onCalendar,
	})
	if err != nil {
		return write(s.err, fmt.Sprintf("backup schedule failed: %s", err), 1)
	}
	return write(s.out, fmt.Sprintf("Scheduled backup timer %s enabled. Measured RPO and clean-host restore remain unverified until exercised.", timer), 0)
}
