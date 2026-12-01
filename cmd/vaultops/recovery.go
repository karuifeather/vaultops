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

func runBackup(args []string, out io.Writer) int {
	flags := flag.NewFlagSet("backup", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("root", "", "owned deployment root")
	repo := flags.String("repository", "", "local Restic repository")
	password := flags.String("password-file", "", "private Restic password file")
	kitParent := flags.String("kit-parent", "", "independent recovery kit directory")
	pause := flags.Int("pause-seconds", 120, "maximum write pause")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *root == "" || *repo == "" || *password == "" || *kitParent == "" {
		return write(out, "usage: vaultops backup --root DIR --repository DIR --password-file FILE --kit-parent DIR", 2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	result, err := recovery.Backup(ctx, recovery.BackupOptions{
		Root: *root, ConfigPath: filepath.Join(*root, "config.json"), Repository: *repo,
		PasswordFile: *password, KitParent: *kitParent, PauseLimit: time.Duration(*pause) * time.Second,
	})
	if err != nil {
		return write(out, fmt.Sprintf("backup failed: %s", err), 1)
	}
	return write(out, fmt.Sprintf("Encrypted snapshot %s checked; recovery kit: %s. Clean-host restore remains unverified.", result.SnapshotID, result.KitPath), 0)
}

func runRestore(args []string, out io.Writer) int {
	flags := flag.NewFlagSet("restore", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	kit := flags.String("kit", "", "independent recovery kit")
	stage := flags.String("stage", "", "new private staging directory")
	repo := flags.String("repository", "", "repository mounted on this host")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *kit == "" || *stage == "" {
		return write(out, "usage: vaultops restore --kit DIR --stage NEW_DIR [--repository DIR]", 2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if err := recovery.Restore(ctx, recovery.RestoreOptions{KitPath: *kit, Stage: *stage, Repository: *repo}); err != nil {
		return write(out, fmt.Sprintf("restore failed: %s", err), 1)
	}
	return write(out, "Restore staged and integrity checked. The restored data is not serving. Review it, then run promote with explicit confirmation.", 0)
}

func runPromote(args []string, out io.Writer) int {
	flags := flag.NewFlagSet("promote", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stage := flags.String("stage", "", "verified staging directory")
	root := flags.String("root", "", "new deployment root")
	confirm := flags.String("confirm", "", "explicit promotion confirmation")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *stage == "" || *root == "" {
		return write(out, "usage: vaultops promote --stage DIR --root NEW_DIR --confirm promote-restored-vault", 2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := recovery.Promote(ctx, *stage, *root, *confirm, nil); err != nil {
		return write(out, fmt.Sprintf("promotion blocked: %s", err), 1)
	}
	return write(out, "Restored data promoted into the new root. Re-run plan and apply on this host before serving; source data remains intact.", 0)
}

func runBackupSchedule(args []string, out io.Writer) int {
	return runBackupScheduleWith(args, out, recovery.ScheduleBackup)
}

func runBackupScheduleWith(args []string, out io.Writer, schedule func(context.Context, recovery.ScheduleOptions) (string, error)) int {
	flags := flag.NewFlagSet("backup-schedule", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("root", "", "owned deployment root")
	repo := flags.String("repository", "", "local Restic repository")
	password := flags.String("password-file", "", "private Restic password file")
	kitParent := flags.String("kit-parent", "", "independent recovery kit directory")
	onCalendar := flags.String("on-calendar", "hourly", "systemd OnCalendar schedule")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *root == "" || *repo == "" || *password == "" || *kitParent == "" {
		return write(out, "usage: vaultops backup-schedule --root DIR --repository DIR --password-file FILE --kit-parent DIR [--on-calendar hourly]", 2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	timer, err := schedule(ctx, recovery.ScheduleOptions{
		Root: *root, Repository: *repo, PasswordFile: *password, KitParent: *kitParent, OnCalendar: *onCalendar,
	})
	if err != nil {
		return write(out, fmt.Sprintf("backup schedule failed: %s", err), 1)
	}
	return write(out, fmt.Sprintf("Scheduled backup timer %s enabled. Measured RPO and clean-host restore remain unverified until exercised.", timer), 0)
}
