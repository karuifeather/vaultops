package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"vaultops.local/foundation/internal/recovery"
)

var restoreVerifyHelp = cmdHelp{
	summary: "Run an isolated end-to-end restore verification drill without modifying live data",
	usage:   "usage: vaultops restore-verify [--root DIR] [--kit DIR] [--repository DIR|s3:URL] [--credentials-file FILE] [--remote-password-file FILE] [--json]",
	example: "sudo vaultops restore-verify --root /srv/vaultops/home",
}

var restoreVerifyScheduleHelp = cmdHelp{
	summary: "Install and enable a systemd timer for recurring restore verification drills",
	usage:   "usage: vaultops restore-verify-schedule --root DIR [--on-calendar weekly]",
	example: "sudo vaultops restore-verify-schedule --root /srv/vaultops/home --on-calendar weekly",
}

var kitInspectHelp = cmdHelp{
	summary: "Inspect and validate an independent recovery kit without original host state",
	usage:   "usage: vaultops kit-inspect --kit DIR [--json]",
	example: "vaultops kit-inspect --kit /mnt/backup/kits/home-SNAPSHOT",
}

func runRestoreVerifyStreams(args []string, s streams) int {
	return runRestoreVerifyWith(args, s, recovery.VerifyRestore)
}

func runRestoreVerifyWith(args []string, s streams, verify func(context.Context, recovery.VerifyRestoreOptions) (recovery.VerifyRestoreResult, error)) int {
	flags := flag.NewFlagSet("restore-verify", flag.ContinueOnError)
	root := flags.String("root", "", "deployment root (uses latest recorded kit if --kit omitted)")
	kit := flags.String("kit", "", "independent recovery kit directory")
	repo := flags.String("repository", "", "override repository path or s3: URL")
	creds := flags.String("credentials-file", "", "private S3/R2 credentials env file")
	remotePW := flags.String("remote-password-file", "", "separate remote Restic password file")
	jsonOut := flags.Bool("json", false, "output JSON")
	if done, code := parseFlags(flags, args, restoreVerifyHelp, map[string]bool{}, s); done {
		return code
	}
	if *root == "" && *kit == "" {
		return writeUsageError(s.err, "restore-verify", "either --root or --kit is required", restoreVerifyHelp.usage)
	}
	if !*jsonOut {
		stepProgress(s.out, "Running isolated restore verification in private temporary stage...")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	res, err := verify(ctx, recovery.VerifyRestoreOptions{
		Root: *root, KitPath: *kit, Repository: *repo,
		RemoteCredentialsFile: *creds, RemotePasswordFile: *remotePW,
	})
	if err != nil {
		return write(s.err, fmt.Sprintf("restore verification failed: %s", err), 1)
	}
	if *jsonOut {
		raw, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return 1
		}
		return write(s.out, string(raw), 0)
	}
	return write(s.out, fmt.Sprintf("Isolated restore verified for snapshot %s (engine=%s, rpo=%ds, rto=%dms).",
		res.SnapshotID, res.DatabaseEngine, res.SnapshotAgeSeconds, res.DurationMS), 0)
}

func runRestoreVerifyScheduleStreams(args []string, s streams) int {
	return runRestoreVerifyScheduleWith(args, s, recovery.ScheduleRestoreVerify)
}

func runRestoreVerifyScheduleWith(args []string, s streams, schedule func(context.Context, recovery.SimpleScheduleOptions) (string, error)) int {
	flags := flag.NewFlagSet("restore-verify-schedule", flag.ContinueOnError)
	root := flags.String("root", "", "owned deployment root")
	onCalendar := flags.String("on-calendar", "weekly", "systemd OnCalendar schedule")
	if done, code := parseFlags(flags, args, restoreVerifyScheduleHelp, map[string]bool{"root": true}, s); done {
		return code
	}
	if !requireFlags(s, "restore-verify-schedule", restoreVerifyScheduleHelp.usage, reqFlag{"root", *root}) {
		return 2
	}
	if os.Geteuid() != 0 && schedule == nil {
		return write(s.err, "restore-verify-schedule requires root privileges", 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	timer, err := schedule(ctx, recovery.SimpleScheduleOptions{Root: *root, OnCalendar: *onCalendar})
	if err != nil {
		return write(s.err, fmt.Sprintf("restore-verify schedule failed: %s", err), 1)
	}
	return write(s.out, fmt.Sprintf("Scheduled restore verification timer %s enabled (%s).", timer, *onCalendar), 0)
}

func runKitInspectStreams(args []string, s streams) int {
	flags := flag.NewFlagSet("kit-inspect", flag.ContinueOnError)
	kit := flags.String("kit", "", "independent recovery kit directory")
	jsonOut := flags.Bool("json", false, "output JSON")
	if done, code := parseFlags(flags, args, kitInspectHelp, map[string]bool{"kit": true}, s); done {
		return code
	}
	if !requireFlags(s, "kit-inspect", kitInspectHelp.usage, reqFlag{"kit", *kit}) {
		return 2
	}
	summary, err := recovery.InspectKit(*kit)
	if err != nil {
		return write(s.err, fmt.Sprintf("kit inspection failed: %s", err), 1)
	}
	if *jsonOut {
		raw, err := json.MarshalIndent(summary, "", "  ")
		if err != nil {
			return 1
		}
		return write(s.out, string(raw), 0)
	}
	return write(s.out, fmt.Sprintf("Recovery kit %s (snapshot=%s, engine=%s, files=%d, age=%ds, repo=%s)\nNext (clean-host restore):\n  vaultops restore --kit %s --repository %s --stage /srv/vaultops/staged-%s",
		summary.Name, summary.SnapshotID, summary.DatabaseEngine, summary.FileCount, summary.AgeSeconds, summary.Repository, *kit, summary.Repository, summary.Name), 0)
}
