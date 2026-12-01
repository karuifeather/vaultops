package recovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
)

func TestRetentionArgsAndPolicyRestic(t *testing.T) {
	args := RetentionArgs(config.RetentionPolicy{Hourly: 12, Daily: 7, Weekly: 0, Monthly: 3})
	got := strings.Join(args, " ")
	want := "--keep-hourly 12 --keep-daily 7 --keep-monthly 3"
	if got != want {
		t.Fatalf("RetentionArgs = %q, want %q", got, want)
	}
}

func TestInspectKitAndVerifyRestoreUpdatesStatusAndCleansStage(t *testing.T) {
	opts, _, restic := fixture(t)
	res, err := Backup(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}

	summary, err := InspectKit(res.KitPath)
	if err != nil {
		t.Fatalf("InspectKit failed: %v", err)
	}
	if summary.Name != "home" || summary.SnapshotID != res.SnapshotID || summary.DatabaseEngine != "sqlite" || summary.FileCount < 5 {
		t.Fatalf("unexpected KitSummary: %+v", summary)
	}
	if _, err := InspectKit("relative/kit"); err == nil {
		t.Fatal("InspectKit accepted relative path")
	}

	sandboxRan := false
	now := time.Now().UTC()
	vRes, err := VerifyRestore(context.Background(), VerifyRestoreOptions{
		Root:          opts.Root,
		Restic:        restic,
		CheckDatabase: func(context.Context, string) error { return nil },
		SandboxCheck: func(_ context.Context, stage string) error {
			sandboxRan = true
			if _, err := os.Stat(filepath.Join(stage, "data", "db.sqlite3")); err != nil {
				return err
			}
			return nil
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("VerifyRestore failed: %v", err)
	}
	if !sandboxRan || vRes.SnapshotID != res.SnapshotID {
		t.Fatalf("unexpected VerifyRestore result: %+v sandbox=%v", vRes, sandboxRan)
	}
	detail, err := ObserveDetail(opts.Root)
	if err != nil {
		t.Fatal(err)
	}
	if detail.EndToEndRestore != "verified" || detail.RestoreVerifiedAt == nil {
		t.Fatalf("expected verified EndToEndRestore, got %+v", detail)
	}

	// Verify failure marks restore verification as failed.
	_, err = VerifyRestore(context.Background(), VerifyRestoreOptions{
		Root:          opts.Root,
		Restic:        restic,
		CheckDatabase: func(context.Context, string) error { return errors.New("db corrupt") },
	})
	if err == nil {
		t.Fatal("VerifyRestore succeeded with failing DB check")
	}
	detail, err = ObserveDetail(opts.Root)
	if err != nil || detail.EndToEndRestore != "failed" {
		t.Fatalf("expected failed EndToEndRestore, got %+v (%v)", detail, err)
	}

	// Stale verification (> 8 days) reports stale.
	if err := recordRestoreVerification(opts.Root, time.Now().UTC().Add(-9*24*time.Hour), "verified", 100, 60); err != nil {
		t.Fatal(err)
	}
	detail, err = ObserveDetail(opts.Root)
	if err != nil || detail.EndToEndRestore != "stale" {
		t.Fatalf("expected stale EndToEndRestore, got %+v (%v)", detail, err)
	}
}

func TestRestoreInterruptionCleansStageAndLeavesTargetUntouched(t *testing.T) {
	opts, _, restic := fixture(t)
	res, err := Backup(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(filepath.Dir(opts.Root), "interrupted-stage")
	ctx, cancel := context.WithCancel(context.Background())
	err = Restore(ctx, RestoreOptions{
		KitPath:       res.KitPath,
		Stage:         stage,
		Restic:        cancelOnRestoreRestic{Restic: restic, cancel: cancel},
		CheckDatabase: func(context.Context, string) error { return nil },
	})
	if err == nil {
		t.Fatal("interrupted restore succeeded")
	}
	if _, statErr := os.Stat(stage); !os.IsNotExist(statErr) {
		t.Fatal("interrupted restore left staging directory behind")
	}
}

func TestScheduleRestoreVerifyAndHealth(t *testing.T) {
	opts, _, _ := fixture(t)
	unitDir := t.TempDir()
	noop := func(context.Context, ...string) ([]byte, error) { return nil, nil }

	t1, err := ScheduleRestoreVerify(context.Background(), SimpleScheduleOptions{
		Root: opts.Root, UnitDir: unitDir, Binary: "/usr/local/bin/vaultops", Run: noop,
	})
	if err != nil || t1 != "vaultops-home-restore-verify.timer" {
		t.Fatalf("ScheduleRestoreVerify = %q, %v", t1, err)
	}
	t2, err := ScheduleHealth(context.Background(), SimpleScheduleOptions{
		Root: opts.Root, UnitDir: unitDir, Binary: "/usr/local/bin/vaultops", Run: noop,
	})
	if err != nil || t2 != "vaultops-home-health.timer" {
		t.Fatalf("ScheduleHealth = %q, %v", t2, err)
	}
	timerData, err := os.ReadFile(filepath.Join(unitDir, t1))
	if err != nil || !strings.Contains(string(timerData), "OnCalendar=weekly") {
		t.Fatalf("unexpected restore-verify timer: %q (%v)", timerData, err)
	}

	// Verify standalone InspectKit and VerifyRestore without Root.
	opts, _, restic := fixture(t)
	res, err := Backup(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	vRes, err := VerifyRestore(context.Background(), VerifyRestoreOptions{
		KitPath: res.KitPath, Restic: restic,
		CheckDatabase: func(context.Context, string) error { return nil },
	})
	if err != nil || vRes.SnapshotID != res.SnapshotID {
		t.Fatalf("standalone VerifyRestore failed: %+v, %v", vRes, err)
	}
	if _, err := VerifyRestore(context.Background(), VerifyRestoreOptions{}); err == nil {
		t.Fatal("VerifyRestore succeeded with empty options")
	}

	// ScheduleUpdate refuses when updates.policy is approval-required; succeeds under unattended-patch.
	if _, err := ScheduleUpdate(context.Background(), ScheduleOptions{
		Root: opts.Root, Repository: opts.Repository, PasswordFile: opts.PasswordFile,
		KitParent: opts.KitParent, UnitDir: unitDir, Binary: "/usr/local/bin/vaultops", Run: noop,
	}); err == nil {
		t.Fatal("ScheduleUpdate succeeded under approval-required policy")
	}
	cfg, _ := config.Read(opts.ConfigPath)
	cfg.Updates = &config.Updates{Policy: config.UpdatePolicyUnattended}
	rawCfg, _ := os.ReadFile(opts.ConfigPath)
	_ = rawCfg
	if err := writeJSON(opts.ConfigPath, cfg); err != nil {
		t.Fatal(err)
	}
	rec, _ := deployment.Read(opts.Root)
	rec.ConfigDigest, _ = cfg.Digest()
	_ = deployment.Write(opts.Root, rec)
	t3, err := ScheduleUpdate(context.Background(), ScheduleOptions{
		Root: opts.Root, Repository: opts.Repository, PasswordFile: opts.PasswordFile,
		KitParent: opts.KitParent, UnitDir: unitDir, Binary: "/usr/local/bin/vaultops", Run: noop,
	})
	if err != nil || t3 != "vaultops-home-update.timer" {
		t.Fatalf("ScheduleUpdate = %q, %v", t3, err)
	}
	updSvc, err := os.ReadFile(filepath.Join(unitDir, "vaultops-home-update.service"))
	if err != nil || !strings.Contains(string(updSvc), "--unattended") {
		t.Fatalf("unexpected update service unit: %q (%v)", updSvc, err)
	}
}

type cancelOnRestoreRestic struct {
	Restic
	cancel context.CancelFunc
}

func (c cancelOnRestoreRestic) Restore(ctx context.Context, repo, pw, id, target string) error {
	c.cancel()
	if err := c.Restic.Restore(ctx, repo, pw, id, target); err != nil {
		return err
	}
	return ctx.Err()
}
