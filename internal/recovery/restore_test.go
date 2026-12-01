package recovery

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestRestoreRequiresExplicitPromotion(t *testing.T) {
	opts, _, restic := fixture(t)
	result, err := Backup(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(filepath.Dir(opts.Root), "staged")
	check := func(context.Context, string) error { return nil }
	if err := Restore(context.Background(), RestoreOptions{KitPath: result.KitPath, Stage: stage,
		Restic: restic, CheckDatabase: check}); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(filepath.Dir(opts.Root), "replacement")
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("restore served data without promotion")
	}
	if err := Promote(context.Background(), stage, root, "", check); err == nil {
		t.Fatal("promotion lacked confirmation")
	}
	if err := Promote(context.Background(), stage, root, PromotionConfirmation, check); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPromoted(context.Background(), root, check); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(opts.Root, "data", "db.sqlite3")); err != nil {
		t.Fatal("source data changed")
	}
}

func TestCorruptSnapshotCannotBeStagedOrPromoted(t *testing.T) {
	opts, _, restic := fixture(t)
	result, err := Backup(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restic.snapshot, "payload", "data", "db.sqlite3"), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(filepath.Dir(opts.Root), "staged")
	check := func(context.Context, string) error { return nil }
	if err := Restore(context.Background(), RestoreOptions{KitPath: result.KitPath, Stage: stage,
		Restic: restic, CheckDatabase: check}); err == nil {
		t.Fatal("corrupt snapshot accepted")
	}
	if _, err := os.Stat(stage); !os.IsNotExist(err) {
		t.Fatal("corrupt restore was left staged")
	}
}

func TestPromotedDataTamperFailsVerification(t *testing.T) {
	opts, _, restic := fixture(t)
	result, err := Backup(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(filepath.Dir(opts.Root), "staged")
	check := func(context.Context, string) error { return nil }
	if err := Restore(context.Background(), RestoreOptions{KitPath: result.KitPath, Stage: stage,
		Restic: restic, CheckDatabase: check}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "data", "attachments", "item"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(filepath.Dir(opts.Root), "replacement")
	if err := Promote(context.Background(), stage, root, PromotionConfirmation, check); err == nil {
		t.Fatal("tampered data promoted")
	}
}

func TestRestoreAndPromoteRejectTamperingAndExistingTarget(t *testing.T) {
	opts, _, restic := fixture(t)
	result, err := Backup(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(filepath.Dir(opts.Root), "staged")
	check := func(context.Context, string) error { return nil }

	restic.failCheck = true
	if err := Restore(context.Background(), RestoreOptions{KitPath: result.KitPath, Stage: stage,
		Restic: restic, CheckDatabase: check}); err == nil {
		t.Fatal("restore succeeded with failing repository check")
	}
	restic.failCheck = false

	if err := os.WriteFile(filepath.Join(restic.snapshot, "payload", "data", "unexpected"), []byte("extra"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Restore(context.Background(), RestoreOptions{KitPath: result.KitPath, Stage: stage,
		Restic: restic, CheckDatabase: check}); err == nil {
		t.Fatal("restore accepted unexpected file in snapshot")
	}
	if err := os.Remove(filepath.Join(restic.snapshot, "payload", "data", "unexpected")); err != nil {
		t.Fatal(err)
	}

	if err := Restore(context.Background(), RestoreOptions{KitPath: result.KitPath, Stage: stage,
		Restic: restic, CheckDatabase: check}); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(filepath.Dir(opts.Root), "existing")
	if err := os.Mkdir(existing, 0700); err != nil {
		t.Fatal(err)
	}
	if err := Promote(context.Background(), stage, existing, PromotionConfirmation, check); err == nil {
		t.Fatal("promote overwrote existing directory")
	}

	if err := os.WriteFile(filepath.Join(result.KitPath, "manifest.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Restore(context.Background(), RestoreOptions{KitPath: result.KitPath, Stage: filepath.Join(filepath.Dir(opts.Root), "staged2"),
		Restic: restic, CheckDatabase: check}); err == nil {
		t.Fatal("restore accepted tampered kit manifest")
	}

	if err := CheckSQLite(context.Background(), filepath.Join(opts.Root, "data", "db.sqlite3")); err == nil {
		t.Fatal("CheckSQLite accepted synthetic non-sqlite bytes")
	}
	if err := VerifyPromoted(context.Background(), t.TempDir(), check); err == nil {
		t.Fatal("VerifyPromoted accepted empty directory")
	}
	if err := VerifyPromoted(context.Background(), stage, func(context.Context, string) error { return os.ErrInvalid }); err == nil {
		t.Fatal("VerifyPromoted ignored database checker error")
	}
	if err := os.WriteFile(filepath.Join(stage, "config.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPromoted(context.Background(), stage, check); err == nil {
		t.Fatal("VerifyPromoted accepted invalid promoted config")
	}

	// Restore rejects relative paths, loose kit metadata/password perms, and missing/duplicate snapshot points.
	if err := Restore(context.Background(), RestoreOptions{KitPath: "relative", Stage: "/tmp/s", Restic: restic, CheckDatabase: check}); err == nil {
		t.Fatal("Restore accepted relative kit path")
	}
	kit2 := filepath.Join(filepath.Dir(opts.Root), "kit2")
	_ = os.Mkdir(kit2, 0700)
	if err := copyTree(context.Background(), result.KitPath, kit2); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(filepath.Join(kit2, "restic-password"), 0644)
	if err := Restore(context.Background(), RestoreOptions{KitPath: kit2, Stage: filepath.Join(filepath.Dir(opts.Root), "s2"), Restic: restic, CheckDatabase: check}); err == nil {
		t.Fatal("Restore accepted loose kit password file")
	}
	_ = os.Chmod(filepath.Join(kit2, "restic-password"), 0600)
	_ = os.Chmod(filepath.Join(kit2, "kit.json"), 0644)
	if err := Restore(context.Background(), RestoreOptions{KitPath: kit2, Stage: filepath.Join(filepath.Dir(opts.Root), "s3"), Restic: restic, CheckDatabase: check}); err == nil {
		t.Fatal("Restore accepted loose kit.json")
	}
	if _, err := findPoint(t.TempDir(), "0000"); err == nil {
		t.Fatal("findPoint succeeded on empty dir")
	}
	dupDir := t.TempDir()
	for _, sub := range []string{"a", "b"} {
		_ = os.Mkdir(filepath.Join(dupDir, sub), 0700)
		_ = copyFile(context.Background(), filepath.Join(result.KitPath, "manifest.json"), filepath.Join(dupDir, sub, "manifest.json"))
	}
	if _, err := findPoint(dupDir, ""); err == nil {
		t.Fatal("findPoint accepted invalid digest")
	}
	realHash, err := hashFile(filepath.Join(result.KitPath, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := findPoint(dupDir, realHash); err == nil {
		t.Fatal("findPoint accepted duplicate matching manifests")
	}
	if err := Restore(context.Background(), RestoreOptions{KitPath: result.KitPath, Stage: filepath.Join(filepath.Dir(opts.Root), "s4"),
		Restic: failRestoreRestic{restic}, CheckDatabase: check}); err == nil {
		t.Fatal("Restore ignored restic.Restore failure")
	}
	if err := Restore(context.Background(), RestoreOptions{KitPath: result.KitPath, Stage: filepath.Join(filepath.Dir(opts.Root), "s5"),
		Restic: restic, CheckDatabase: func(context.Context, string) error { return os.ErrInvalid }}); err == nil {
		t.Fatal("Restore ignored DB checker failure")
	}
}

type failRestoreRestic struct{ Restic }

func (f failRestoreRestic) Restore(context.Context, string, string, string, string) error {
	return os.ErrInvalid
}
