package recovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScheduleBackupInstallsAndEnablesUnits(t *testing.T) {
	opts, _, _ := fixture(t)
	unitDir := t.TempDir()
	var cmds []string
	timer, err := ScheduleBackup(context.Background(), ScheduleOptions{
		Root:         opts.Root,
		Repository:   opts.Repository,
		PasswordFile: opts.PasswordFile,
		KitParent:    opts.KitParent,
		UnitDir:      unitDir,
		Binary:       "/usr/local/bin/vaultops",
		Run: func(_ context.Context, args ...string) ([]byte, error) {
			cmds = append(cmds, strings.Join(args, " "))
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("ScheduleBackup failed: %v", err)
	}
	if timer != "vaultops-home-backup.timer" {
		t.Fatalf("timer = %q, want vaultops-home-backup.timer", timer)
	}
	svcData, err := os.ReadFile(filepath.Join(unitDir, "vaultops-home-backup.service"))
	if err != nil || !strings.Contains(string(svcData), "/usr/local/bin/vaultops backup --root "+opts.Root) {
		t.Fatalf("unexpected service unit: %q (%v)", svcData, err)
	}
	timerData, err := os.ReadFile(filepath.Join(unitDir, "vaultops-home-backup.timer"))
	if err != nil || !strings.Contains(string(timerData), "OnCalendar=hourly") ||
		!strings.Contains(string(timerData), "Persistent=true") ||
		!strings.Contains(string(timerData), "RandomizedDelaySec=300") {
		t.Fatalf("unexpected timer unit: %q (%v)", timerData, err)
	}
	if len(cmds) != 2 || cmds[0] != "systemctl daemon-reload" || cmds[1] != "systemctl enable --now vaultops-home-backup.timer" {
		t.Fatalf("unexpected systemctl calls: %v", cmds)
	}

	// Idempotent update with custom schedule succeeds; unsafe existing unit is rejected.
	if _, err := ScheduleBackup(context.Background(), ScheduleOptions{
		Root: opts.Root, Repository: opts.Repository, PasswordFile: opts.PasswordFile,
		KitParent: opts.KitParent, OnCalendar: "daily", UnitDir: unitDir, Binary: "/usr/local/bin/vaultops",
		Run: func(context.Context, ...string) ([]byte, error) { return nil, nil },
	}); err != nil {
		t.Fatalf("ScheduleBackup update failed: %v", err)
	}
	timerData, _ = os.ReadFile(filepath.Join(unitDir, "vaultops-home-backup.timer"))
	if !strings.Contains(string(timerData), "OnCalendar=daily") {
		t.Fatalf("timer schedule not updated: %q", timerData)
	}
	if err := os.Chmod(filepath.Join(unitDir, "vaultops-home-backup.timer"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ScheduleBackup(context.Background(), ScheduleOptions{
		Root: opts.Root, Repository: opts.Repository, PasswordFile: opts.PasswordFile,
		KitParent: opts.KitParent, UnitDir: unitDir, Binary: "/usr/local/bin/vaultops",
		Run: func(context.Context, ...string) ([]byte, error) { return nil, nil },
	}); err == nil {
		t.Fatal("ScheduleBackup overwrote loose-permission unit")
	}
}

func TestScheduleBackupRejectsUnsafeInputsAndSystemdErrors(t *testing.T) {
	opts, _, _ := fixture(t)
	unitDir := t.TempDir()
	noop := func(context.Context, ...string) ([]byte, error) { return nil, nil }

	for _, tc := range []struct {
		name string
		mod  func(*ScheduleOptions)
	}{
		{"bad-calendar", func(o *ScheduleOptions) { o.OnCalendar = "hourly\nExecStart=/bin/sh" }},
		{"bad-path", func(o *ScheduleOptions) { o.Binary = "/usr/local/bin/vault ops" }},
		{"repo-inside-root", func(o *ScheduleOptions) { o.Repository = filepath.Join(opts.Root, "repo") }},
		{"missing-root", func(o *ScheduleOptions) { o.Root = filepath.Join(opts.Root, "missing") }},
		{"enable-fail", func(o *ScheduleOptions) {
			o.Run = func(_ context.Context, args ...string) ([]byte, error) {
				if len(args) > 1 && args[1] == "enable" {
					return nil, errors.New("enable failed")
				}
				return nil, nil
			}
		}},
		{"reload-fail", func(o *ScheduleOptions) {
			o.Run = func(_ context.Context, args ...string) ([]byte, error) {
				if len(args) > 1 && args[1] == "daemon-reload" {
					return nil, errors.New("reload failed")
				}
				return nil, nil
			}
		}},
	} {
		o := ScheduleOptions{
			Root: opts.Root, Repository: opts.Repository, PasswordFile: opts.PasswordFile,
			KitParent: opts.KitParent, UnitDir: unitDir, Binary: "/usr/local/bin/vaultops", Run: noop,
		}
		tc.mod(&o)
		if _, err := ScheduleBackup(context.Background(), o); err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
	}

	// Symlinked existing unit is rejected.
	symDir := t.TempDir()
	_ = os.Symlink("/tmp/target", filepath.Join(symDir, "vaultops-home-backup.service"))
	if _, err := ScheduleBackup(context.Background(), ScheduleOptions{
		Root: opts.Root, Repository: opts.Repository, PasswordFile: opts.PasswordFile,
		KitParent: opts.KitParent, UnitDir: symDir, Binary: "/usr/local/bin/vaultops", Run: noop,
	}); err == nil {
		t.Fatal("ScheduleBackup overwrote symlinked unit")
	}
}
