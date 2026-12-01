package main

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"vaultops.local/foundation/internal/recovery"
)

func TestRecoveryCLIFlagsAndErrors(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"backup"}, 2, "usage: vaultops backup"},
		{[]string{"backup-schedule"}, 2, "usage: vaultops backup-schedule"},
		{[]string{"restore"}, 2, "usage: vaultops restore"},
		{[]string{"promote"}, 2, "usage: vaultops promote"},
		{[]string{"backup", "--root", filepath.Join(dir, "missing"), "--repository", dir, "--password-file", filepath.Join(dir, "pw"), "--kit-parent", dir}, 1, "backup failed:"},
		{[]string{"backup-schedule", "--root", filepath.Join(dir, "missing"), "--repository", dir, "--password-file", filepath.Join(dir, "pw"), "--kit-parent", dir}, 1, "backup schedule failed:"},
		{[]string{"restore", "--kit", filepath.Join(dir, "missing"), "--stage", filepath.Join(dir, "stage")}, 1, "restore failed:"},
		{[]string{"promote", "--stage", filepath.Join(dir, "stage"), "--root", filepath.Join(dir, "new"), "--confirm", "wrong"}, 1, "promotion blocked:"},
	} {
		var out bytes.Buffer
		if code := run(tc.args, &out); code != tc.code || !strings.Contains(out.String(), tc.want) {
			t.Errorf("run(%q) = %d %q, want %d containing %q", tc.args, code, out.String(), tc.code, tc.want)
		}
	}
}

func TestBackupScheduleCLIWithStub(t *testing.T) {
	var out bytes.Buffer
	code := runBackupScheduleWith(
		[]string{"--root", "/srv/home", "--repository", "/mnt/repo", "--password-file", "/etc/pw", "--kit-parent", "/mnt/kits", "--on-calendar", "hourly"},
		&out,
		func(_ context.Context, opts recovery.ScheduleOptions) (string, error) {
			if opts.OnCalendar != "hourly" {
				return "", errors.New("unexpected schedule")
			}
			return "vaultops-home-backup.timer", nil
		},
	)
	if code != 0 || !strings.Contains(out.String(), "vaultops-home-backup.timer") {
		t.Fatalf("runBackupScheduleWith() = %d %q", code, out.String())
	}
}
