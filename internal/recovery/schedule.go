package recovery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"vaultops.local/foundation/internal/deployment"
)

var (
	unitSafePath   = regexp.MustCompile(`^/[a-zA-Z0-9/_.-]+$`)
	calendarSafety = regexp.MustCompile(`^[a-zA-Z0-9:*_,./ -]{1,64}$`)
)

type ScheduleOptions struct {
	Root         string
	Repository   string
	PasswordFile string
	KitParent    string
	OnCalendar   string
	UnitDir      string
	Binary       string
	Run          func(context.Context, ...string) ([]byte, error)
}

// BackupUnits renders the systemd service and timer units for scheduled backups.
func BackupUnits(name, binary string, opts ScheduleOptions) (serviceName, service, timerName, timer string, err error) {
	onCalendar := strings.TrimSpace(opts.OnCalendar)
	if onCalendar == "" {
		onCalendar = "hourly"
	}
	if !calendarSafety.MatchString(onCalendar) {
		return "", "", "", "", errors.New("systemd OnCalendar schedule contains unsupported characters")
	}
	for _, p := range []string{binary, opts.Root, opts.Repository, opts.PasswordFile, opts.KitParent} {
		if !unitSafePath.MatchString(p) || filepath.Clean(p) != p {
			return "", "", "", "", errors.New("systemd backup unit paths contain unsupported characters")
		}
	}
	serviceName = "vaultops-" + name + "-backup.service"
	timerName = "vaultops-" + name + "-backup.timer"
	service = fmt.Sprintf(`[Unit]
Description=Run VaultOps encrypted backup for %s
Requires=docker.service
After=docker.service

[Service]
Type=oneshot
ExecStart=%s backup --root %s --repository %s --password-file %s --kit-parent %s
`, name, binary, opts.Root, opts.Repository, opts.PasswordFile, opts.KitParent)
	timer = fmt.Sprintf(`[Unit]
Description=Scheduled VaultOps encrypted backup for %s

[Timer]
OnCalendar=%s
Persistent=true
RandomizedDelaySec=300
Unit=%s

[Install]
WantedBy=timers.target
`, name, onCalendar, serviceName)
	return serviceName, service, timerName, timer, nil
}

// ScheduleBackup validates an applied deployment and backup paths, installs
// the systemd backup service and timer, reloads systemd, and enables the timer.
func ScheduleBackup(ctx context.Context, opts ScheduleOptions) (string, error) {
	record, err := deployment.Read(opts.Root)
	if err != nil {
		return "", fmt.Errorf("cannot read owned deployment: %w", err)
	}
	if record.Phase != "applied" {
		return "", errors.New("deployment is not applied")
	}
	if err := validateBackupPaths(BackupOptions{
		Root: opts.Root, Repository: opts.Repository,
		PasswordFile: opts.PasswordFile, KitParent: opts.KitParent,
	}); err != nil {
		return "", err
	}
	binary := opts.Binary
	if binary == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", err
		}
		binary, err = filepath.EvalSymlinks(exe)
		if err != nil {
			return "", err
		}
	}
	serviceName, service, timerName, timer, err := BackupUnits(record.Name, binary, opts)
	if err != nil {
		return "", err
	}
	unitDir := opts.UnitDir
	if unitDir == "" {
		unitDir = "/etc/systemd/system"
	}
	for name, content := range map[string]string{serviceName: service, timerName: timer} {
		if err := writePrivateUnit(filepath.Join(unitDir, name), content); err != nil {
			return "", err
		}
	}
	run := opts.Run
	if run == nil {
		run = func(ctx context.Context, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, args[0], args[1:]...).Output()
		}
	}
	if _, err := run(ctx, "systemctl", "daemon-reload"); err != nil {
		return "", errors.New("cannot reload systemd units")
	}
	if _, err := run(ctx, "systemctl", "enable", "--now", timerName); err != nil {
		return "", errors.New("cannot enable backup timer")
	}
	return timerName, nil
}

func writePrivateUnit(path, content string) error {
	if _, err := os.Lstat(path); err == nil {
		if _, err := privateRead(path); err != nil {
			return errors.New("existing systemd backup unit is unsafe")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".vaultops-unit-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	if _, err := io.WriteString(file, content); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	// Verify final file mode/ownership on disk.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return errors.New("systemd backup unit is unsafe")
	}
	return nil
}
