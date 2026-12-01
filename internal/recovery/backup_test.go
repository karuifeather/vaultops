package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
)

type fakeService struct {
	stops, starts int
	cancel        context.CancelFunc
}

func (s *fakeService) Stop(context.Context, string, string) error {
	s.stops++
	if s.cancel != nil {
		s.cancel()
	}
	return nil
}
func (s *fakeService) Start(context.Context, string, string) error { s.starts++; return nil }

type fakeRestic struct {
	snapshot                          string
	failBackup, failCheck, failRetain bool
}

func (r *fakeRestic) Backup(ctx context.Context, repo, _, source, _ string) (string, error) {
	if r.failBackup {
		return "", errors.New("backup failed")
	}
	r.snapshot = filepath.Join(repo, "saved-point")
	if err := os.Mkdir(r.snapshot, 0700); err != nil {
		return "", err
	}
	if err := copyTree(ctx, source, r.snapshot); err != nil {
		return "", err
	}
	return strings.Repeat("a", 64), nil
}
func (r *fakeRestic) Check(context.Context, string, string) error {
	if r.failCheck {
		return errors.New("repository corrupt")
	}
	return nil
}
func (r *fakeRestic) Retain(context.Context, string, string, string) error {
	if r.failRetain {
		return errors.New("retention failed")
	}
	return nil
}
func (r *fakeRestic) Restore(ctx context.Context, _, _, _, target string) error {
	dest := filepath.Join(target, "nested", "saved-point")
	if err := os.MkdirAll(dest, 0700); err != nil {
		return err
	}
	return copyTree(ctx, r.snapshot, dest)
}

func fixture(t *testing.T) (BackupOptions, *fakeService, *fakeRestic) {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "owned")
	if err := deployment.PrepareRoot(root); err != nil {
		t.Fatal(err)
	}
	c, err := config.NewLocal("home")
	if err != nil {
		t.Fatal(err)
	}
	configData, _ := json.Marshal(c)
	configPath := filepath.Join(root, "config.json")
	if err := os.WriteFile(configPath, append(configData, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	record := deployment.Record{
		Name: "home", ConfigDigest: deployment.Digest(configData),
		ImageDigest: "sha256:" + strings.Repeat("a", 64), ResticDigest: "sha256:" + strings.Repeat("b", 64),
		Policy: networkpolicy.Spec{Name: "home", Private: netip.MustParsePrefix("10.80.0.0/23"),
			LAN: netip.MustParsePrefix("192.168.40.0/24"), LANAddress: netip.MustParseAddr("192.168.40.10"), LANDevice: "eth0"},
		Phase: "applied",
	}
	if err := deployment.Write(root, record); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"data/db.sqlite3": "synthetic sqlite bytes", "data/attachments/item": "synthetic attachment",
		"caddy-data/caddy/pki/authorities/local/root.crt": "synthetic certificate",
		"caddy-data/caddy/pki/authorities/local/root.key": "synthetic key", "Caddyfile": "synthetic TLS config",
	}
	for path, contents := range files {
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	repo, kitParent := filepath.Join(base, "repo"), filepath.Join(base, "kits")
	for _, path := range []string{repo, kitParent} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	password := filepath.Join(base, "password")
	if err := os.WriteFile(password, []byte("synthetic-password"), 0600); err != nil {
		t.Fatal(err)
	}
	service, restic := &fakeService{}, &fakeRestic{}
	return BackupOptions{Root: root, ConfigPath: configPath, Repository: repo,
		PasswordFile: password, KitParent: kitParent, PauseLimit: time.Minute,
		Service: service, Restic: restic, CheckDatabase: func(context.Context, string) error { return nil }}, service, restic
}

func TestBackupRestartsAndCreatesIndependentKit(t *testing.T) {
	opts, service, restic := fixture(t)
	result, err := Backup(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if service.stops != 1 || service.starts != 1 {
		t.Fatalf("pause/restart = %d/%d", service.stops, service.starts)
	}
	if !strings.HasPrefix(result.KitPath, opts.KitParent) || inside(opts.Root, result.KitPath) {
		t.Fatal("kit is not independent")
	}
	if restic.snapshot == "" {
		t.Fatal("snapshot missing")
	}
	status, err := Observe(opts.Root)
	if err != nil || !strings.Contains(status, "restore not verified") {
		t.Fatalf("status %q: %v", status, err)
	}
}

func TestFailedBackupRestartsAndDoesNotPublishKit(t *testing.T) {
	opts, service, restic := fixture(t)
	restic.failBackup = true
	if _, err := Backup(context.Background(), opts); err == nil {
		t.Fatal("failed backup accepted")
	}
	if service.stops != 1 || service.starts != 1 {
		t.Fatal("vault was not restarted")
	}
	entries, err := os.ReadDir(opts.KitParent)
	if err != nil || len(entries) != 0 {
		t.Fatal("failed backup published a kit")
	}
	status, err := Observe(opts.Root)
	if err != nil || status != "unknown" {
		t.Fatalf("status %q: %v", status, err)
	}
}

func TestInterruptedCaptureRestartsWithoutPublishing(t *testing.T) {
	opts, service, _ := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	service.cancel = cancel
	if _, err := Backup(ctx, opts); err == nil {
		t.Fatal("interrupted capture accepted")
	}
	if service.stops != 1 || service.starts != 1 {
		t.Fatal("interrupted capture did not restart services")
	}
	entries, err := os.ReadDir(opts.KitParent)
	if err != nil || len(entries) != 0 {
		t.Fatal("interrupted capture published a kit")
	}
}

func TestFailedCheckRetentionStaleObserveAndPathGuards(t *testing.T) {
	opts, service, restic := fixture(t)
	restic.failCheck = true
	if _, err := Backup(context.Background(), opts); err == nil {
		t.Fatal("failed check accepted")
	}
	if service.stops != 1 || service.starts != 1 {
		t.Fatal("failed check did not restart services")
	}
	if entries, err := os.ReadDir(opts.KitParent); err != nil || len(entries) != 0 {
		t.Fatal("failed check published a kit")
	}
	if status, err := Observe(opts.Root); err != nil || status != "unknown" {
		t.Fatalf("status %q: %v", status, err)
	}

	restic.failCheck = false
	_ = os.RemoveAll(restic.snapshot)
	restic.failRetain = true
	if _, err := Backup(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "retention failed") {
		t.Fatalf("failed retention error = %v", err)
	}
	if status, err := Observe(opts.Root); err != nil || status != "verified snapshot; retention failed" {
		t.Fatalf("retention failure status = %q (%v)", status, err)
	}

	stale := backupEvidence{
		SnapshotID: strings.Repeat("a", 64), KitPath: opts.KitParent,
		CheckedAt: time.Now().UTC().Add(-3 * time.Hour), Retention: "succeeded",
	}
	if err := recordBackup(opts.Root, stale); err != nil {
		t.Fatal(err)
	}
	if status, err := Observe(opts.Root); err != nil || status != "stale verified snapshot; restore not verified" {
		t.Fatalf("stale status = %q (%v)", status, err)
	}

	pending := backupEvidence{
		SnapshotID: strings.Repeat("a", 64), KitPath: opts.KitParent,
		CheckedAt: time.Now().UTC(), Retention: "pending",
	}
	if err := recordBackup(opts.Root, pending); err != nil {
		t.Fatal(err)
	}
	if status, err := Observe(opts.Root); err != nil || status != "verified snapshot; retention pending" {
		t.Fatalf("pending retention status = %q (%v)", status, err)
	}

	badRepo := opts
	badRepo.Repository = filepath.Join(opts.Root, "inside-repo")
	if _, err := Backup(context.Background(), badRepo); err == nil {
		t.Fatal("repository inside root accepted")
	}
	badPass := opts
	badPass.PasswordFile = filepath.Join(opts.Root, "inside-pass")
	if err := os.WriteFile(badPass.PasswordFile, []byte("pw"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Backup(context.Background(), badPass); err == nil {
		t.Fatal("password file inside root accepted")
	}
	badPause := opts
	badPause.PauseLimit = 3 * time.Minute
	if _, err := Backup(context.Background(), badPause); err == nil {
		t.Fatal("excessive pause limit accepted")
	}
	if err := os.Chmod(opts.PasswordFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Backup(context.Background(), opts); err == nil {
		t.Fatal("world-readable password file accepted")
	}
	_ = os.Chmod(opts.PasswordFile, 0600)

	badCfg := opts
	c2, _ := config.NewLocal("other")
	c2Bytes, _ := json.Marshal(c2)
	_ = os.WriteFile(opts.ConfigPath, c2Bytes, 0600)
	if _, err := Backup(context.Background(), badCfg); err == nil {
		t.Fatal("Backup accepted modified config")
	}

	// Password file inside root, failing DB check, and failing service Stop/Start are rejected cleanly.
	pwInside := opts
	pwInside.PasswordFile = filepath.Join(opts.Root, "state", "pw")
	_ = os.WriteFile(pwInside.PasswordFile, []byte("pw"), 0600)
	if _, err := Backup(context.Background(), pwInside); err == nil {
		t.Fatal("Backup accepted password file inside root")
	}

	opts2, _, _ := fixture(t)
	opts2.CheckDatabase = func(context.Context, string) error { return errors.New("corrupt db") }
	if _, err := Backup(context.Background(), opts2); err == nil {
		t.Fatal("Backup ignored database check failure")
	}

	opts3, _, _ := fixture(t)
	opts3.Service = &failService{}
	if _, err := Backup(context.Background(), opts3); err == nil || !strings.Contains(err.Error(), "restart failed") {
		t.Fatalf("expected joined restart error, got: %v", err)
	}
}

type failService struct{}

func (*failService) Stop(context.Context, string, string) error  { return errors.New("stop err") }
func (*failService) Start(context.Context, string, string) error { return errors.New("start err") }
