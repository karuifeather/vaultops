package recovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaultops.local/foundation/internal/deployment"
)

func TestCommandResticIsolationAndOperations(t *testing.T) {
	digest := "sha256:" + strings.Repeat("b", 64)
	var seen [][]string
	r := CommandRestic{
		ImageDigest: digest,
		Run: func(_ context.Context, args ...string) ([]byte, error) {
			seen = append(seen, args)
			if args[len(args)-1] == "/snapshot" {
				return []byte(`{"message_type":"status"}` + "\n" + `{"message_type":"summary","snapshot_id":"` + strings.Repeat("c", 64) + `"}` + "\n"), nil
			}
			return nil, nil
		},
	}
	id, err := r.Backup(context.Background(), "/mnt/repo", "/etc/pw", "/tmp/stage", "vaultops-home")
	if err != nil || id != strings.Repeat("c", 64) {
		t.Fatalf("Backup() = %q, %v", id, err)
	}
	if err := r.Check(context.Background(), "/mnt/repo", "/etc/pw"); err != nil {
		t.Fatal(err)
	}
	if err := r.Retain(context.Background(), "/mnt/repo", "/etc/pw", "vaultops-home"); err != nil {
		t.Fatal(err)
	}
	if err := r.Restore(context.Background(), "/mnt/repo", "/etc/pw", id, "/tmp/restore"); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 4 {
		t.Fatalf("expected 4 restic invocations, got %d", len(seen))
	}
	first := strings.Join(seen[0], " ")
	for _, want := range []string{"--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges", "ghcr.io/restic/restic@" + digest} {
		if !strings.Contains(first, want) {
			t.Errorf("restic command missing %q: %s", want, first)
		}
	}

	// Reject bad digest, unsafe mount path, bad snapshot id, and missing summary.
	bad := CommandRestic{ImageDigest: "latest", Run: r.Run}
	if err := bad.Check(context.Background(), "/mnt/repo", "/etc/pw"); err == nil {
		t.Fatal("accepted unpinned digest")
	}
	if err := r.Check(context.Background(), "/mnt/repo with space", "/etc/pw"); err == nil {
		t.Fatal("accepted unsafe mount path")
	}
	if err := r.Restore(context.Background(), "/mnt/repo", "/etc/pw", "../bad", "/tmp/restore"); err == nil {
		t.Fatal("accepted invalid snapshot id")
	}
	r.Run = func(context.Context, ...string) ([]byte, error) { return []byte("{}\n"), nil }
	if _, err := r.Backup(context.Background(), "/mnt/repo", "/etc/pw", "/tmp/stage", "tag"); err == nil {
		t.Fatal("accepted backup output without summary id")
	}
	r.Run = func(context.Context, ...string) ([]byte, error) { return nil, errors.New("exit 1") }
	if err := r.Check(context.Background(), "/mnt/repo", "/etc/pw"); err == nil {
		t.Fatal("ignored restic command failure")
	}
}

func TestTailWriterCapsSize(t *testing.T) {
	var w tailWriter
	chunk := make([]byte, (1<<20)+128)
	for i := range chunk {
		chunk[i] = 'x'
	}
	chunk[len(chunk)-1] = 'z'
	if _, err := w.Write(chunk); err != nil {
		t.Fatal(err)
	}
	if len(w.data) != 1<<20 || w.data[len(w.data)-1] != 'z' {
		t.Fatalf("tailWriter len=%d tail=%q", len(w.data), w.data[len(w.data)-1])
	}
}

func TestObserveEdgeStatesAndCopyGuards(t *testing.T) {
	opts, _, _ := fixture(t)
	if status, err := Observe(opts.Root); err != nil || status != "unknown" {
		t.Fatalf("empty status = %q, %v", status, err)
	}
	pending := backupEvidence{
		SnapshotID: strings.Repeat("a", 64), KitPath: opts.KitParent,
		CheckedAt: time.Now().UTC(), Retention: "pending",
	}
	if err := recordBackup(opts.Root, pending); err != nil {
		t.Fatal(err)
	}
	if status, err := Observe(opts.Root); err != nil || status != "verified snapshot; retention pending" {
		t.Fatalf("pending status = %q, %v", status, err)
	}
	pending.KitPath = filepath.Join(opts.KitParent, "missing-kit")
	_ = recordBackup(opts.Root, pending)
	if status, err := Observe(opts.Root); err == nil || status != "unknown" {
		t.Fatalf("missing kit status = %q, %v", status, err)
	}

	src, dst := t.TempDir(), t.TempDir()
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "sym")); err != nil {
		t.Fatal(err)
	}
	if err := copyTree(context.Background(), src, dst); err == nil {
		t.Fatal("copyTree copied symlink")
	}
	if _, err := makeManifest(context.Background(), t.TempDir(), "home", "sha256:"+strings.Repeat("a", 64)); err == nil {
		t.Fatal("makeManifest accepted empty directory")
	}

	var composeArgs [][]string
	cs := ComposeService{Run: func(_ context.Context, args ...string) error {
		composeArgs = append(composeArgs, args)
		return nil
	}}
	if err := cs.Stop(context.Background(), "/srv/home", "home"); err != nil {
		t.Fatal(err)
	}
	if err := cs.Start(context.Background(), "/srv/home", "home"); err != nil {
		t.Fatal(err)
	}
	if len(composeArgs) != 2 || !strings.Contains(strings.Join(composeArgs[0], " "), "stop -t 10 proxy vault") ||
		!strings.Contains(strings.Join(composeArgs[1], " "), "start vault proxy") {
		t.Fatalf("unexpected ComposeService args: %v", composeArgs)
	}

	// Backup rejects non-applied deployment and invalid snapshot ID from restic.
	opts2, _, _ := fixture(t)
	opts2.Restic = badIDRest{}
	if _, err := Backup(context.Background(), opts2); err == nil {
		t.Fatal("Backup accepted invalid snapshot ID")
	}
	opts3, _, _ := fixture(t)
	_ = os.Remove(filepath.Join(opts3.Root, "state", "deployment.json"))
	if _, err := Backup(context.Background(), opts3); err == nil {
		t.Fatal("Backup succeeded without deployment record")
	}

	// Observe rejects corrupt and incomplete backup evidence.
	if err := os.WriteFile(filepath.Join(opts.Root, "state", "backup.json"), []byte("{bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if status, err := Observe(opts.Root); err == nil || status != "unknown" {
		t.Fatalf("corrupt backup.json = %q, %v", status, err)
	}
	_ = recordBackup(opts.Root, backupEvidence{SnapshotID: "bad"})
	if status, err := Observe(opts.Root); err == nil || status != "unknown" {
		t.Fatalf("incomplete backup.json = %q, %v", status, err)
	}

	// Backup rejects pending deployment, zero pause limit, and existing kit directory.
	optsPending, _, _ := fixture(t)
	rec, _ := deployment.Read(optsPending.Root)
	rec.Phase = "pending"
	_ = deployment.Write(optsPending.Root, rec)
	if _, err := Backup(context.Background(), optsPending); err == nil {
		t.Fatal("Backup succeeded on pending deployment")
	}
	optsZero, _, _ := fixture(t)
	optsZero.PauseLimit = 0
	if _, err := Backup(context.Background(), optsZero); err == nil {
		t.Fatal("Backup accepted zero pause limit")
	}
	optsExist, _, _ := fixture(t)
	_ = os.Mkdir(filepath.Join(optsExist.KitParent, "home-"+strings.Repeat("a", 64)), 0700)
	if _, err := Backup(context.Background(), optsExist); err == nil {
		t.Fatal("Backup overwrote existing kit directory")
	}

	if err := Restore(context.Background(), RestoreOptions{KitPath: "/tmp/k", Stage: "/tmp/s", Repository: "relative"}); err == nil {
		t.Fatal("Restore accepted relative repository")
	}
	if err := verifyManifest(context.Background(), t.TempDir(), manifest{}); err == nil {
		t.Fatal("verifyManifest accepted empty manifest")
	}
	sym := filepath.Join(t.TempDir(), "sym")
	_ = os.Symlink("/etc/passwd", sym)
	if _, err := hashFile(sym); err == nil {
		t.Fatal("hashFile hashed symlink")
	}
	if err := writeJSON(filepath.Join(t.TempDir(), "missing", "f.json"), map[string]int{"a": 1}); err == nil {
		t.Fatal("writeJSON succeeded in missing dir")
	}
	if err := copyFile(context.Background(), sym, filepath.Join(t.TempDir(), "out")); err == nil {
		t.Fatal("copyFile copied symlink")
	}
	if err := Promote(context.Background(), "/tmp/stage", "relative", PromotionConfirmation, nil); err == nil {
		t.Fatal("Promote accepted relative root")
	}
	if _, err := ScheduleBackup(context.Background(), ScheduleOptions{
		Root: opts.Root, Repository: opts.Repository, PasswordFile: opts.PasswordFile,
		KitParent: opts.KitParent, UnitDir: filepath.Join(t.TempDir(), "missing-unit-dir"),
		Binary: "/usr/local/bin/vaultops",
	}); err == nil {
		t.Fatal("ScheduleBackup succeeded in missing unit dir")
	}
}

type badIDRest struct{}

func (badIDRest) Backup(context.Context, string, string, string, string) (string, error) {
	return "not-hex", nil
}
func (badIDRest) Check(context.Context, string, string) error          { return nil }
func (badIDRest) Retain(context.Context, string, string, string) error { return nil }
func (badIDRest) Restore(context.Context, string, string, string, string) error {
	return nil
}
