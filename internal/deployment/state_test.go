package deployment

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vaultops.local/foundation/internal/networkpolicy"
)

func validRecord() Record {
	return Record{
		Name:         "home",
		ConfigDigest: Digest([]byte("{}")),
		ImageDigest:  "sha256:" + strings.Repeat("a", 64),
		ResticDigest: "sha256:" + strings.Repeat("b", 64),
		Policy: networkpolicy.Spec{
			Name:       "home",
			Private:    netip.MustParsePrefix("10.80.0.0/23"),
			LAN:        netip.MustParsePrefix("192.168.40.0/24"),
			LANAddress: netip.MustParseAddr("192.168.40.10"),
			LANDevice:  "eno1",
		},
		Phase: "applied",
	}
}

func TestWriteReadAndValidation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "root")
	rec := validRecord()
	if err := Write(root, rec); err != nil {
		t.Fatal(err)
	}
	got, err := Read(root)
	if err != nil || got != rec {
		t.Fatalf("Read() = %+v, %v", got, err)
	}

	if err := os.Chmod(RecordPath(root), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(root); err == nil {
		t.Fatal("Read accepted loose record permissions")
	}
	if err := os.Chmod(RecordPath(root), 0600); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(StateDir(root), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(root); err == nil {
		t.Fatal("Read accepted loose state directory permissions")
	}
	if err := os.Chmod(StateDir(root), 0700); err != nil {
		t.Fatal(err)
	}

	for _, mutate := range []func(*Record){
		func(r *Record) { r.Phase = "unknown" },
		func(r *Record) { r.Name = "other" },
		func(r *Record) { r.ImageDigest = "latest" },
		func(r *Record) { r.ResticDigest = "latest" },
	} {
		bad := validRecord()
		mutate(&bad)
		if err := bad.Validate(); err == nil {
			t.Errorf("accepted invalid record: %+v", bad)
		}
	}

	if err := PrepareRoot("relative"); err == nil {
		t.Fatal("accepted relative root")
	}
}

func TestAcquireLockContentionAndSafety(t *testing.T) {
	root := filepath.Join(t.TempDir(), "root")
	if err := PrepareRoot(root); err != nil {
		t.Fatal(err)
	}
	unlock, err := AcquireLock(root)
	if err != nil {
		t.Fatalf("first AcquireLock failed: %v", err)
	}
	if _, err := AcquireLock(root); err == nil {
		t.Fatal("concurrent AcquireLock succeeded while lock held")
	}
	unlock()

	unlock2, err := AcquireLock(root)
	if err != nil {
		t.Fatalf("AcquireLock after release failed: %v", err)
	}
	unlock2()

	lockPath := filepath.Join(StateDir(root), lockFile)
	if err := os.Chmod(lockPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireLock(root); err == nil {
		t.Fatal("AcquireLock accepted loose lock file permissions")
	}
	_ = os.Remove(lockPath)
	if err := os.Symlink("/tmp", lockPath); err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireLock(root); err == nil {
		t.Fatal("AcquireLock followed symlink")
	}

	// Verify Read refuses malformed/trailing/non-existent records and Write refuses invalid records.
	bad := validRecord()
	bad.Phase = "invalid"
	if err := Write(root, bad); err == nil {
		t.Fatal("Write accepted invalid phase")
	}
	for _, body := range []string{`{"name":`, `{} trailing`, `{"name":"home","unknown":1}`} {
		if err := os.WriteFile(RecordPath(root), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(root); err == nil {
			t.Errorf("Read accepted %q", body)
		}
	}
	_ = os.Remove(RecordPath(root))
	if _, err := Read(root); !os.IsNotExist(err) {
		t.Fatalf("expected IsNotExist after removing record, got %v", err)
	}

	fileRoot := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(fileRoot, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := PrepareRoot(fileRoot); err == nil {
		t.Fatal("PrepareRoot accepted regular file root")
	}

	pgBad := validRecord()
	pgBad.DatabaseEngine = "postgres"
	if err := pgBad.Validate(); err == nil {
		t.Fatal("accepted postgres without PostgresDigest")
	}
	pgBad.DatabaseEngine = "mysql"
	if err := pgBad.Validate(); err == nil {
		t.Fatal("accepted invalid DatabaseEngine")
	}
	remBad := validRecord()
	remBad.Policy.HasRemote = true
	if err := remBad.Validate(); err == nil {
		t.Fatal("accepted HasRemote without CloudflaredDigest")
	}
}
