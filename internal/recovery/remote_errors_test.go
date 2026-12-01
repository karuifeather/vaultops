package recovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemoteResticAndPostgresErrorPaths(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "r2.env")
	pw := filepath.Join(base, "pw")
	_ = os.WriteFile(env, []byte("AWS_ACCESS_KEY_ID=k\n"), 0600)
	_ = os.WriteFile(pw, []byte("pw\n"), 0600)
	badPerm := filepath.Join(base, "bad.env")
	_ = os.WriteFile(badPerm, []byte("k=v\n"), 0644)

	validID := strings.Repeat("a", 64)
	validRepo := "s3:https://acct.r2.cloudflarestorage.com/bkp"
	rr := CommandRemoteRestic{
		ImageDigest: "sha256:" + strings.Repeat("b", 64),
		Run:         func(context.Context, ...string) ([]byte, error) { return nil, errors.New("boom") },
	}
	if err := (CommandRemoteRestic{ImageDigest: "bad"}).CheckRemote(context.Background(), validRepo, pw, env); err == nil {
		t.Fatal("accepted invalid restic digest")
	}
	if err := rr.CheckRemote(context.Background(), "http://insecure/bkp", pw, env); err == nil {
		t.Fatal("accepted non-HTTPS remote repo")
	}
	if err := rr.CheckRemote(context.Background(), validRepo, pw, badPerm); err == nil {
		t.Fatal("accepted world-readable env file")
	}
	if err := rr.CheckRemote(context.Background(), validRepo, badPerm, env); err == nil {
		t.Fatal("accepted world-readable password file")
	}
	if err := rr.CheckRemote(context.Background(), validRepo, pw, filepath.Join(base, "a b")); err == nil {
		t.Fatal("accepted space in mount path")
	}
	if err := rr.Copy(context.Background(), base, pw, validRepo, pw, env, "bad-snap"); err == nil {
		t.Fatal("Copy accepted invalid snapshot ID")
	}
	if err := rr.Copy(context.Background(), base, pw, validRepo, pw, env, validID); err == nil {
		t.Fatal("expected Copy error from runner")
	}
	if err := rr.RestoreRemote(context.Background(), validRepo, pw, env, "bad-snap", base); err == nil {
		t.Fatal("RestoreRemote accepted invalid snapshot ID")
	}
	if err := rr.CheckRemote(context.Background(), validRepo, pw, env); err == nil || !strings.Contains(err.Error(), "Restic remote check failed") {
		t.Fatalf("expected sanitized Restic error, got %v", err)
	}

	if err := CheckPostgresDump("sha256:"+strings.Repeat("d", 64))(context.Background(), "/tmp/bad path.dump"); err == nil {
		t.Fatal("CheckPostgresDump accepted space in path")
	}
	if err := DumpComposePostgres(context.Background(), filepath.Join(base, "missing"), "home", filepath.Join(base, "out.dump")); err == nil {
		t.Fatal("DumpComposePostgres succeeded with missing compose root")
	}
	if err := DumpComposePostgres(context.Background(), base, "home", env); err == nil {
		t.Fatal("DumpComposePostgres overwrote existing file")
	}
}

func TestBackupPathAndRemoteRestoreValidation(t *testing.T) {
	opts, _, rr, _ := postgresAndRemoteFixture(t)
	// Credentials inside deployment root must be rejected.
	insideCreds := filepath.Join(opts.Root, "inside.env")
	_ = os.WriteFile(insideCreds, []byte("AWS_ACCESS_KEY_ID=k\n"), 0600)
	optsBad := opts
	optsBad.Remote = &RemoteTarget{
		Provider: "r2", Endpoint: "https://acct.r2.cloudflarestorage.com", Bucket: "bkp",
		CredentialsFile: insideCreds,
	}
	if err := validateBackupPaths(optsBad); err == nil {
		t.Fatal("accepted remote credentials inside deployment root")
	}
	optsBad.Remote = &RemoteTarget{
		Provider: "r2", Endpoint: "https://acct.r2.cloudflarestorage.com", Bucket: "bkp",
		CredentialsFile: filepath.Join(filepath.Dir(opts.Root), "r2.env"), PasswordFile: insideCreds,
	}
	if err := validateBackupPaths(optsBad); err == nil {
		t.Fatal("accepted remote password inside deployment root")
	}

	// WithBackupEgress joins close error with fn error.
	closeErrNFT := func(_ context.Context, input []byte, args ...string) ([]byte, error) {
		if len(args) >= 2 && args[1] == "-f" && !strings.Contains(string(input), "tcp dport { 443, 53 }") {
			return nil, errors.New("close failed")
		}
		return nil, nil
	}
	opts.NFT = closeErrNFT
	if _, err := Backup(context.Background(), opts); err == nil {
		t.Fatal("expected Backup failure when egress close failed")
	}

	// Remote restore fails cleanly if credentials file is unsafe.
	opts2, _, rr2, _ := postgresAndRemoteFixture(t)
	res, err := Backup(context.Background(), opts2)
	if err != nil {
		t.Fatal(err)
	}
	_ = rr
	badCreds := filepath.Join(filepath.Dir(opts2.Root), "world.env")
	_ = os.WriteFile(badCreds, []byte("k=v\n"), 0644)
	if err := Restore(context.Background(), RestoreOptions{
		KitPath: res.KitPath, Stage: filepath.Join(filepath.Dir(opts2.Root), "bad-stage"),
		Repository: "s3:https://acct.r2.cloudflarestorage.com/bkp/home", RemoteCredentialsFile: badCreds,
		RemoteRestic: rr2, CheckDatabase: func(context.Context, string) error { return nil },
	}); err == nil {
		t.Fatal("remote Restore accepted 0644 credentials")
	}
}
