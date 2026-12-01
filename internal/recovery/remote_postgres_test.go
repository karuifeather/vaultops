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

type fakeRemoteRestic struct {
	local      *fakeRestic
	remoteCopy string
	failCopy   bool
	copied     bool
	checked    bool
	retained   bool
}

func (f *fakeRemoteRestic) Copy(ctx context.Context, _, _, _, _, _, _ string) error {
	if f.failCopy {
		return errors.New("r2 unreachable")
	}
	f.copied = true
	if err := os.MkdirAll(f.remoteCopy, 0700); err != nil {
		return err
	}
	return copyTree(ctx, f.local.snapshot, f.remoteCopy)
}
func (f *fakeRemoteRestic) CheckRemote(context.Context, string, string, string) error {
	f.checked = true
	return nil
}
func (f *fakeRemoteRestic) RetainRemote(context.Context, string, string, string, string) error {
	f.retained = true
	return nil
}
func (f *fakeRemoteRestic) RestoreRemote(ctx context.Context, _, _, _, _, target string) error {
	dest := filepath.Join(target, "nested", "saved-point")
	if err := os.MkdirAll(dest, 0700); err != nil {
		return err
	}
	return copyTree(ctx, f.remoteCopy, dest)
}

func postgresAndRemoteFixture(t *testing.T) (BackupOptions, *fakeRestic, *fakeRemoteRestic, *[]string) {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "owned")
	if err := deployment.PrepareRoot(root); err != nil {
		t.Fatal(err)
	}
	creds := filepath.Join(base, "r2.env")
	if err := os.WriteFile(creds, []byte("AWS_ACCESS_KEY_ID=k\nAWS_SECRET_ACCESS_KEY=s\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c := config.Config{
		APIVersion: config.Version,
		Metadata:   config.Metadata{Name: "home"},
		Deployment: config.Deployment{Runtime: "compose", Location: "local"},
		Database:   &config.Database{Engine: "postgres"},
		Backup: &config.Backup{Remote: &config.RemoteBackup{
			Provider: "r2", Endpoint: "https://acct.r2.cloudflarestorage.com", Bucket: "bkp",
			Prefix: "home", CredentialsFile: creds,
		}},
	}
	configData, _ := json.Marshal(c)
	configPath := filepath.Join(root, "config.json")
	if err := os.WriteFile(configPath, append(configData, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	spec := networkpolicy.Spec{
		Name: "home", Private: netip.MustParsePrefix("10.80.0.0/23"),
		LAN: netip.MustParsePrefix("192.168.40.0/24"), LANAddress: netip.MustParseAddr("192.168.40.10"),
		LANDevice: "eth0", HasBackupEgress: true,
	}
	record := deployment.Record{
		Name: "home", ConfigDigest: deployment.Digest(configData),
		ImageDigest: "sha256:" + strings.Repeat("a", 64), ResticDigest: "sha256:" + strings.Repeat("b", 64),
		DatabaseEngine: "postgres", PostgresDigest: "sha256:" + strings.Repeat("d", 64),
		Policy: spec, Phase: "applied",
	}
	if err := deployment.Write(root, record); err != nil {
		t.Fatal(err)
	}
	for path, contents := range map[string]string{
		"data/attachments/item":                           "synthetic attachment",
		"secrets/db-password":                             "synthetic-db-pw",
		"caddy-data/caddy/pki/authorities/local/root.crt": "synthetic cert",
		"caddy-data/caddy/pki/authorities/local/root.key": "synthetic key",
		"Caddyfile": "synthetic TLS config",
	} {
		full := filepath.Join(root, path)
		_ = os.MkdirAll(filepath.Dir(full), 0700)
		_ = os.WriteFile(full, []byte(contents), 0600)
	}
	repo, kitParent := filepath.Join(base, "repo"), filepath.Join(base, "kits")
	_ = os.Mkdir(repo, 0700)
	_ = os.Mkdir(kitParent, 0700)
	pw := filepath.Join(base, "password")
	_ = os.WriteFile(pw, []byte("synthetic-pw"), 0600)

	restic := &fakeRestic{}
	rr := &fakeRemoteRestic{local: restic, remoteCopy: filepath.Join(base, "remote-store")}
	var nftOps []string
	nft := func(_ context.Context, input []byte, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "nft -f -" {
			if strings.Contains(string(input), "tcp dport { 443, 53 }") {
				nftOps = append(nftOps, "open")
			} else {
				nftOps = append(nftOps, "close")
			}
		}
		return nil, nil
	}
	opts := BackupOptions{
		Root: root, ConfigPath: configPath, Repository: repo, PasswordFile: pw, KitParent: kitParent,
		PauseLimit: time.Minute, Service: &fakeService{}, Restic: restic, RemoteRestic: rr, NFT: nft,
		CheckDatabase: func(context.Context, string) error { return nil },
		DumpDatabase: func(_ context.Context, _, _, dest string) error {
			return os.WriteFile(dest, []byte("PGDMP-synthetic"), 0600)
		},
	}
	return opts, restic, rr, &nftOps
}

func TestPostgresLocalAndR2BackupAndCleanRestore(t *testing.T) {
	opts, _, rr, nftOps := postgresAndRemoteFixture(t)
	res, err := Backup(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.RemoteStatus != "succeeded" || !rr.copied || !rr.checked || !rr.retained {
		t.Fatalf("unexpected remote sync state: res=%+v rr=%+v", res, rr)
	}
	if strings.Join(*nftOps, ",") != "open,close" {
		t.Fatalf("backup egress fence lifecycle = %v, want [open close]", *nftOps)
	}
	st, err := Observe(opts.Root)
	if err != nil || st != StatusVerifiedLocalRemote {
		t.Fatalf("Observe = %q, %v", st, err)
	}

	// Clean-host restore directly from s3: repository URL without local repo.
	stage := filepath.Join(filepath.Dir(opts.Root), "pg-staged")
	check := func(context.Context, string) error { return nil }
	if err := Restore(context.Background(), RestoreOptions{
		KitPath: res.KitPath, Stage: stage,
		Repository:            "s3:https://acct.r2.cloudflarestorage.com/bkp/home",
		RemoteCredentialsFile: filepath.Join(filepath.Dir(opts.Root), "r2.env"),
		RemoteRestic:          rr, CheckDatabase: check,
	}); err != nil {
		t.Fatalf("remote Restore failed: %v", err)
	}
	target := filepath.Join(filepath.Dir(opts.Root), "pg-promoted")
	if err := Promote(context.Background(), stage, target, PromotionConfirmation, check); err != nil {
		t.Fatalf("Promote failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(target, "db", "vaultwarden.dump")); err != nil {
		t.Fatalf("promoted pg dump missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(target, "secrets", "db-password")); err != nil {
		t.Fatalf("promoted db-password missing: %v", err)
	}
}

func TestRemoteFailurePreservesLocalSnapshotAndClosesEgress(t *testing.T) {
	opts, _, rr, nftOps := postgresAndRemoteFixture(t)
	rr.failCopy = true
	res, err := Backup(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "offsite backup failed") || res.RemoteStatus != "failed" {
		t.Fatalf("unexpected result: res=%+v err=%v", res, err)
	}
	if strings.Join(*nftOps, ",") != "open,close" {
		t.Fatalf("backup egress did not close on failure: %v", *nftOps)
	}
	st, err := Observe(opts.Root)
	if err != nil || st != "verified local snapshot; remote sync failed" {
		t.Fatalf("Observe = %q, %v", st, err)
	}
}

func TestCommandRemoteResticInvocationAndValidation(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "r2.env")
	pw := filepath.Join(base, "pw")
	_ = os.WriteFile(env, []byte("AWS_ACCESS_KEY_ID=k\n"), 0600)
	_ = os.WriteFile(pw, []byte("pw\n"), 0600)
	var gotArgs []string
	rr := CommandRemoteRestic{
		ImageDigest: "sha256:" + strings.Repeat("b", 64),
		Network:     "vo1234b",
		WorkerIP:    "10.80.1.202",
		Run: func(_ context.Context, args ...string) ([]byte, error) {
			gotArgs = args
			return nil, nil
		},
	}
	repo, err := RemoteRepoURL(RemoteTarget{
		Provider: "r2", Endpoint: "https://acct.r2.cloudflarestorage.com", Bucket: "vault", Prefix: "prod",
	})
	if err != nil || repo != "s3:https://acct.r2.cloudflarestorage.com/vault/prod" {
		t.Fatalf("RemoteRepoURL = %q, %v", repo, err)
	}
	_ = os.Mkdir(filepath.Join(base, "locks"), 0700)
	if err := rr.Copy(context.Background(), base, pw, repo, pw, env, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(gotArgs, " ")
	for _, want := range []string{"--network vo1234b", "--ip 10.80.1.202", "--env-file " + env, "RESTIC_REPOSITORY=" + repo, "dst=/from-repo,readonly", "dst=/from-repo/locks", "copy"} {
		if !strings.Contains(joined, want) {
			t.Errorf("command missing %q in %q", want, joined)
		}
	}
	if err := rr.CheckRemote(context.Background(), repo, pw, env); err != nil {
		t.Fatal(err)
	}
	if err := rr.RetainRemote(context.Background(), repo, pw, env, "vaultops-home"); err != nil {
		t.Fatal(err)
	}
	if err := rr.RestoreRemote(context.Background(), repo, pw, env, strings.Repeat("a", 64), base); err != nil {
		t.Fatal(err)
	}
	if err := CheckPostgresDump("bad-digest")(context.Background(), "/tmp/dump"); err == nil {
		t.Fatal("CheckPostgresDump accepted bad digest")
	}
	if _, err := RemoteRepoURL(RemoteTarget{Provider: "bad"}); err == nil {
		t.Fatal("RemoteRepoURL accepted bad provider")
	}
}
