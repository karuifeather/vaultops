package recovery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/deployment"
	"vaultops.local/foundation/internal/networkpolicy"
)

type Service interface {
	Stop(context.Context, string, string) error
	Start(context.Context, string, string) error
}

type ComposeService struct {
	Run func(context.Context, ...string) error
}

func (c ComposeService) Stop(ctx context.Context, root, name string) error {
	args := []string{"compose", "--project-directory", root,
		"-f", filepath.Join(root, "compose.yaml"), "-p", name, "stop", "-t", "10", "proxy", "vault"}
	if c.Run != nil {
		return c.Run(ctx, args...)
	}
	return exec.CommandContext(ctx, "docker", args...).Run()
}

func (c ComposeService) Start(ctx context.Context, root, name string) error {
	args := []string{"compose", "--project-directory", root,
		"-f", filepath.Join(root, "compose.yaml"), "-p", name, "start", "vault", "proxy"}
	if c.Run != nil {
		return c.Run(ctx, args...)
	}
	return exec.CommandContext(ctx, "docker", args...).Run()
}

type BackupOptions struct {
	Root, ConfigPath, Repository, PasswordFile, KitParent string
	PauseLimit                                            time.Duration
	RemoteTimeout                                         time.Duration
	Service                                               Service
	Restic                                                Restic
	RemoteRestic                                          RemoteRestic
	Remote                                                *RemoteTarget
	NFT                                                   networkpolicy.Executor
	CheckDatabase                                         DatabaseChecker
	DumpDatabase                                          DumpFunc
}

type BackupResult struct{ SnapshotID, KitPath, RemoteStatus string }

func Backup(ctx context.Context, opts BackupOptions) (result BackupResult, err error) {
	if _, err := deployment.Read(opts.Root); err != nil {
		return result, fmt.Errorf("cannot read owned deployment: %w", err)
	}
	unlock, err := deployment.AcquireLock(opts.Root)
	if err != nil {
		return result, err
	}
	defer unlock()
	return BackupLocked(ctx, opts)
}

// BackupLocked executes Backup when the caller already holds deployment.AcquireLock(opts.Root).
func BackupLocked(ctx context.Context, opts BackupOptions) (result BackupResult, err error) {
	record, err := deployment.Read(opts.Root)
	if err != nil {
		return result, fmt.Errorf("cannot read owned deployment: %w", err)
	}
	if record.Phase != "applied" {
		return result, errors.New("deployment is not applied")
	}
	if opts.PauseLimit <= 0 || opts.PauseLimit > 2*time.Minute {
		return result, errors.New("write pause limit must be within two minutes")
	}
	if err := validateBackupPaths(opts); err != nil {
		return result, err
	}
	c, err := config.Read(opts.ConfigPath)
	if err != nil {
		return result, err
	}
	digest, err := c.Digest()
	if err != nil || c.Metadata.Name != record.Name || digest != record.ConfigDigest {
		return result, errors.New("configuration differs from the applied deployment")
	}
	engine := c.DatabaseEngine()
	if opts.Remote == nil && c.Backup != nil && c.Backup.Remote != nil && c.EffectiveOutbound().OffsiteBackups {
		r := c.Backup.Remote
		opts.Remote = &RemoteTarget{
			Provider: r.Provider, Endpoint: r.Endpoint, Bucket: r.Bucket,
			Prefix: r.Prefix, CredentialsFile: r.CredentialsFile, PasswordFile: r.PasswordFile,
		}
		if err := validateBackupPaths(opts); err != nil {
			return result, err
		}
	}
	service := opts.Service
	if service == nil {
		service = ComposeService{}
	}
	restic := opts.Restic
	if restic == nil {
		restic = CommandRestic{ImageDigest: record.ResticDigest}
	}
	stage, err := os.MkdirTemp(deployment.StateDir(opts.Root), ".capture-")
	if err != nil {
		return result, err
	}
	defer os.RemoveAll(stage)
	payload := filepath.Join(stage, "payload")
	if err := prepareCaptureDirs(payload, engine); err != nil {
		return result, err
	}
	if err := capture(ctx, opts, service, record.Name, engine, payload); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if err := verifyCapturedDB(ctx, opts, engine, record.PostgresDigest, payload); err != nil {
		return result, err
	}
	m, err := makeManifestWithEngine(ctx, payload, record.Name, record.ImageDigest, engine)
	if err != nil {
		return result, err
	}
	if err := writeJSON(filepath.Join(stage, "manifest.json"), m); err != nil {
		return result, err
	}
	tag := "vaultops-" + record.Name
	id, err := restic.Backup(ctx, opts.Repository, opts.PasswordFile, stage, tag)
	if err != nil {
		return result, err
	}
	if !snapshotIDPattern.MatchString(id) {
		return result, errors.New("backup returned an invalid snapshot id")
	}
	if err := restic.Check(ctx, opts.Repository, opts.PasswordFile); err != nil {
		return result, err
	}
	var remoteRepo string
	if opts.Remote != nil {
		remoteRepo, err = RemoteRepoURL(*opts.Remote)
		if err != nil {
			return result, err
		}
	}
	kitPath, err := createKit(ctx, opts, m, id, record.ResticDigest, engine, record.PostgresDigest, remoteRepo)
	if err != nil {
		return result, err
	}
	result = BackupResult{SnapshotID: id, KitPath: kitPath, RemoteStatus: "none"}
	evidence := backupEvidence{SnapshotID: id, KitPath: kitPath, CheckedAt: time.Now().UTC(), Retention: "pending"}
	if opts.Remote != nil {
		evidence.Remote = "pending"
	}
	if err := recordBackup(opts.Root, evidence); err != nil {
		return result, err
	}
	if err := retainLocal(ctx, restic, opts.Repository, opts.PasswordFile, tag, c.EffectiveRetention()); err != nil {
		evidence.Retention = "failed"
		_ = recordBackup(opts.Root, evidence)
		return result, errors.New("backup verified but retention failed")
	}
	evidence.Retention = "succeeded"
	if opts.Remote != nil {
		if err := syncRemoteBackup(ctx, opts, record, c.EffectiveRetention(), remoteRepo, id, tag); err != nil {
			evidence.Remote = "failed"
			result.RemoteStatus = "failed"
			_ = recordBackup(opts.Root, evidence)
			return result, fmt.Errorf("local snapshot verified, offsite backup failed: %w", err)
		}
		evidence.Remote = "succeeded"
		result.RemoteStatus = "succeeded"
	}
	if err := recordBackup(opts.Root, evidence); err != nil {
		return result, err
	}
	return result, nil
}

func prepareCaptureDirs(payload, engine string) error {
	dirs := []string{payload, filepath.Join(payload, "data"), filepath.Join(payload, "caddy-data")}
	if engine == "postgres" {
		dirs = append(dirs, filepath.Join(payload, "db"), filepath.Join(payload, "secrets"))
	}
	for _, dir := range dirs {
		if err := os.Mkdir(dir, 0700); err != nil {
			return err
		}
	}
	return nil
}

func verifyCapturedDB(ctx context.Context, opts BackupOptions, engine, pgDigest, payload string) error {
	checker := opts.CheckDatabase
	if checker == nil {
		if engine == "postgres" {
			checker = CheckPostgresDump(pgDigest)
		} else {
			checker = CheckSQLite
		}
	}
	target := filepath.Join(payload, "data", "db.sqlite3")
	if engine == "postgres" {
		target = filepath.Join(payload, "db", "vaultwarden.dump")
	}
	return checker(ctx, target)
}

func capture(ctx context.Context, opts BackupOptions, service Service, name, engine, payload string) (err error) {
	pauseCtx, cancel := context.WithTimeout(ctx, opts.PauseLimit)
	defer cancel()
	defer func() {
		startCtx, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		if startErr := service.Start(startCtx, opts.Root, name); startErr != nil {
			err = errors.Join(err, errors.New("vault restart failed; operator action required"))
		}
	}()
	if err := service.Stop(pauseCtx, opts.Root, name); err != nil {
		return errors.New("could not pause vault writes")
	}
	if engine == "postgres" {
		dumper := opts.DumpDatabase
		if dumper == nil {
			dumper = DumpComposePostgres
		}
		if err := dumper(pauseCtx, opts.Root, name, filepath.Join(payload, "db", "vaultwarden.dump")); err != nil {
			return err
		}
		if err := copyFile(pauseCtx, filepath.Join(opts.Root, "secrets", "db-password"), filepath.Join(payload, "secrets", "db-password")); err != nil {
			return err
		}
	}
	if err := copyTree(pauseCtx, filepath.Join(opts.Root, "data"), filepath.Join(payload, "data")); err != nil {
		return err
	}
	if err := copyTree(pauseCtx, filepath.Join(opts.Root, "caddy-data"), filepath.Join(payload, "caddy-data")); err != nil {
		return err
	}
	if err := copyFile(pauseCtx, opts.ConfigPath, filepath.Join(payload, "config.json")); err != nil {
		return err
	}
	return copyFile(pauseCtx, filepath.Join(opts.Root, "Caddyfile"), filepath.Join(payload, "Caddyfile"))
}

func retainLocal(ctx context.Context, restic Restic, repo, password, tag string, policy config.RetentionPolicy) error {
	if pr, ok := restic.(PolicyRestic); ok {
		return pr.RetainWithPolicy(ctx, repo, password, tag, policy)
	}
	return restic.Retain(ctx, repo, password, tag)
}

func syncRemoteBackup(ctx context.Context, opts BackupOptions, record deployment.Record, policyCfg config.RetentionPolicy, remoteRepo, id, tag string) error {
	if opts.RemoteTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.RemoteTimeout)
		defer cancel()
	}
	policy, err := networkpolicy.New(record.Policy)
	if err != nil {
		return err
	}
	remotePW := opts.Remote.PasswordFile
	if remotePW == "" {
		remotePW = opts.PasswordFile
	}
	rr := opts.RemoteRestic
	if rr == nil {
		rr = CommandRemoteRestic{
			ImageDigest: record.ResticDigest,
			Network:     policy.BackupBridge,
			WorkerIP:    policy.BackupWorker.String(),
		}
	}
	return WithBackupEgress(ctx, policy, opts.NFT, func() error {
		if err := rr.Copy(ctx, opts.Repository, opts.PasswordFile, remoteRepo, remotePW, opts.Remote.CredentialsFile, id); err != nil {
			return err
		}
		if err := rr.CheckRemote(ctx, remoteRepo, remotePW, opts.Remote.CredentialsFile); err != nil {
			return err
		}
		if pr, ok := rr.(PolicyRemoteRestic); ok {
			return pr.RetainRemoteWithPolicy(ctx, remoteRepo, remotePW, opts.Remote.CredentialsFile, tag, policyCfg)
		}
		return rr.RetainRemote(ctx, remoteRepo, remotePW, opts.Remote.CredentialsFile, tag)
	})
}
