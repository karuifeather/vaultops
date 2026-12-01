# Backup and clean-host recovery

This workflow uses pinned candidate digests under a documented upstream exception
for Vaultwarden `1.37.5` (upstream SQLite account-key-rotation issue `#7927`).
Do not rely on it for real credentials until a fixed upstream release and full
disposable-host verification pass.

## What a recovery point contains

`backup` stops the owned vault and proxy services, captures the database
(copying `data/db.sqlite3` for SQLite or running `pg_dump -Fc` for PostgreSQL),
copies all Vaultwarden files, the configuration, Caddyfile, Caddy internal CA
state, and PostgreSQL password reference (when configured) to a private staging
directory, then restarts the services before encrypting the capture with Restic.
The write pause is bounded to at most two minutes.
The app restart is attempted even if capture fails or the operation is
interrupted. A SQLite `PRAGMA integrity_check` or isolated `pg_restore -l`
check and file SHA-256 manifest precede the Restic backup. Local Restic runs as
a pinned, isolated worker with no network, and `restic check --read-data` must
pass before a recovery kit is published. If `backup.remote` (`r2` or `s3`) is
configured, encrypted snapshots are then copied (`restic copy`) over an
isolated egress bridge using separate `0600` S3 credentials.

The kit contains the configuration, file manifest, snapshot ID, image digests,
repository locator, and a copy of the Restic password file. It is sensitive:
protect and copy it outside the managed vault and outside the host's failure
domain. A same-host repository or kit does not protect against host or disk
loss. The kit directory and password file must be private. The repository
must be an initialized local Restic repository outside the deployment root.

## Create a recovery point

On an applied, owned deployment, with a pre-initialized repository, run:

```sh
vaultops backup --root /srv/vaultops/home \
  --repository /mnt/independent-backup/restic \
  --password-file /etc/vaultops/restic-password \
  --kit-parent /mnt/independent-backup/recovery-kits
```

The `backup` command uses the recorded deployment ownership and
`root/config.json`, refusing a changed configuration or unowned data. It
creates a new kit named for the deployment and snapshot. It keeps 24 hourly,
30 daily, 12 weekly and 12 monthly points with `restic forget`; pruning is a
separate, deliberate operation. Retention cannot replace an independent copy.
The CLI reports a checked encrypted snapshot, not an end-to-end verified
restore. `status` and `doctor` treat missing, stale or failed backup evidence
as unknown or degraded.

Install a systemd timer for scheduled capture once the independent repository,
password file, and kit parent exist on the host:

```sh
vaultops backup-schedule --root /srv/vaultops/home \
  --repository /mnt/independent-backup/restic \
  --password-file /etc/vaultops/restic-password \
  --kit-parent /mnt/independent-backup/recovery-kits \
  --on-calendar hourly
```

This creates `vaultops-<name>-backup.service` and `vaultops-<name>-backup.timer`
(`Persistent=true`, `RandomizedDelaySec=300`) and enables the timer. Do not
infer a one-hour RPO from installing the timer alone; verify scheduled runs and
measure recovery point age and clean-host recovery time on target hardware.
Retention tiers default to 24 hourly, 30 daily, 12 weekly, and 12 monthly
snapshots and can be customized under `backup.retention` in `config.json`.

## Weekly isolated restore verification

Verify an encrypted recovery point end-to-end inside a temporary isolated stage
without modifying the live deployment or sending external alerts:

```sh
sudo vaultops restore-verify --root /srv/vaultops/home
sudo vaultops restore-verify-schedule --root /srv/vaultops/home --on-calendar weekly
```

`restore-verify` validates the recovery kit, repository integrity (`--read-data`),
manifest SHA-256 hashes, configuration, and database integrity, records observed
RPO and RTO metrics in `state/backup.json`, and updates `vaultops status`
(`endToEndRestore`).

## Restore on a replacement host

Copy the protected kit and encrypted repository to independent media or mount
them on the replacement host. Install the supported Docker, SQLite CLI and
VaultOps versions. Choose a new staging path and a new, nonexistent deployment
root. No original host, original VaultOps state directory or original manager
process is needed to inspect, decrypt, and stage the recovery point:

```sh
vaultops kit-inspect --kit /mnt/recovery-kits/home-SNAPSHOT
vaultops restore --kit /mnt/recovery-kits/home-SNAPSHOT \
  --repository /mnt/recovered-repository \
  --stage /srv/vaultops/staged-home
```

To restore directly from an encrypted R2 or S3-compatible offsite repository
when the original host and local backup disk are lost:

```sh
vaultops restore --kit /mnt/recovery-kits/home-SNAPSHOT \
  --repository s3:https://<account>.r2.cloudflarestorage.com/<bucket>/<prefix> \
  --credentials-file /etc/vaultops/r2.env \
  --stage /srv/vaultops/staged-home
```

Restore checks the encrypted repository, the exact snapshot ID and manifest,
all restored file hashes, SQLite integrity and configuration identity. Staging
does not start a service or replace the source. Inspect the result and assess
post-snapshot writes before promotion: those writes are absent from this
recovery point. A corrupt or incomplete point is refused.

```sh
vaultops promote --stage /srv/vaultops/staged-home \
  --root /srv/vaultops/recovered-home \
  --confirm promote-restored-vault
```

Promotion atomically moves the verified stage into a new root. It refuses an
existing target, leaving source data intact. Re-run `plan` and `apply` on the
replacement host: if the replacement host uses a different LAN IP or private
CIDR, pass a separate `--config` file with the same `metadata.name` and the
replacement host's networking settings (do not edit the promoted `config.json`
before `apply`, as `apply` verifies the untouched promoted manifest first and
then updates `config.json` and `Caddyfile` atomically). Apply recreates the
local network policy and keeps registration closed. Confirm HTTPS trust and
native-client sync with synthetic accounts and attachments before considering
recovery verified. Clean-host SQLite and PostgreSQL recovery drills passed in
isolated DinD verification; physical native-client and live R2/S3 offsite drills
remain required before trusting real credentials.
