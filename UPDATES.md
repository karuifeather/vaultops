# Safe Updates and Operations Guide

VaultOps updates pinned container images through an isolated validation pipeline with mandatory pre-update backups and explicit data-aware recovery planning.

## Update Policies

Configure `updates.policy` in your deployment JSON configuration:

- `approval-required` (default): `vaultops update apply` requires operator invocation; `--unattended` is refused.
- `manual`: operator-only updates; `--unattended` is refused.
- `unattended-patch`: permits `vaultops update apply --unattended` **only** for compatible patch/minor updates when `networking.outbound.updates` is `true` (default). Major version bumps, schema generation increases, and downgrades are always blocked from unattended execution. To install a systemd timer for opted-in deployments:

```sh
sudo vaultops update-schedule --root /srv/vaultops/home \
  --repository /mnt/backup/restic \
  --password-file /etc/vaultops/restic-pw \
  --kit-parent /mnt/backup/kits \
  --on-calendar daily
```

## Update Workflow

1. **Preview compatibility and changes (read-only):**

```sh
vaultops update plan --root /srv/vaultops/home [--catalog ./candidate-catalog.json]
```

2. **Apply with pre-update verified recovery point and isolated validation:**

```sh
sudo vaultops update apply --root /srv/vaultops/home \
  --repository /mnt/backup/restic \
  --password-file /etc/vaultops/restic-pw \
  --kit-parent /mnt/backup/kits
```

During `apply`, VaultOps:
- Checks digest pinning and blocks any downgrade (`version` or `schemaGeneration` decrease).
- Creates and verifies a fresh pre-update encrypted backup and recovery kit (or verifies an explicit `--pre-update-kit`).
- Writes a data-aware recovery plan to `state/update-recovery.json`.
- Validates the candidate `compose.yaml`, `Caddyfile`, and container binary execution inside an isolated `--network none` sandbox **before** stopping or modifying live services.
- Updates `compose.yaml` and `deployment.json`, restarts core services (respecting `access` lockdown/disabled state), and verifies HTTPS/DB health.

## Handling Update Failures (No Blind Downgrade)

If isolated validation fails, the live vault is left untouched. If a live post-update health or migration check fails, VaultOps **refuses to blindly downgrade** database files over newer writes.

Inspect `state/update-recovery.json`, evaluate any writes made after the pre-update snapshot, and stage recovery only after explicitly accepting post-update data loss:

```sh
vaultops update rollback --root /srv/vaultops/home \
  --stage /srv/vaultops/rollback-stage \
  --confirm-data-loss accept-post-update-data-loss
vaultops promote --stage /srv/vaultops/rollback-stage \
  --root /srv/vaultops/home-recovered \
  --confirm promote-restored-vault
```

## Health Monitoring, Notifications, and Log Hygiene

- **Periodic local health checks:** Checks service health, policy drift, HTTPS, backup freshness, restore verification status, disk space (`--min-disk-mib`), and local CA expiry (`--cert-warn-days`):

```sh
sudo vaultops health-check --root /srv/vaultops/home
sudo vaultops health-schedule --root /srv/vaultops/home --on-calendar "*:0/15"
```

- **Local events and optional outbound notifications:** Every event is redacted and persisted locally in `state/events.jsonl` (`0600`). Optional `notifications.ntfy` or `notifications.smtp` adapters run only when `networking.outbound.notifications` is `true` and enforce per-alert cooldowns. Test with:

```sh
vaultops notify-test --root /srv/vaultops/home
vaultops events --root /srv/vaultops/home --limit 50
```

- **Sanitized container logs:** Compose renders `json-file` log rotation (`max-size: 10m`, `max-file: 3`). View secret-redacted logs with:

```sh
vaultops logs --root /srv/vaultops/home --service vault --tail 200
```

See [SUPPORT_MATRIX.md](SUPPORT_MATRIX.md), [RECOVERY.md](RECOVERY.md), and [UNINSTALL.md](UNINSTALL.md).
