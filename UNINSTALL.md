# Safe Uninstall and Removal Procedure

VaultOps separates runtime management resources from vault data and independent backups. Uninstalling removes only VaultOps-owned containers, firewall tables, container bridges, and systemd units. **External Restic repositories and recovery kits are never deleted.**

## Before You Uninstall

1. Verify you have a current encrypted backup and independent recovery kit outside the deployment root, and verify it:

```sh
vaultops kit-inspect --kit /mnt/backup/kits/home-SNAPSHOT
vaultops restore-verify --kit /mnt/backup/kits/home-SNAPSHOT --repository /mnt/backup/restic
```

2. Copy your recovery kit, Restic password file, and offsite repository credentials to independent offline custody if you intend to decommission the host.

## Standard Uninstall (Preserves Local Data & Backups)

Run as root with the explicit confirmation token:

```sh
sudo vaultops uninstall --root /srv/vaultops/home --confirm uninstall-vaultops-deployment
```

This procedure:
1. Stops and removes only the Compose containers belonging to `--root` (`vault`, `proxy`, and if configured `db`, `origin`, `tunnel`).
2. Proves no containers remain attached to owned bridges, then deletes only the VaultOps-owned `nftables` tables (`vaultops_<name>*`) and empty owned Docker bridges. Host default policies and unrelated Docker networks/containers are left untouched.
3. Disables and removes only `vaultops-<name>-*.service` and `vaultops-<name>-*.timer` systemd units and runs `systemctl daemon-reload`.
4. Removes rendered runtime files (`compose.yaml`, `Caddyfile`, `OriginCaddyfile`, `enrollment.env`) while **preserving** `<root>/data`, `<root>/postgres`, `<root>/caddy-data`, `config.json`, `state/audit.jsonl`, `state/events.jsonl`, and all external backup repositories and recovery kits.

## Removing Local Deployment Data (Optional, Destructive)

If you have already verified an independent recovery kit elsewhere and explicitly want to delete the local `<root>` directory (still leaving external backup repositories untouched):

```sh
sudo vaultops uninstall --root /srv/vaultops/home \
  --confirm uninstall-vaultops-deployment \
  --remove-local-data \
  --confirm-data-loss accept-post-update-data-loss
```

## Post-Removal Verification

Confirm owned units, containers, and firewall tables are gone while your external backup repository remains intact:

```sh
systemctl list-units 'vaultops-*'
sudo nft list tables
ls -la /mnt/backup/restic /mnt/backup/kits
```
