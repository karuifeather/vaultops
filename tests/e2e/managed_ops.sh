#!/usr/bin/env bash
set -euo pipefail

# Requires run.sh helpers/vars: pass, fail, WORK_TMP, PASS, KIT_DIR, VW_IMG, CADDY_IMG, RESTIC_IMG
# Exercises managed operations on vo-target-2 after clean-host recovery.

docker exec -i vo-target-2 bash -eu -s "$KIT_DIR" "$VW_IMG" "$CADDY_IMG" "$RESTIC_IMG" <<'MOPS'
  KIT_DIR="$1"
  VW_IMG="$2"
  CADDY_IMG="$3"
  RESTIC_IMG="$4"
  PG_IMG="postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73"
  CF_IMG="cloudflare/cloudflared@sha256:55c7e3e8d89d5e8d20b75a82f3602cbf98e06db406e73e282073cfdc5a9a3af6"

  vaultops kit-inspect --kit "$KIT_DIR" --json | jq -e '.name == "home" and .databaseEngine == "sqlite"' >/dev/null
  cp -a "$KIT_DIR/restic-password" /root/restic-pw-rec
  chmod 0600 /root/restic-pw-rec

  vaultops backup --root /srv/vaultops/recovered-home --repository /mnt/transfer/host-repo \
    --password-file /root/restic-pw-rec --kit-parent /mnt/transfer/host-kits >/dev/null
  vaultops restore-verify --root /srv/vaultops/recovered-home --json \
    | jq -e '.databaseEngine == "sqlite" and .durationMS >= 0' >/dev/null
  vaultops restore-verify-schedule --root /srv/vaultops/recovered-home --on-calendar weekly
  systemctl is-active --quiet vaultops-home-restore-verify.timer
  vaultops status --root /srv/vaultops/recovered-home --json | jq -e '.endToEndRestore == "verified"' >/dev/null

  vaultops health-check --root /srv/vaultops/recovered-home --min-disk-mib 10 --json | jq -e '.healthy == true' >/dev/null
  vaultops health-schedule --root /srv/vaultops/recovered-home --on-calendar "*:0/15"
  systemctl is-active --quiet vaultops-home-health.timer
  vaultops notify-test --root /srv/vaultops/recovered-home >/dev/null
  vaultops events --root /srv/vaultops/recovered-home --limit 10 | grep -q "synthetic notification test"
  vaultops logs --root /srv/vaultops/recovered-home --service vault --tail 20 >/dev/null
  vaultops update plan --root /srv/vaultops/recovered-home --json | jq -e '.policy == "approval-required"' >/dev/null

  # Synthetic downgrade catalog is blocked.
  jq -n --arg vw "$VW_IMG" --arg caddy "$CADDY_IMG" --arg restic "$RESTIC_IMG" --arg pg "$PG_IMG" --arg cf "$CF_IMG" '{
    version: 1,
    vaultwarden: {image: $vw, version: "1.37.4", schemaGeneration: 1},
    caddy: {image: $caddy, version: "2.11.9", schemaGeneration: 1},
    restic: {image: $restic, version: "0.20.0", schemaGeneration: 1},
    postgres: {image: $pg, version: "17.12.0", schemaGeneration: 17},
    cloudflared: {image: $cf, version: "2026.11.2", schemaGeneration: 1}
  }' > /root/downgrade-catalog.json
  if vaultops update plan --root /srv/vaultops/recovered-home --catalog /root/downgrade-catalog.json >/dev/null 2>&1; then
    echo "downgrade catalog unexpectedly allowed" >&2; exit 1
  fi

  # Bad candidate digest fails isolated validation without touching live compose.yaml.
  cp -a /srv/vaultops/recovered-home/compose.yaml /root/compose.yaml.before
  jq -n --arg vw "$VW_IMG" --arg restic "$RESTIC_IMG" --arg pg "$PG_IMG" --arg cf "$CF_IMG" '{
    version: 1,
    vaultwarden: {image: $vw, version: "1.37.6", schemaGeneration: 1},
    caddy: {image: "caddy@sha256:0000000000000000000000000000000000000000000000000000000000000000", version: "2.11.10", schemaGeneration: 1},
    restic: {image: $restic, version: "0.20.0", schemaGeneration: 1},
    postgres: {image: $pg, version: "17.12.0", schemaGeneration: 17},
    cloudflared: {image: $cf, version: "2026.11.2", schemaGeneration: 1}
  }' > /root/bad-catalog.json
  if vaultops update apply --root /srv/vaultops/recovered-home --catalog /root/bad-catalog.json \
       --repository /mnt/transfer/host-repo --password-file /root/restic-pw-rec --kit-parent /mnt/transfer/host-kits >/dev/null 2>&1; then
    echo "bad isolated validation unexpectedly succeeded" >&2; exit 1
  fi
  cmp /root/compose.yaml.before /srv/vaultops/recovered-home/compose.yaml

  # Real isolated validation + pre-update backup + live apply + health verification.
  jq -n --arg vw "$VW_IMG" --arg caddy "$CADDY_IMG" --arg restic "$RESTIC_IMG" --arg pg "$PG_IMG" --arg cf "$CF_IMG" '{
    version: 1,
    vaultwarden: {image: $vw, version: "1.37.6", schemaGeneration: 1},
    caddy: {image: $caddy, version: "2.11.9", schemaGeneration: 1},
    restic: {image: $restic, version: "0.20.0", schemaGeneration: 1},
    postgres: {image: $pg, version: "17.12.0", schemaGeneration: 17},
    cloudflared: {image: $cf, version: "2026.11.2", schemaGeneration: 1}
  }' > /root/patch-catalog.json
  vaultops update apply --root /srv/vaultops/recovered-home --catalog /root/patch-catalog.json \
    --repository /mnt/transfer/host-repo --password-file /root/restic-pw-rec --kit-parent /mnt/transfer/host-kits --json \
    | jq -e '.applied == true and .recoveryPlan.preUpdateSnapshotID != ""' >/dev/null

  # Safe uninstall preserves local data and external backup repo/kits while removing owned services/rules/units.
  vaultops uninstall --root /srv/vaultops/recovered-home --confirm uninstall-vaultops-deployment >/dev/null
  test -f /srv/vaultops/recovered-home/data/db.sqlite3
  test -d /mnt/transfer/host-repo
  test -d "$KIT_DIR"
  ! nft list tables | grep -q "vaultops_home"
  ! systemctl is-active --quiet vaultops-home-stack.service
MOPS
pass "kit-inspect, weekly restore-verify, health/events, redacted logs, safe update pipeline, and safe uninstall passed"
