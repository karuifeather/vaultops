# Support Matrix, Vulnerability Review, and Known Limitations

VaultOps is currently a candidate release under qualification. **Do not label this build production-ready** until all release gates (native AMD64/ARM64 E2E, signed tag release, and manual live-provider/client verification) pass. Begin real personal vault use only after creating an independent recovery kit and verifying a clean-host restore (`vaultops restore-verify` / `vaultops restore`).

## Supported Platforms and Runtimes

| Component | Supported Target | Qualification Evidence |
|---|---|---|
| Host OS | Ubuntu 24.04 LTS (`linux/amd64`, `linux/arm64`) | Native Go builds/tests in CI; DinD systemd E2E |
| Container Runtime | Docker Engine 29.x + Compose v2 (`5.x`) | Isolated DinD E2E and config rendering tests |
| Host Isolation | Linux `nftables` + `systemd` + `sqlite3` CLI | Owned table verification and policy-restore tests |
| Database Engines | SQLite (single-host local), PostgreSQL 17 (single-host private) | Synthetic sync, dump/integrity checks, clean-host restore |
| Remote Ingress | Cloudflare Tunnel (`cloudflared`), fail-closed origin fence | Ingress validation, WS cutoff, lockdown tests |
| Backup Targets | Local encrypted Restic, Cloudflare R2 / S3-compatible | Local Restic check/restore tests; R2 egress fence tests |
| Multi-Host Compose | Mixed Linux `amd64`/`arm64` over pinned SSH or scoped mTLS `vaultops-agent` + WireGuard / BYO-VLAN | Unit/integration tests; isolated multi-node DinD E2E (`tests/e2e/multihost.sh`) |
| Management API & UI (Optional) | Authenticated Go REST/OpenAPI server (`vaultops api`) + React/TypeScript dashboard scoped to Compose operations | Unit/security tests (RBAC, CSRF/Origin, lock conflicts, redaction), Vitest + Vite build |

## Pinned Component Catalog & Vulnerability Review

| Component | Version | Pinned Multi-Arch OCI Index Digest | Vulnerability & Compatibility Notes |
|---|---|---|---|
| `vaultops` CLI | `v0.1.0` | Built from source (`CGO_ENABLED=0`) | Trivy `0.76.2` (`vuln,secret`): 0 CVEs, 0 secrets (`go.mod` stdlib-only) |
| Vaultwarden | `1.37.5` | `vaultwarden/server@sha256:4fe17f415f90087377d37c755e0ea3cf189dcc6794e49cdd2a9adbb4937d9e1f` | Known SQLite account-key-rotation bug ([issue #7927](https://github.com/dani-garcia/vaultwarden/issues/7927)); avoid SQLite key rotation or use PostgreSQL |
| Caddy | `2.11.9` | `caddy@sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b` | Non-root `10001:10001`, `admin off`, `read_only: true` |
| Restic | `0.20.0` | `ghcr.io/restic/restic@sha256:ccb3af1abb107769156f339823d746722eba67bed2d0590a775a566ae7fc2454` | `--network none` for local backup/restore; scoped egress for `s3:` copy |
| PostgreSQL | `17.12` | `postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73` | 0 CRITICAL OS CVEs; unused `gosu` `CVE-2025-68121` blocked by `10001:10001` + `cap_drop: [ALL]` |
| Cloudflared | `2026.11.2` | `cloudflare/cloudflared@sha256:55c7e3e8d89d5e8d20b75a82f3602cbf98e06db406e73e282073cfdc5a9a3af6` | 0 Go CVEs, 0 CRITICAL OS CVEs (1 HIGH `libzstd1` `CVE-2026-124851`) |

## Native Bitwarden Client Compatibility Matrix

| Client | Expected Workflow | Verification Status |
|---|---|---|
| Bitwarden Web Vault / Browser Extensions | Self-hosted HTTPS (`https://<host>`) + Caddy internal CA | API/TLS/registration/sync verified synthetically; manual extension check required |
| Bitwarden Desktop (Linux/macOS/Windows) | Self-hosted server URL + OS root CA trust | Server protocol verified; manual desktop check required |
| Bitwarden Mobile (iOS/iPadOS/Android) | Self-hosted URL + device CA profile; push optional | Server API/WebSocket verified; physical-device test manual |
| Bitwarden CLI (`bw`) | `bw config server https://<host>` | Enrollment & `/api/ciphers` sync verified synthetically |

## Known Limitations & Unverified Paths

1. **Single-host and multi-host Compose scope:** Single-host Compose provides process supervision (`systemd` + `doctor --repair`) and encrypted recovery; multi-host Compose distributes eligible roles across explicit nodes without aggregating memory (`aggregateMemoryClaimed: false`) or providing automatic hardware HA (`hardwareHA: unsupported`).
2. **Deferred live external verification:** Live Cloudflare Tunnel edge, live R2/S3 object storage, live `ntfy`/SMTP delivery, physical-device Bitwarden client smoke checks, and physical Raspberry Pi + laptop multi-host hardware measurements remain unverified against live physical/cloud endpoints here.
3. **Vaultwarden `1.37.5` SQLite key rotation:** Documented upstream exception (`#7927`); use PostgreSQL if key rotation is required before a fixed upstream image is qualified.
4. **Tag-triggered Cosign signing & ARM64 DinD rerun:** Cosign OIDC release signing runs on `v*` tag pushes via [the release workflow](.github/workflows/release.yml); local DinD E2E passed (`23/23` checks) on Linux `amd64`, while native `arm64` DinD E2E runs in GitHub Actions.

## Measured RPO and RTO

VaultOps records actual observed metrics in `state/backup.json` and surfaces them via `vaultops status --json` and `vaultops restore-verify --json`:

- **Engineering objectives (not SLAs):** Hourly backups (`RPO <= 1h`), prepared replacement-host recovery (`RTO <= 30m`), weekly isolated restore verification.
- **Disposable DinD E2E measurements (`linux/amd64`, synthetic vault):** SQLite clean-host stage/integrity recovery measured `rpo=34s`, `stage rto=3962ms`; PostgreSQL clean-host stage/integrity recovery measured `rpo=60s`, `stage rto=4914ms`. These reflect synthetic DinD fixtures on the development host, not physical reference-hardware benchmarks; record target-host RPO/RTO with `vaultops backup` and `vaultops restore-verify` before trusting real credentials.

## Release Verification

Release artifacts published by [the release workflow](.github/workflows/release.yml) include `SHA256SUMS`, SPDX-2.3 SBOMs (`*.spdx.json`), and Sigstore Cosign bundles (`*.sigstore.json`):

```sh
sha256sum -c SHA256SUMS
cosign verify-blob --bundle vaultops-vX.Y.Z-linux-amd64.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp 'https://github.com/.*/.github/workflows/release.yml@.*' \
  vaultops-vX.Y.Z-linux-amd64
```
