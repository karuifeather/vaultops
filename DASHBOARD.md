# Optional Management API & Local Dashboard

VaultOps includes an **optional** authenticated OpenAPI management API and React/TypeScript web dashboard scoped to local and multi-host Compose operations. Core CLI commands, LAN vault synchronization, and emergency remote lockdown work identically without running this service.

## Security Model

- **Local/private by default:** `vaultops api serve` refuses non-loopback listen addresses (`0.0.0.0` or LAN IPs) unless TLS (`--tls-cert` and `--tls-key`, TLS 1.3 minimum) is provided. Loopback HTTP (`127.0.0.1`) requires explicit `--allow-insecure-loopback-http`.
- **No anonymous admin:** Create operator accounts explicitly via `vaultops api user-add`. Passwords are stored salted and hashed with PBKDF2-HMAC-SHA256 (`210,000` iterations) in `state/api-users.json` (`0600`); bearer tokens are stored as SHA-256 digests only.
- **Role-based access control:**
  - `viewer`: read-only status, diagnostics, events, audit trail, redacted logs, inventory, placement, and update plan preview.
  - `operator`: `viewer` plus remote enable/disable/lockdown, bounded service repair, encrypted backup, isolated restore verification, update apply, opt-in node discovery, and safe node drain.
  - `admin`: `operator` plus emergency lockdown unlock (`unlock-vaultops-remote-access`), single-use node enrollment token issuance, and API user listing.
- **CSRF & browser isolation:** Browser logins issue `HttpOnly; SameSite=Strict` session cookies paired with an in-memory `X-CSRF-Token` header and `Origin`/`Referer` checks. No secrets are stored in `localStorage` or `sessionStorage`, and the API never exposes a Docker socket or raw shell execution.
- **Shared engine & audit:** API endpoints call the same `internal/management` engine as the CLI, honor deployment operation locks (`409 Conflict` when busy), and append actor-attributed entries (`api:<username>`) to `state/audit.jsonl`.
- **Guided Bitwarden Setup tab:** Bridges operators to Bitwarden without touching master passwords—provides step-by-step local DNS guidance (router override, `/etc/hosts`, or Pi-hole/AdGuard/dnsmasq), public-only Caddy root CA download (`GET /api/v1/client-setup/ca.crt`, never private keys) with SHA-256 fingerprint and OS trust steps, timed single-IP signup controls (`POST /api/v1/enroll/open`), and Bitwarden Web/Desktop/Mobile/CLI connection instructions.

## Usage

1. Create an operator account (reads password from stdin or generates a one-time credential):

```sh
printf '%s\n' 'replace-with-strong-passphrase' | vaultops api user-add --root /srv/vaultops/home --username admin --role admin --password-stdin
```

2. Build the optional static dashboard bundle:

```sh
npm ci --prefix dashboard && npm run --prefix dashboard build
```

3. Start the API and optional dashboard locally:

```sh
vaultops api serve --root /srv/vaultops/home --listen 127.0.0.1:8443 --allow-insecure-loopback-http --ui-dir ./dashboard/dist
```

To expose on a private LAN interface with TLS 1.3:

```sh
vaultops api serve --root /srv/vaultops/home --listen 192.168.1.101:8443 --tls-cert /etc/vaultops/api.crt --tls-key /etc/vaultops/api.key --ui-dir ./dashboard/dist
```

4. Disable the optional UI/API at any time by stopping `vaultops api serve`; Vaultwarden, local HTTPS, backups, and all `vaultops` CLI commands continue unaffected.

## Deferred Extensions

Kubernetes cluster views, GitOps ownership, Kyverno/Falco policies, Prometheus/Grafana dashboards, cloud/hybrid provisioning, temporary remote leases, and multi-deployment aggregation remain deferred until after Kubernetes and Cloud/Portability delivery (see [ROADMAP.md](ROADMAP.md)).
