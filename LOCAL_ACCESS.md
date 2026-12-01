# Local access and client setup

This guide describes the intended local-only Compose path. It is not a supported installation procedure until the release qualification and disposable-host acceptance gates pass.

## Hostname and HTTPS trust

By default, the local URL is `https://<deployment-name>.home.arpa`. For split-horizon LAN + remote access, set `networking.local.hostname` and `networking.remote.hostname` to the same DNS name (for example `vault.example.com`). Configure your LAN DNS resolver with an A record for that hostname pointing to the `networking.lanAddress` in the deployment configuration. Do not add router port forwarding for the LAN listener. Devices using VPN, private DNS or DNS over HTTPS may bypass your LAN resolver; configure those devices to use the local answer when on the LAN. The LAN DNS resolver and route must remain available when WAN is disconnected.

The proxy uses [Caddy's internal CA](https://caddyserver.com/docs/caddyfile/directives/tls#internal). Its root certificate is stored under the deployment root at `caddy-data/caddy/pki/authorities/local/root.crt`. Before enrolling a device, compare that certificate's fingerprint with a copy obtained through the trusted local host path, then install the root certificate into that device's **trusted CA store** using its operating system's certificate-management instructions. Trust must be established separately on each client device. Do not bypass certificate warnings, use insecure TLS settings or copy the CA private key. Keep `caddy-data` and the CA key in protected backup and recovery material. Caddy's root may need manual trust installation when it runs in a container, as its [documentation explains](https://caddyserver.com/docs/caddyfile/directives/tls#internal).

After DNS and trust setup, open the URL in a browser. A browser warning or an unexpected certificate is a stop condition. `vaultops doctor --root DIR` should report verified policy, listener, HTTPS, and DNS; it does not replace an external LAN client test. Disconnect WAN on a disposable host and repeat LAN access and sync before qualification.

## Account enrollment and native clients

Registration is disabled in the rendered stack by default. On a qualified disposable installation, start a bounded signup window for one LAN client address:

```sh
vaultops enroll --root /path/to/deployment --client-ip 192.168.1.20 --minutes 10
```

The command schedules and verifies a systemd closure timer before opening registration. The Caddy registration endpoint is limited to that client address; the timer closes the window after at most 15 minutes. Complete account creation through the trusted HTTPS URL, then close the window immediately:

```sh
vaultops enroll-close --root /path/to/deployment
```

The boot unit forces registration closed before starting the stack after a reboot. A closure error is an unsafe state: verify registration is denied and isolate the host from clients until repaired. VaultOps never requests or stores a master password. After closure, use the official Bitwarden client login screen to select **Self-hosted** and enter the same HTTPS URL. [Bitwarden's client instructions](https://bitwarden.com/help/change-client-environment/) cover browser, mobile, desktop and CLI; the CLI uses `bw config server https://<deployment-name>.home.arpa` after logout. Confirm item sync and an attachment from two devices on the LAN, then repeat with WAN disconnected. Optional push features may have separate internet dependencies.

## Moving from 1Password

Use [Bitwarden's 1Password import guide](https://bitwarden.com/help/import-from-1password/) after a verified recovery point exists. Review item counts and sample items before deleting anything from 1Password. Bitwarden states that importing the same file twice creates duplicates and that some content, including file attachments and Sends, requires separate handling. Export files may contain readable secrets; keep them on a trusted device and remove them after a checked import. Check current format and client support in the official guide before choosing an export method. VaultOps does not ingest exports or collect a 1Password account password or Secret Key.

## Remote access controls (Cloudflare Tunnel)

When configured with `networking.remote.provider: "cloudflare"`, `apply` renders an isolated `tunnel` service and installs the remote origin fence closed by default (`state/access.json`). Remote traffic traverses a dedicated remote-only Caddy origin listener (`:8444`, `/admin*` blocked) isolated from the LAN HTTPS listener.

```sh
sudo vaultops access enable --root /srv/vaultops/home
sudo vaultops access disable --root /srv/vaultops/home
sudo vaultops access lockdown --root /srv/vaultops/home
sudo vaultops access unlock --root /srv/vaultops/home --confirm unlock-remote-access
vaultops access status --root /srv/vaultops/home
vaultops audit --root /srv/vaultops/home
```

- `disable` and `lockdown` close the kernel nftables origin fence and stop `tunnel` without restarting Vaultwarden, PostgreSQL, or LAN sessions, even during a Cloudflare API outage.
- `lockdown` persists across reboots and blocks `access enable` and boot reconciliation until explicitly cleared with `access unlock`, which returns to `disabled`.
- `postgres` (`17.12-alpine3.24`) and `cloudflare/cloudflared` (`2026.11.2`) multi-arch OCI index digests are pinned in `compose.QualifiedImages()`; native physical-device Bitwarden client verification over live Cloudflare edge remains manual release evidence.
