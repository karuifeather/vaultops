# VaultOps

**Self-host your passwords. Automate the infrastructure. Own your data.**

VaultOps is an open-source infrastructure lifecycle management platform for [Vaultwarden](https://github.com/dani-garcia/vaultwarden). It aims to make self-hosted password management easy to deploy, secure, maintain, scale and recover across local, hybrid and cloud environments.

Start with an old laptop or a Raspberry Pi. Bring an existing homelab or Kubernetes cluster. Add cloud resources as your needs and budget grow. Keep the same password vault and remain in control of your infrastructure.

> **Project status:** Under development. This README describes the intended product and architectural direction, not a claim that all features are available today. Production support will be announced only for implemented, tested deployment combinations. Do not use an unqualified build as the sole store of real credentials.

## Why VaultOps?

Installing Vaultwarden is straightforward. Keeping a password manager secure, available and recoverable over time is a much harder problem.

Self-hosters are responsible for networking, TLS certificates, database management, security patches, encrypted backups, monitoring, failed upgrades and infrastructure recovery. A working Docker Compose file alone does not solve those problems.

VaultOps brings these operations into one configuration-driven management platform. Its goal is to deliver the operational convenience of managed hosting without requiring a subscription, a mandatory cloud account or an external control plane.

VaultOps is **not another password manager**. It operates the unmodified upstream Vaultwarden server and uses the existing Bitwarden client ecosystem. It does not implement its own vault encryption or need access to users' master passwords or decrypted credentials.

## Planned capabilities

| Area | Capability |
| --- | --- |
| Deployment | Guided installation, declarative configuration, preflight checks and repeatable provisioning |
| Infrastructure | Local, cloud and hybrid deployments; existing or newly provisioned infrastructure |
| Hardware | AMD64 and ARM64 support, secure node enrollment, resource-aware placement and safe node removal |
| Orchestration | Docker Compose and Kubernetes, without requiring Kubernetes for small installations |
| Networking | Dedicated private networks, CIDR conflict detection, segmentation, HTTPS and optional VLAN/VPC integration |
| Access | Local-first operation, optional remote access, temporary access and fail-closed emergency lockdown |
| Data | SQLite or PostgreSQL, persistent storage and qualified replication options |
| Backups | Consistent encrypted snapshots, local and offsite repositories, retention and automated restore verification |
| Recovery | Clean-host recovery, infrastructure migration and database-aware recovery from failed updates |
| Availability | Health checks, bounded self-healing, qualified single-active application failover and database redundancy |
| Security | Least privilege, secrets management, configuration auditing, image scanning and supply chain protection |
| Operations | Monitoring, alerts, controlled updates, diagnostics and configuration drift detection |
| Interfaces | CLI, guided terminal workflows, automation and an optional web management dashboard |

Security, backup, recovery, monitoring and process resilience are baseline capabilities for all supported deployment types. Advanced capabilities have technical prerequisites, not paid feature tiers.

## Deploy where you want

| Starting point | Intended deployment options |
| --- | --- |
| Old laptop or Raspberry Pi | Lightweight single-host deployment with local access, encrypted backups and process recovery |
| Multiple spare computers and Raspberry Pis | Mixed-architecture infrastructure with distributed supporting workloads and independent backup storage |
| Full-scale homelab | Kubernetes, PostgreSQL replication, distributed storage, advanced security and qualified failover — entirely local |
| Hybrid | Local primary infrastructure with optional cloud backups, monitoring or standby recovery |
| Cloud | Existing VPS, cloud-provisioned infrastructure or managed Kubernetes, with the same core lifecycle capabilities |
| Existing infrastructure | Bring your own database, DNS, network, storage, Kubernetes or supported observability services |

Add hardware incrementally, reserve resources for existing workloads and migrate between supported configurations without recreating your vault. The planner will recommend placements based on individual node capacity, architecture, storage, connectivity and failure domains rather than treating aggregate resources as one machine.

## Architecture

```mermaid
flowchart TD
    Clients[Bitwarden clients] --> LAN[Local DNS and HTTPS]
    Clients --> Remote[Optional remote ingress]
    Remote --> Fence[Fail-closed remote access fence]
    LAN --> Vault[Upstream Vaultwarden]
    Fence --> Vault
    Vault --> DB[(SQLite or PostgreSQL)]
    Vault --> Data[(Persistent vault data)]

    subgraph Ops[VaultOps management plane]
        CLI[CLI / TUI] --> Engine[Shared management engine]
        UI[Optional web dashboard] --> Engine
        Config[Declarative configuration] --> Engine
        Engine --> Inventory[Inventory and placement]
        Engine --> Lifecycle[Deployment and updates]
        Engine --> Network[Network isolation and access]
        Engine --> Security[Security and policy]
        Engine --> Monitor[Monitoring and alerts]
        Engine --> Recovery[Backup and recovery]
    end

    Network --> Fence
    Inventory --> Providers[Compose / Kubernetes / provisioning providers]
    Lifecycle --> Providers
    Providers --> Hardware[Local hardware / NAS / optional cloud]
    Providers --> Vault
    Security --> Providers
    Vault -. health .-> Monitor
    DB --> Recovery
    Data --> Recovery
    Recovery --> Backup[Encrypted backup repositories]
    Backup --> Local[(Independent local storage)]
    Backup --> Offsite[(Optional offsite storage)]
    Backup --> Verify[Isolated restore verification]
    Verify --> Monitor
```

This is a high-level end-state view. The complete architecture, network boundaries, provider contracts and failure-handling requirements are defined in [ARCHITECTURE.md](ARCHITECTURE.md).

The management plane is separate from password traffic. A management dashboard or controller failure should not interrupt an otherwise healthy vault. Kubernetes scheduling and established infrastructure tools are reused instead of building a competing orchestrator.

## Use your existing password manager clients

VaultOps manages the server infrastructure. Users access their passwords through the official [Bitwarden applications](https://bitwarden.com/download/):

- iOS and Android apps with system autofill and supported biometric unlock.
- Chrome, Firefox, Safari, Edge and other supported browser extensions.
- macOS, Windows and Linux desktop applications.
- Vaultwarden web vault and Bitwarden CLI (`bw`).

Configure the client's self-hosted server URL to connect to your deployment. With correctly configured local DNS and TLS, the same hostname can work at home and remotely when remote access is enabled.

Master passwords, vault locking, MFA, recovery codes, emergency access, passkeys and other account features are handled by Vaultwarden and its compatible clients. Exact behavior depends on upstream compatibility; VaultOps does not reproduce 1Password's separate Secret Key. Guided migration from 1Password is planned, including checks for items that may not transfer automatically.

## Local first. Remote access by choice.

Local installations are designed to keep functioning on the LAN during an internet outage, provided local dependencies and trusted certificates remain available. Cloud-only installations necessarily depend on connectivity to their host.

Optional remote access providers include Cloudflare Tunnel, Tailscale, WireGuard and direct HTTPS. Public access is off by default. Local ingress and remote ingress are independent, so disabling remote access should not interrupt local vault operations.

The planned CLI includes controls such as:

```sh
vaultops access enable --duration 72h
vaultops access disable
vaultops access lockdown
vaultops access status
```

These commands are illustrative until released. Disabling access must fence managed remote paths at the origin, terminate active remote connections and persist across restarts. DNS deletion alone is not sufficient. VaultOps cannot control unknown or independently configured access paths, nor erase cached vault data on remote devices.

## Reliability and recovery

The objective is not just one-command installation, but dependable recovery.

Every supported deployment should be able to create consistent encrypted backups of its database, vault files and required configuration, verify restorability and recover on replacement infrastructure. Recovery credentials must remain available outside the vault itself. Offsite storage is optional; independent local backup storage is supported.

A single physical server can recover from process failures but cannot provide hardware-level high availability. Redundancy, automatic failover and site-level disaster recovery require appropriate independent resources and validated topology. Replication does not replace backups.

## Technology direction

The planned stack includes Go for the management engine and CLI, React and TypeScript for the optional dashboard, Docker Compose and Helm/Kubernetes for deployment, OpenTofu and Ansible for provisioning, Restic for encrypted backups, and established networking, PostgreSQL, observability and security tooling.

Components are selected for actual product requirements. Kubernetes, cloud services, advanced monitoring and runtime security are not mandatory for a basic installation. The authoritative provider and technology decisions are in the architecture and roadmap.

## Getting started

Installation commands and a supported-platform matrix will be published as implementations pass their release gates. There is no production-ready installation procedure claimed by this README.

The CLI creates and validates local configuration and produces a read-only network proposal. Set `networking.lanAddress` to a private IPv4 address assigned to the intended active LAN interface to preview the owned bridge names, HTTPS listener and nftables rules. Current pinned candidate digests enable `apply` under a documented upstream exception for Vaultwarden `1.37.5` ([issue #7927](https://github.com/dani-garcia/vaultwarden/issues/7927) SQLite account-key-rotation bug); production use still requires a fixed upstream release and full host verification.

For the intended local DNS name, Caddy root-certificate trust, native client setup and 1Password import limits, see the [local access guide](LOCAL_ACCESS.md). See [BACKUP & RECOVERY](RECOVERY.md), [UPDATES & OPERATIONS](UPDATES.md), [DASHBOARD & API](DASHBOARD.md), [MULTIHOST](MULTIHOST.md), [UNINSTALL](UNINSTALL.md), and the [SUPPORT MATRIX](SUPPORT_MATRIX.md) for current platform support, vulnerability disposition, measured RPO/RTO tracking, and known limitations. Complete enrollment, sync, backup and clean-host recovery checks on qualified disposable hardware before using real credentials.

To understand or contribute to development, start with the project specifications:

| Document | Purpose |
| --- | --- |
| [PRD.md](PRD.md) | Product scope, requirements and acceptance criteria |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Complete end-state blueprint and technical design |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Trust boundaries, threats, controls and verification |
| [ROADMAP.md](ROADMAP.md) | Implementation milestones and release gates |
| [CODE_QUALITY.md](CODE_QUALITY.md) | Engineering standards, testing and code quality |
| [AGENTS.md](AGENTS.md) | Repository instructions for contributors and coding agents |
| [Foundation CI workflow](.github/workflows/foundations.yml) | Checks for the foundation milestone |

## Contributing and security

Contributions should address approved requirements and follow the current milestone. Significant scope or architecture changes require maintainer approval and a documented architecture decision. Follow SOLID, DRY, KISS, YAGNI and the repository's code-size, testing and security rules. Do not introduce unnecessary services or dependencies.

Never include real vault data, master passwords, tokens or recovery credentials in issues, fixtures or logs. Report vulnerabilities privately through GitHub Security Advisories. Public issues must never contain vulnerability reports. See the [reporting process and verification status](SECURITY.md).

## License and upstream projects

[Copyright 2026 karuifeather](NOTICE).

VaultOps source is licensed under [Apache-2.0](LICENSE). The platform operates unmodified upstream Vaultwarden as a separate AGPL-3.0 application. Other components retain their respective licenses. See the [third-party notices](THIRD_PARTY_NOTICES.md). VaultOps is an independent project and is not an official Bitwarden or Vaultwarden product.

---

**Start anywhere. Deploy anywhere. Expand anytime. Own everything.**
