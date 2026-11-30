# VaultOps — Product Requirements Document

- Status: Proposed baseline for implementation; no capabilities claimed as shipped.
- Version: 0.1.0
- Working name: VaultOps (name and trademark availability not verified).
- Normative companions: [Architecture](ARCHITECTURE.md), [Threat model](THREAT_MODEL.md), [Roadmap](ROADMAP.md), [Code quality](CODE_QUALITY.md).

## 1. Product vision

VaultOps is an open-source infrastructure lifecycle management platform dedicated to deploying and operating upstream Vaultwarden securely across local, hybrid and cloud infrastructure. It provides the convenience of managed hosting without requiring a hosted control plane, subscription, or surrender of infrastructure ownership.

The product must be useful to its own maintainers and to real self-hosters, not a technology showcase or certification lab. Its primary promise is dependable operation and recoverability, not merely installation. Kubernetes and security technologies are adopted for demonstrated production needs.

## 2. Product principles

- **Local-first:** A local deployment must support normal LAN vault operations without WAN connectivity, when local dependencies are healthy and certificates are valid.
- **Deploy anywhere supported:** One old laptop, mixed Raspberry Pis, a full homelab, a VPS, existing Kubernetes, or a hybrid topology.
- **Capability parity:** Hosting location, budget and orchestration method are independent choices. No artificial feature tiers; implementation constraints must be explicit.
- **Reliability for everyone:** Backups, verified recovery, security baseline, monitoring, safe updates and process recovery are universal, including low-resource installs.
- **Progressive resilience:** Additional machines and independent failure domains can improve availability without recreating the vault.
- **Private by default:** Dedicated logical private networks, least-privilege segmentation and opt-in, independently controlled, fail-closed remote ingress.
- **User-owned:** No mandatory cloud account, vendor control plane, telemetry, license paywall or subscription. Third-party costs are optional and disclosed.
- **Reuse upstream:** No Vaultwarden fork, custom password manager clients or custom cryptography.
- **Simple operations:** A novice can follow a guided flow; an expert can bring existing infrastructure and override safe placement decisions.
- **Honest guarantees:** Never equate backups, replicas, single-host orchestration or virtual machines with physical HA. Report actual protection and verification status.

## 3. Users and success journeys

| Persona | Starting point | Expected outcome |
|---|---|---|
| Beginner | One spare laptop; little Linux knowledge | Guided setup, LAN access, encrypted backups, recovery instructions |
| Resource-constrained | One or two Raspberry Pis; no cloud budget | Lightweight deployment; distribute eligible services; independent backup target if available |
| Homelab operator | Mixed AMD64/ARM64 machines, NAS, existing cluster | Use existing capacity; opt into all compatible HA/security/observability capabilities locally |
| Hybrid operator | Local server plus optional cloud budget | Select offsite backups, external monitoring or standby recovery independently |
| Cloud-only operator | VPS or existing managed Kubernetes | Same core lifecycle tools; clearly disclose dependence on internet and provider |
| Power user | Existing PostgreSQL, DNS, storage, GitOps | Integrate without replacing or taking ownership of unrelated infrastructure |

Key journeys: install; enroll devices; sync from native clients; enable/disable remote ingress; expand hardware; patch; observe; restore; migrate; safely remove infrastructure; uninstall without losing backups.

## 4. Requirement conventions

P0 = essential baseline for first supported release; P1 = expanded production capability; P2 = advanced capability requiring qualification. Priority governs delivery order, not licensing. All are target end-state requirements unless explicitly deferred. Support is claimed only for tested combinations. A requirement may be fulfilled through a lightweight backend or an existing dependency rather than a new service.

### 4.1 Core and user experience

| ID | Priority | Requirement / acceptance intent |
|---|---|---|
| CORE-001 | P0 | Local-first operation; cloud-independent local data plane. |
| CORE-002 | P0/P1 | Local and existing VPS deployment in P0; automated cloud/hybrid provisioning in P1. |
| CORE-003 | P0 | No artificial capability tiers; explain prerequisites and supported combinations. |
| CORE-004 | P0 | Open-source functionality, no mandatory subscription, telemetry or hosted control plane. |
| CORE-005 | P0 | Versioned declarative configuration, interchangeable provider interfaces, strict validation. |
| CORE-006 | P0 | Lightweight single-host deployment on qualified low-resource Linux systems. |
| CORE-007 | P1/P2 | Full homelab deployment; validated HA and advanced security available locally. |
| CORE-008 | P1 | Incremental expansion and migration without re-creating user accounts or vaults. |
| CORE-009 | P0 | Consistent encrypted backup, restoration and recovery workflow for all supported installations. |
| CORE-010 | P0 | Health monitoring, startup on reboot and bounded process recovery; never claim host HA on one host. |
| CORE-011 | P0 | Universal secure defaults, explicit exceptions, actionable security diagnostics. |
| CORE-012 | P0 | Remote ingress disabled by default; independent local access. |
| CORE-013 | P0/P1 | Bring-your-own host/storage in P0; existing DB, DNS, clusters and observability integrations expanded in P1. |
| CORE-014 | P0 | Resource and dependency preflight; detect unsafe or unsupported plans. |
| CORE-015 | P1 | Budget-aware infrastructure planner with explicit estimate assumptions and optional cloud choices. |
| CORE-016 | P0 | Portable config, recovery manifest and documented independent recovery credentials. |
| CORE-017 | P0 | Local deployment does not need external services for LAN vault operations. |
| CORE-018 | P0 | Report achievable resilience, failed checks, dependency exposure and unverified claims. |
| UX-001 | P0 | Guided CLI; noninteractive, idempotent automation and dry-run/plan output. |
| UX-002 | P0 | Native Bitwarden clients: iOS/iPadOS, Android, desktop, extensions, CLI; tested compatibility matrix. |
| UX-003 | P0 | Guided 1Password migration using upstream import; identify unsupported item types, attachments, passkeys and sensitive plaintext exports. |
| UX-004 | P1 | Optional local web dashboard using the same management API/operation engine as CLI. |
| UX-005 | P0 | Accessible docs for install, access, updates, recovery, diagnostics, uninstall and support limits. |
| UX-006 | P1 | Manage multiple independent deployments explicitly; no central SaaS requirement. |

### 4.2 Infrastructure and heterogeneous hardware

| ID | Priority | Requirement / acceptance intent |
|---|---|---|
| INFRA-001 | P1 | Enroll mixed-capability physical devices; no identical hardware requirement. |
| INFRA-002 | P0/P1 | Linux AMD64 and ARM64 single-host in P0; mixed-architecture placement in P1. |
| INFRA-003 | P1 | Multi-host LAN deployments; explicit placement for Compose, native scheduling for Kubernetes. |
| INFRA-004 | P0 | Inspect CPU, memory, disk, OS, runtime, network and resource reservations; discovery is opt-in. |
| INFRA-005 | P1 | Explicit trusted SSH enrollment or expiring enrollment token; revoke node identity. |
| INFRA-006 | P1 | Capacity-aware placement; per-node fit, image architecture, latency, storage and failure domains. |
| INFRA-007 | P1 | Explain recommendations; allow validated manual placements and pins. |
| INFRA-008 | P0 | Reserve CPU, memory and disk for existing workloads; respect user limits. |
| INFRA-009 | P1 | Add nodes without vault reinstallation. |
| INFRA-010 | P1 | Safe drain/removal with quorum, data, capacity, backup and redundancy checks. |
| INFRA-011 | P1 | Local and cloud resource integration through explicit secure connectivity and provider interfaces. |
| INFRA-012 | P1 | Migrate existing vault across qualified storage, nodes, orchestrators and providers. |
| INFRA-013 | P1 | Model node, disk, power, network, site and region failure domains; flag shared risks. |
| INFRA-014 | P0 | Verify architecture and version compatibility for every selected component. |
| INFRA-015 | P0 | Never modify unrelated workloads or existing infrastructure without explicit authorization. |
| INFRA-016 | P1 | Inventory, node health, capacity, placement and drift reporting. |
| INFRA-017 | P1 | BYO Kubernetes and optional K3s/kubeadm provisioning; OpenTofu/Ansible for infrastructure as appropriate. |

### 4.3 Networking and remote access

| ID | Priority | Requirement / acceptance intent |
|---|---|---|
| NET-001 | P0 | LAN-only default with authenticated, trusted HTTPS; no public listener. |
| NET-002 | P0 | WAN outage does not break local data-plane dependencies; test with WAN disconnected. |
| NET-003 | P0 | Independently enable/disable all VaultOps-managed remote ingress. |
| NET-004 | P0 | Access transitions do not restart Vaultwarden/DB or interrupt healthy LAN sessions. |
| NET-005 | P0 | Fail-closed origin fence; terminate existing remote streams and stop remote connectors. |
| NET-006 | P0 | Stable vault URL using split-horizon DNS or validated equivalent; guide client DNS exceptions. |
| NET-007 | P0 | Separate remote ingress policy from outbound backup/update/push/notification permissions. |
| NET-008 | P0 | Disabled/lockdown state survives reboot, crashes, upgrades and reconciliation. |
| NET-009 | P0 | Local emergency lockdown, suspends schedules; explicit authenticated unlock. |
| NET-010 | P0 | Verify origin fence, connectors and local access; external check where available; distinguish unverified. |
| NET-011 | P1 | Time-limited access with durable expiration and fail-closed clock/lease uncertainty. |
| NET-012 | P0 | Local reliability controls remain active when remote ingress is disabled. |
| NET-013 | P0 | Audit access changes, actor, result, duration and effective state. |
| NET-014 | P0/P1 | Cloudflare Tunnel and local HTTPS first; private VPN and direct HTTPS providers qualified incrementally. |
| NET-015 | P2 | Fully disconnected install/update/maintenance workflow with local CA and offline artifacts. |
| NET-016 | P0 | Do not put browser-interactive access challenges in front of native client API by default. |
| NET-017 | P0 | Scope remote lockout to managed service paths; detect likely bypasses and explain unmanaged paths. |

| NET-018 | P0 | Dedicated logical private networks by default; isolate ingress, application, data, management and backup roles without requiring five physical subnets. |
| NET-019 | P0 | Discover relevant host routes and known LAN, runtime, VPN and provider address ranges; allocate non-overlapping private CIDRs or validate user-specified ranges. Reject unresolved conflicts. |
| NET-020 | P0 | Default-deny service communication with explicit required flows and independent egress policy; enforce and verify on supported backend, including IPv4/IPv6. |
| NET-021 | P1 | Secure multi-host private routing or overlay, with authenticated encrypted links on untrusted networks; no mandatory internet control plane. |
| NET-022 | P1 | Optional bring-your-own VLAN/subnet integration; do not require VLAN hardware or modify router/switch configuration implicitly. |
| NET-023 | P1 | Provision dedicated cloud VPC or equivalent where supported; private workload/data subnets, scoped ingress, controlled egress and cost-aware routing. |
| NET-024 | P0/P1 | Integrate existing networks safely (local P0, multi-host/cloud P1); validate policies, CIDRs and ownership, preserve unrelated services. |
| NET-025 | P1 | Optional encrypted hybrid site links with narrowly scoped routes and no bypass of remote-off policy; prefer independent failure domains. |
| NET-026 | P0 | Verify allowed and denied paths, exposed listeners and isolation after apply/reboot; report drift and unknown state; close unsafe managed remote paths. |
| NET-027 | P0/P1 | LAN networking independent of WAN; P0 single-host, P1 multi-host. Support local DNS and routing without external coordination. |
| NET-028 | P0 | Explicit network plan/approval, scoped reconciliation and recovery; never overwrite unrelated routes, firewall rules, interfaces or networks. |

### 4.4 Data protection and availability

| ID | Priority | Requirement / acceptance intent |
|---|---|---|
| DATA-001 | P0 | SQLite and PostgreSQL supported on qualified single-host setups; DB is private. |
| DATA-002 | P0 | Back up DB, attachment/send files, keys, relevant config and version manifest as a coherent recovery point. |
| DATA-003 | P0 | Restic encryption; local and at least one qualified remote storage adapter; no plaintext export by default. |
| DATA-004 | P0 | Scheduled backup, retention, integrity checks, alerts and documented recovery credentials outside vault. |
| DATA-005 | P0 | Verify restore end-to-end at onboarding or explicitly report not verified; repeat on a configurable schedule. |
| DATA-006 | P0 | Recover on a clean replacement host without depending on original host or original VaultOps state. |
| DATA-007 | P1 | Qualify R2/S3/B2, SFTP, NAS and local S3-compatible backends; no mandatory provider. |
| DATA-008 | P1 | Supported SQLite/PostgreSQL migration and cross-host/orchestrator migration with reconciliation and rollback plan. |
| DATA-009 | P1 | PostgreSQL WAL/PITR; distinguish DB recovery point from full vault-consistent recovery point. |
| DATA-010 | P2 | Independently controlled retention/immutable or offline copy, tested with backup engine semantics. |
| AVAIL-001 | P0 | Restart-on-failure, bounded unhealthy-service remediation and auto-start on reboot. |
| AVAIL-002 | P0 | Monitor vault, DB, storage, DNS/TLS, backups and local health; external monitoring optional. |
| AVAIL-003 | P0 | Safe update pipeline: pinned artifacts, compatibility check, backup, validation and recovery plan. |
| AVAIL-004 | P1 | Kubernetes rescheduling, storage topology, disruption budgets and safe node maintenance. |
| AVAIL-005 | P2 | Single-active Vaultwarden failover; fence previous writer and coordinate DB/file state. |
| AVAIL-006 | P2 | Qualified DB quorum/replication and redundant storage/networking; distinguish RPO and RTO. |
| AVAIL-007 | P2 | Alternate-site recovery and optional failover with independent failure domains. |
| AVAIL-008 | P0 | Do not claim health, restored state, remote closure or HA without adequate evidence. |

### 4.5 Security and operations

| ID | Priority | Requirement / acceptance intent |
|---|---|---|
| SEC-001 | P0 | No collection of master passwords/decrypted vault items; upstream crypto unchanged. |
| SEC-002 | P0 | Secure onboarding; disable public registration after enrollment; private/disabled upstream admin page. |
| SEC-003 | P0 | Least privilege, minimal container privileges, private DB, secret redaction and supported OS baseline. |
| SEC-004 | P0 | Separate secret material from configuration; protected credentials and recoverable keys. |
| SEC-005 | P0 | Pin release artifacts; vulnerability scanning, SBOM, signed VaultOps releases and advisory workflow. |
| SEC-006 | P1 | Kubernetes RBAC, NetworkPolicies, Pod Security Standards, security contexts and admission enforcement. |
| SEC-007 | P2 | Optional runtime detection, stronger admission policies and host controls where compatible. |
| SEC-008 | P0 | Audit sensitive operations; authenticate management, enforce authorization, no public privileged API. |
| SEC-009 | P0 | No automatic destructive operations or deletion of backup repositories during uninstall. |
| SEC-010 | P0 | Published threat model, disclosure process, update and support policy before release. |
| OPS-001 | P0 | Status, doctor, sanitized logs, backup, restore, update, audit and access CLI commands. |
| OPS-002 | P0 | Local notifications/events; optional SMTP/ntfy and other adapters without secrets in payloads. |
| OPS-003 | P1 | OpenAPI management API, optional dashboard, GitOps, Prometheus/Grafana and richer integrations. |
| OPS-004 | P1 | Cloud provisioning with explicit costs, ownership, plan/apply and non-destructive defaults. |

## 5. Acceptance and supported targets

| Target | Proposed measurable objective (not a guarantee) |
|---|---|
| Prepared host installation | Under 10 minutes for reference minimal deployment, excluding downloads and provider propagation |
| Reference single-host RPO | At most 1 hour of data loss when hourly backups complete and remain recoverable |
| Reference recovery RTO | At most 30 minutes on prepared replacement host for defined reference dataset/network |
| Qualified HA RPO/RTO | Under 5 minutes each for specified node failure scenarios; must measure and publish boundaries |
| Access closure | Origin fence applied and existing managed remote sessions cut; measure elapsed time; no false success |
| Backup schedule | Hourly default; daily/weekly/monthly retention configurable; verify weekly by default |
| Advisory response | Review critical advisories within 24 hours of detection as a maintainer target, not SLA |
| Supported platforms | Linux AMD64/ARM64 first; other hosts via qualified Linux VM; ARM32 not promised |

Use measured RPO from last recoverable point, not merely the configured interval. Publish test hardware, dataset, versions, network and observed results. See roadmap for release gates.

## 6. Explicit scope boundaries

- No certification labs, exam-specific modules, generic cloud control plane or general-purpose scheduler.
- No custom vault protocol, encryption, password clients, secret manager or identity provider.
- No mandatory Kubernetes, PostgreSQL, cloud, external metrics stack, dashboard or AI.
- No arbitrary multi-writer Vaultwarden scaling; no automatic stretched cluster across WAN by default.
- No unrelated server management, broad device scanning, automatic router modification, or unmanaged resource takeover.
- No hidden telemetry, license-based functionality split, invented HA guarantees or unsupported platform claims.
- No blanket promise that all components or all providers are interchangeable; compatibility is proven, not assumed.

## 7. Scope and change governance

This document is the approved-intent baseline when adopted by the repository owner. New features, dependencies, services, providers, security exceptions or material changes to the diagram must be proposed deliberately before implementation. Link the change to a requirement, user problem, alternatives, operational/security costs, acceptance tests and affected docs. Record significant decisions in an ADR, obtain maintainer approval, then update the canonical docs together. Accidental scope drift must be corrected, not silently normalized. See CODE_QUALITY.md for enforcement and review rules.
