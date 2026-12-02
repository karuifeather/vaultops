# VaultOps — Implementation Roadmap and Release Gates

Status: Proposed ordered delivery plan; no calendar or readiness guarantees. Canonical requirements: [PRD](PRD.md), [Architecture](ARCHITECTURE.md), [Threat model](THREAT_MODEL.md), [Code quality](CODE_QUALITY.md).

## 1. Execution strategy

Build vertical slices that deliver real user value. Start with a fully recoverable single-host system, then expand toward heterogeneous infrastructure and Kubernetes. Do not ship an installer without a recovery path. Do not implement every provider at once. Each milestone has scope, evidence and exit gates. Partial features must be marked experimental or unavailable; do not advertise the final diagram as shipped functionality.

No certification labs. Use disposable synthetic environments for automated tests, benchmarks and failure injection only. Production installations must not be used as destructive test environments. The project should solve the maintainer's own self-hosting needs and serve real users; portfolio claims derive from observed implementation and evidence.

## 2. Milestones

| Milestone | Scope | Exit gate |
|---|---|---|
| M0 — Foundations | Normative docs, ADRs, upstream research, skeleton, CI | Approved scope, threat model, dependency/version/license decisions and test plan |
| M1 — Private minimum reliable product | Compose, local HTTPS/DNS, SQLite, core CLI, startup, monitoring | LAN vault sync, WAN-off operation, backup/restore on clean host |
| M2 — Remote controls and PostgreSQL | Cloudflare adapter, origin fence, lockdown, PostgreSQL, R2-compatible backup | Closure under provider failure and reboot; native clients; consistent restore |
| M3 — Managed operations | Controlled updates, scheduled verify, recovery UX, auditing and notifications | Full P0 reliability/security gate; candidate initial supported release |
| M4 — Resource expansion | Secure multi-host inventory/enrollment, mixed architecture, placement, safe removal | Old laptop + ARM64 node(s), qualified redistribution and cross-host restore |
| M7a — Core Management API & UI (ahead of M5) | Optional OpenAPI management API and React/TypeScript dashboard scoped to M1–M4 capabilities | Authn/authz/RBAC, CSRF/session, shared engine parity, no privileged socket, optional disable |
| M5 — Kubernetes | Helm, existing cluster, optional K3s/kubeadm, CNPG, native policies and storage | Qualified mixed-node deployment; storage/recovery/upgrade tests |
| M6 — Cloud and portability | OpenTofu/Ansible, VPS/cloud, hybrid, migration, budget planner, private networking | Tested provider combinations, no WAN dependency in local-first plans |
| M7b — Advanced operation and security | Kubernetes/cloud UI extensions, GitOps, metrics, policy/runtime security, temporal access | Authz/security tests, ownership separation, resource footprint qualification |
| M8 — Resilience and stable release | Qualified HA, independent failure domains, PITR, offline options, alternate-site recovery | Published fault matrix, measured RPO/RTO, external review as feasible, v1.0 readiness |

The order is deliberate, not a waterfall. Small compatible improvements may land earlier after approval and dependency gates. No later milestone may weaken a previously passed baseline. P2 features may remain clearly experimental until validated; if not delivered, update the release scope explicitly rather than imply they exist.

## 3. Milestone details

### M0 — Architecture, repo and decisions

Deliver: docs at repo root, ADR template, issue/PR templates, `SECURITY.md`, license review, Go module/package boundaries, versioned config draft, CI and line-limit checker. Establish threat/test matrix and reference hardware. Evaluate upstream Vaultwarden versions, data layout, backup procedures, supported architectures, TLS/client behavior and license/distribution obligations. Decide exact dependencies only after validation.

Exit: build and test skeleton on AMD64 and ARM64; document supported OS/runtime targets and ownership model. No implementation outside approved scope. Establish fixture policy (synthetic data only).

### M1 — Single-host local-first vertical slice

Deliver: local CLI init/plan/apply/status/doctor; strict config validation, host preflight and resource reservations; Docker Compose with pinned Vaultwarden and SQLite; dedicated private container networks, CIDR validation, scoped default-deny policies and isolation probes; independent LAN HTTPS and local DNS guidance; registration bootstrap; no remote listener; startup on reboot and bounded health remediation; local events/log redaction; encrypted local backup and clean-host restore with independent recovery kit. Use upstream Bitwarden apps; document 1Password import and limitations.

Exit: a new user follows docs on reference low-resource Linux host, synchronizes via native client, disconnects WAN and continues LAN operation, restarts host and recovers service. Backup has DB/files/keys/manifest; clean-host restore verifies synthetic sync and attachments. Test failure, conflicting CIDRs, denied cross-zone/IPv6 paths, policy drift and bad config; verify existing host networking is preserved. Never use real master password as automated fixture. Record reference resource use.

### M2 — Remote access, PostgreSQL and offsite protection

Deliver: remote flag and durable state, separate remote-only origin path and fence, Cloudflare Tunnel adapter, split-horizon DNS, native-client compatible policies, emergency lockdown/unlock, external verification when available. SQLite and PostgreSQL backup support, qualified remote storage (R2 or S3-compatible), local-plus-remote policy and retention. Introduce dedicated operation state and concurrency protections as needed.

Exit: remote login/sync from outside LAN; same URL on LAN; disable closes active managed HTTP/WebSockets and blocks cached DNS path, works with provider API outage, survives reboot, leaves LAN healthy; lockdown cannot be undone by reconciliation. PostgreSQL and SQLite recovery tests including files/keys and missing host. Backup encryption, credential separation and no public DB/admin exposure validated.

### M3 — Initial supported product release

Deliver: safe update pipeline with isolated validation, pre-update verified recovery point, explicit data-aware recovery plan; automated backup schedules/weekly restore tests, retention, local health and notifications, audit events, log hygiene, support matrix, user guides and removal procedure. Cross-machine recovery CLI needs no original host or live manager. Enable unattended updates only under explicit supported policy.

Exit: all P0 requirements applicable to first release passed, including independent access/egress policy, signed releases/SBOM, critical vulnerability review, synthetic update failure, restore interruption and redaction tests. Document limitations and actual measured RPO/RTO. If release gate fails, do not label it production-ready. Begin personal real use only after independent recovery kit and verified restore; keep original password manager until import reviewed.

### M4 — Multi-host and heterogeneous hardware

Deliver: opt-in inventory/discovery, trusted SSH onboarding, optional scoped agent if justified, node inspection, hardware/topology/capacity records, per-node reservations, explainable placement recommendations, explicit per-host Compose plan, private multi-host routing/overlay, optional BYO VLAN integration, node addition/drain/removal and health reporting. Support users' existing workloads and mixed Linux AMD64/ARM64. Do not write general-purpose scheduler.

Exit: demonstrate qualified laptop + Raspberry Pi topology (prefer actual devices; emulation identified separately), distribute eligible services, add/remove node safely, preserve vault identity and data. Reject incompatible images, oversized workloads, unsafe node removal, conflicting subnets and unknown host keys. Verify authenticated inter-node connectivity, WAN-independent local routing and isolation after node changes. Measure constrained-node footprints and document shared power/network failure domains. Do not claim aggregate memory or automatic cross-host Compose HA.

### M5 — Kubernetes deployment

Deliver: Helm chart with existing cluster first; optional K3s/kubeadm provisioning as approved; CNPG or external PostgreSQL, compatible CSI/storage, resource requests/limits, probes, node affinity/topology and RBAC/NetworkPolicies/Pod Security controls. Optional Cilium, Gateway API, Longhorn and GitOps only where supported. One active Vaultwarden instance; rescheduling and data locality tested. No replica-count-based active-active claim.

Exit: install, recover, migrate qualified state, update and drain nodes without unsafe data loss; validate security and networking across selected CNI/CSI and AMD64/ARM64. Check no policy leaks and no privileged dashboard. Verify local-only access and remote toggle on Kubernetes; controller and GitOps cannot conflict. Publish tested component/version matrix and baseline resources.

### M6 — Hybrid, cloud and portability

Deliver: OpenTofu/Ansible provider modules incrementally (existing VPS, selected AWS/Hetzner and other approved providers); bring-your-own services, plan/cost disclosure, qualified NAS/SFTP/R2/S3/B2/local S3 adapters; SQLite-to-PostgreSQL and supported reverse/other migrations only after qualification; Compose-to-Kubernetes and host/provider restore; Tailscale/WireGuard/direct HTTPS providers subject to equivalent origin-fence validation. Budget-aware planner based on per-node needs and failure domains. Managed VPC/private subnet provisioning and validated BYO networks; encrypted scoped hybrid site links; explicit egress routing and costs.

Exit: local-only and cloud-only both support essential operations; hybrid local data plane remains available when WAN is cut if requested. Provision/destroy only owned resources with approval; cloud budget shown as estimate; restore on clean alternate provider with original infra unavailable. No data destruction before source preserved and migration validated. Each added provider requires docs/tests and support ownership. Verify cloud and hybrid isolation, no remote-off bypass through site links, address conflict handling, and preservation of unrelated resources.

### M7a — Core management API and local dashboard (M1–M4 scope)

Deliver: optional authenticated management API (OpenAPI REST, Go stdlib) and React/TypeScript dashboard calling the shared `internal/management` operation engine, scoped strictly to already-implemented M1–M4 capabilities: deployment status/doctor, remote access fence/lockdown/unlock, encrypted backup/restore-verify/kit-inspect, update plan/apply, sanitized logs/events/audit, and multi-host inventory/placement/drain. Local/private bind by default, explicit RBAC (`viewer`, `operator`, `admin`), CSRF/session protection, and zero host secrets or Docker socket exposure.

Exit: authorization matrix, CSRF/Origin, session, unknown-field, operation-lock conflict, secret redaction, and negative-path tests; dashboard has no raw Docker socket or host secrets; API and CLI enforce the same constraints; user can disable optional API/dashboard without compromising core CLI or LAN vault operations.

### M7b — Advanced UX, monitoring and security (post-M5/M6 extensions)

Deliver: extend the management API and dashboard for M5 Kubernetes and M6 cloud/hybrid workflows; Prometheus/Alertmanager/Grafana integration; GitOps ownership model; optional Kyverno, Falco, stronger host/container controls; temporary remote leases; multiple independent deployments. No mandatory dashboard or external telemetry. Do not deploy expensive security tools to insufficient hardware.

Exit: Kubernetes/cloud UI authz and GitOps ownership-separation tests; expiration survives restart and clock/lease uncertainty; lockdown dominates schedules; measure optional resource costs and validate against supported topology. User can disable optional stack without compromising core operations.

### M8 — HA, advanced recovery and stable release

Deliver: qualified single-active Vaultwarden failover, storage and DB promotion coordination, durable fencing and quorum; local full-scale HA and equivalent cloud options; PostgreSQL PITR plus aligned file recovery point; alternate-site recovery and qualified failover; independent retention/immutable/offline copies as supported; offline installation/update bundles and trusted internal CA for air-gap. End-state scope follows architecture diagram, not a requirement to run every optional tool.

Exit: test physical node loss, disk loss, network partition, stale leader, former primary return, provider loss, site recovery and clean-host restore. Publish per-topology observed RPO/RTO, availability limitations, recovery runbooks and supported versions. Complete security review (external review if feasible; do not claim audit if absent). All core release gates still pass; explicitly document deferred/experimental P2 features. No release label that implies unqualified HA or security guarantees.

## 4. Universal test and acceptance matrix

| Scenario | Acceptance evidence | Milestone |
|---|---|---|
| Fresh install / repeated apply | Idempotence, no unmanaged changes, healthy synthetic sync | M1+ |
| Single-host restart | Services return without manual data reconstruction | M1+ |
| WAN disconnected | LAN sync and local health continue on local-independent plan | M1+ |
| Backup and clean-host recovery | DB, files, keys and config restored; no original host dependency | M1+ |
| Corrupt/partial backup | Not labeled verified; alternate good point recoverable | M1+ |
| Remote path cutoff | Existing sessions closed; managed routes inaccessible; LAN stays healthy | M2+ |
| Cloud API unavailable | Origin fence still closes; verification states accurate | M2+ |
| Reboot during remote transition | Default closed until desired policy safely reconciled | M2+ |
| Active remote lease expiry | Remote closed even after restart/clock uncertainty; lockdown dominant | M7b+ |
| Client compatibility | iOS/iPadOS, Android, desktop and extension workflows on supported versions; manual evidence if device automation unavailable | M1+ |
| SQLite/PostgreSQL restore | Consistent synthetic items and attachments; integrity and version checks | M2+ |
| Update/schema failure | No blind downgrade, recovery plan available, explicit data-loss decision | M3+ |
| Unsafe input/secret logging | Negative tests and canary secret checks | M1+ |
| Mixed node join/remove | Identity, per-node capacity, arch compatibility, no unowned changes | M4+ |
| Private network isolation | CIDR conflicts rejected; allowed/denied flows, IPv4/IPv6 and drift verified; unrelated network unchanged | M1+ |
| Multi-host private links | Authenticated enrollment, scoped routing, WAN-independent LAN and no unmanaged modifications | M4+ |
| Cloud/hybrid networking | Private VPC/subnets or qualified BYO; scoped encrypted site links; remote fence cannot be bypassed | M6+ |
| Kubernetes security | RBAC, CNI enforcement, pod policies, private DB and admin | M5+ |
| Cloud migration/recovery | Source retained, costs disclosed, target restore and access verified | M6+ |
| Management API | Authn/authz, CSRF/session, operation conflict, no privileged socket | M7a+ |
| HA partition/failover | Never dual writers; safe promotion and former leader fencing | M8+ |
| PITR | DB and file recovery alignment or explicit DB-only limitation | M8+ |
| Air-gap | No WAN dependencies; local CA, offline artifacts and recovery | M8+ |

Test layers: unit tests for state and validation; integration for providers and backup; E2E for lifecycle; failure injection for interruption; security negative tests; manual native-client matrix where automated coverage is impractical. Run appropriate integration matrices on both AMD64 and ARM64; do not confuse cross-compilation with successful native execution.

## 5. Measurement and performance

Reference metrics: installation time, CPU/RAM/disk footprint per enabled component, backup age and duration, restore verification age, recovery time, access closure elapsed time, service recovery time, qualified failover RPO/RTO. Record hardware, software versions/digests, dataset size, workload, network and test conditions. Publish actual measured values; do not use estimates as benchmarks.

Targets from PRD: prepared minimal install <10 min (excluding network/provider setup); hourly backup objective RPO <=1h when recoverable; prepared reference replacement RTO <=30 min; qualified HA RPO/RTO <5 min for specified failures. These are engineering objectives, not SLAs or guarantees. Track deviation and adjust design or documented support after review.

## 6. Release checklist

- Scope and docs agree with actual implemented capabilities; list unsupported or experimental combinations.
- All applicable requirement IDs linked to acceptance tests or explicit manual verification evidence.
- Format/lint/type checks, code size gates, security scans, required integration tests and artifact signing passed.
- Config schema and migration compatibility documented; release notes include changes and breaking changes.
- Installation, recovery, rollback, remote lockdown and uninstall instructions exercised by someone other than author where feasible.
- No known unmitigated critical exploitable issue on supported paths; exceptions approved and time-bounded.
- Clean-host recovery verified using independent credentials; actual backup/recovery statuses surfaced.
- Resource/cost estimates and failure domain limitations visible; no invented security or HA claims.
- No real vault data, plaintext secrets or unrelated files in artifacts/logs/examples.
- Versioned binaries/images, checksums/signatures, SBOM, security reporting path and compatibility matrix published.

## 7. Portfolio and community evidence

Maintain demo recordings using synthetic vault entries, architecture/ADR history, readable docs, release artifacts, automated test evidence, benchmarks and public issues. Invite feedback from real self-hosters after baseline release. Track adoption only through optional privacy-respecting community indicators (e.g., public GitHub activity), not mandatory product telemetry. Claim only implemented technologies and measured outcomes on a resume.

## 8. Change management

New features outside PRD or changes to the end-state diagram require deliberate approval under CODE_QUALITY.md before implementation. An issue/ADR must explain the real user need, alternatives, risk, operational cost, test plan and impact on schedule. Do not add a provider, service, abstraction or tool for certification/resume keywords. Bug fixes within approved requirements need no scope expansion, but must update tests and affected documentation.
