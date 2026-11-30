# VaultOps — Architecture and End-State Blueprint

Status: Proposed architecture, not an implemented deployment. Read [PRD](PRD.md) for scope, [threat model](THREAT_MODEL.md) for trust boundaries, [roadmap](ROADMAP.md) for implementation order and [code quality](CODE_QUALITY.md) for engineering rules.

## 1. Architecture objectives

One product, one versioned configuration model, independent choices of location (local/cloud/hybrid), runtime (Compose/Kubernetes), access policy and enabled capabilities. Presets simplify choices but never gate features. Compose and Kubernetes share core operations and semantics, not necessarily the same implementation. All external services are optional; local infrastructure can implement advanced capabilities with sufficient resources.

### 1.1 Full end-state architecture (normative scope map)

The Mermaid diagram represents the intended mature product, not a requirement to deploy every component at once. Arrows show logical relationships, not unrestricted network routes. Alternative providers are selected explicitly. New architectural boxes or trust paths require the scope change process.

```mermaid
flowchart TB
  subgraph CLIENTS[Vault clients]
    LAN[LAN devices and native Bitwarden clients]
    WAN[Remote devices and native Bitwarden clients]
  end
  subgraph ACCESS[Independent access plane]
    DNS[Local DNS / split horizon]
    LOCAL[Local HTTPS ingress]
    REMOTE[Optional Cloudflare Tunnel / VPN / direct HTTPS]
    FENCE[Remote-only origin fence and session cutoff]
    EGRESS[Independent outbound policy]
    IPAM[Private CIDR allocation / route validation]
    SEG[Logical network zones / default-deny policy]
    LAN --> DNS --> LOCAL
    WAN --> REMOTE --> FENCE
  end
  subgraph DATA[User-owned vault data plane]
    VW[Upstream Vaultwarden - single active writer]
    DB[(SQLite or PostgreSQL / CNPG)]
    FILES[(Attachments / sends / keys / config)]
    STANDBY[Optional fenced standby / rescheduling]
    LOCAL --> VW
    FENCE --> VW
    VW --> DB
    VW --> FILES
    STANDBY -. qualified failover .-> VW
  end
  subgraph MGMT[User-owned management plane]
    CLI[Go CLI and TUI]
    UI[Optional local dashboard]
    API[Authenticated management API]
    CFG[Versioned config and operation state]
    RECON[Planner / reconciler / operation locks]
    ACCESSCTL[Access state and emergency lockdown]
    LIFE[Deploy / update / migration / recovery]
    INVENT[Inventory / enrollment / topology / placement]
    SEC[Security audit / policies / supply chain]
    OBS[Health / alerts / logs / metrics]
    CLI --> API
    UI --> API
    API --> CFG --> RECON
    RECON --> ACCESSCTL
    RECON --> LIFE
    RECON --> INVENT
    RECON --> SEC
    RECON --> OBS
  end
  ACCESSCTL --> FENCE
  ACCESSCTL --> EGRESS
  RECON --> IPAM --> SEG
  SEG -. enforced boundaries .-> DATA
  SEG -. enforced boundaries .-> MGMT
  SEG -. enforced boundaries .-> RECOVERY
  LIFE --> VW
  LIFE --> DB
  LIFE --> FILES
  OBS -. health .-> VW
  SEC -. hardening .-> DATA
  subgraph RUNTIME[Selectable deployment backends]
    COMPOSE[Docker Compose - explicit per-host placement]
    KUBE[Kubernetes / K3s / kubeadm / existing cluster]
    ADAPTERS[SSH / Ansible / OpenTofu / provider adapters]
    AGENT[Optional authenticated node agent]
    KPOL[Native scheduler / RBAC / CNI / CSI / admission]
    COMPOSE --> ADAPTERS
    KUBE --> KPOL
    ADAPTERS --> AGENT
  end
  INVENT --> COMPOSE
  INVENT --> KUBE
  LIFE --> COMPOSE
  LIFE --> KUBE
  subgraph HOSTS[Heterogeneous resource pool]
    LAP[AMD64 laptop / mini PC]
    PI[ARM64 Raspberry Pi nodes]
    NAS[NAS / independent local storage]
    CLOUD[Optional VPS / cloud / secondary site]
  end
  ADAPTERS --> HOSTS
  KPOL --> HOSTS
  subgraph RECOVERY[Independent data protection]
    SNAP[Coordinated DB + files recovery point]
    RESTIC[Restic encrypted backup worker]
    VERIFY[Integrity and isolated restore verification]
    LOCALB[(Separate disk / NAS / local S3 / SFTP)]
    OFFSITE[(Optional R2 / S3 / B2 / alternate-site copy)]
    KEYS[Offline recovery kit and independent credentials]
    SNAP --> RESTIC --> LOCALB
    RESTIC --> OFFSITE
    LOCALB --> VERIFY
    OFFSITE --> VERIFY
    KEYS --> VERIFY
  end
  DB --> SNAP
  FILES --> SNAP
  LIFE --> SNAP
  VERIFY -. recovery evidence .-> OBS
  EGRESS -. permitted backup / updates / alerts .-> OFFSITE
  OBS --> ALERTS[Local events / optional ntfy SMTP other alerts]
  SEC --> RELEASE[Signed artifacts / SBOM / scans / optional runtime detection]
```

## 2. Planes and failure boundaries

| Plane | Responsibilities | Must survive / must not depend on |
|---|---|---|
| Data | Vaultwarden, DB, files | Management API downtime; remote connector failure; WAN outage in local-first topology |
| Access | LAN DNS/TLS, remote ingress, origin fence | Remote provider outage must not break LAN; disabled state survives restart |
| Management | Config, inventory, orchestration, audit | No master password; no mandatory SaaS; failure does not stop healthy vault |
| Recovery | Consistent snapshots, encryption, independent copies, verify | Original host/control plane loss; recovery credentials available separately |
| Observability | Health, remediation, notifications | Monitoring failure does not block vault; local events work without WAN |

The management plane may be colocated in a minimal deployment, but privileges and failure boundaries remain separate. Do not create network services solely to implement logical modules.

## 3. Runtime and provider model

- **Compose:** single-host baseline; multi-host support uses explicit plans and service placement via SSH/agent. No claim of automatic cross-host scheduling or HA from Compose alone. Use supervised recovery for unhealthy containers; Docker health checks alone do not restart unhealthy containers.
- **Kubernetes:** existing cluster first; optional K3s/kubeadm provisioning. Use native scheduling and controllers, Helm packaging, optional Kustomize/GitOps overlays. Single active Vaultwarden; qualify persistent storage and failover before enabling HA. Avoid competing reconciler and GitOps ownership.
- **Infrastructure:** Linux AMD64/ARM64; VM-based hosting on other OS only after qualification. OpenTofu for cloud infrastructure and Ansible for host bootstrap where appropriate; existing hosts and clusters do not require cloud provisioning.
- **Database:** SQLite local or PostgreSQL local/external. CloudNativePG for qualified Kubernetes DB deployments; external PostgreSQL optional. No automatic mixed-architecture physical replication until explicitly qualified. Logical migration and physical failover are separate capabilities.
- **Storage:** bind mount/local volume, supported CSI, optional Longhorn or existing storage; local NAS primarily for backup unless the workload/storage protocol is explicitly qualified. Reject unsupported SQLite network filesystem placement.
- **Networking:** local Caddy or qualified ingress/TLS; Cloudflare Tunnel, Tailscale/WireGuard, direct HTTPS as optional adapters. Private and public ingress have the same local origin security requirements.
- **Backup:** Restic, consistent DB capture and file manifest; local disk/NAS/SFTP and qualified S3-compatible backends including R2, S3, B2 or local object storage.
- **Security:** Kubernetes native controls first, then optional Cilium, Kyverno, Falco, AppArmor/seccomp and other approved tools. Apply only on qualified platforms; isolate privileged security agents.
- **Observability:** lightweight local health/event loop by default; optional Prometheus, Alertmanager, Grafana, external checks and notification providers. No required external telemetry.

### 3.1 Provider contracts

Each provider declares supported versions/platforms, capabilities, prerequisites, dependencies, ownership, estimated resources/cost, security properties and health checks. Contracts: inspect, validate, plan, apply, observe, verify, and explicit remove where ownership allows. Operations are idempotent or have a documented recovery protocol. Error classes distinguish retryable, terminal, conflict and unverified outcomes. Optional capabilities are negotiated, not silently emulated.

Existing infrastructure is **referenced**, not implicitly managed. Managed resources receive ownership identifiers; deletion only touches explicitly owned resources. Plan/apply detects drift, stale plans and conflicting writers. Configuration changes use versioned migrations. Backup/restore and provider contracts are independently testable.

## 4. Hardware inventory and placement

Inventory records stable node ID, user-approved address, CPU architecture, available/reserved capacity, disk class/free space, OS/kernel, runtime, health, supported images and failure domains. Host discovery is opt-in and never grants authorization. Enrollment uses verified SSH host identity or short-lived, single-use token followed by authenticated node identity; revoke credentials on removal.

Placement first filters hard constraints (OS/architecture, per-node fit, storage, latency, security and user pins), then ranks feasible options for resilience, performance and cost. Kubernetes placement maps to labels, affinity, taints/tolerations, resource requests/limits, topology spread and appropriate disruption budgets. Compose placement is explicit and auditable. Aggregate RAM is not shared memory; a workload must fit one node. Respect existing workloads and operator-defined resource reservations.

Example only: AMD64 laptop runs active app and DB; ARM64 Pi runs monitoring and DNS; another Pi runs backup jobs or qualified standby; independent NAS holds encrypted backups. Do not presume DB physical replication across CPU architectures. Nodes sharing a power supply/router/site share a failure domain. SSD and wired-network suitability must be considered for stateful services; unreliable or sleeping nodes are not assigned critical roles without explicit validation.

Add node -> inspect -> plan -> approve -> enroll/provision -> verify. Remove node -> plan/drain -> ensure capacity/quorum/data/backup protection -> revoke -> remove. Refuse unsafe removals by default; destructive loss is not an ordinary override.

## 5. Local-first networking

```mermaid
flowchart LR
  L[LAN client] --> LD[Local DNS vault.example.com]
  LD --> LI[LAN HTTPS listener]
  R[Remote client] --> PD[Public DNS same hostname]
  PD --> RC[Optional remote connector]
  RC --> RF{Origin remote fence}
  RF -->|Enabled| RI[Remote-only upstream listener]
  RF -->|Disabled| DENY[Reject and close streams]
  LI --> V[Vaultwarden]
  RI --> V
  V --> D[(Local DB and files)]
  A[Local authenticated access controller] --> RF
  A --> RC
```

Local ingress is an independent interface/listener and trust path. A remote connector must never route through the LAN listener or rely only on source IP or untrusted HTTP headers to distinguish remote traffic. Enforce route/firewall/network policy at the origin, including IPv6 and alternative managed listeners. Direct ingress and VPN adapters must provide equivalent isolation or be unsupported. Do not trust forwarded headers except from explicitly trusted proxies. Do not expose DB, admin or management APIs to public vault hostname. Disable public cache and interactive edge challenges on native API routes; test WebSockets and mobile sync.

Stable hostname uses local DNS override plus public DNS only when remote provider is configured; guide clients that bypass local DNS (DoH, VPN, private DNS). Trusted LAN TLS can use DNS-01 issuance without opening application ports, with local certificate availability, renewal monitoring and documented expiry behavior. Air-gap uses a trusted internal CA; offline installation and trust distribution are later qualified. Cloudflare terminates public HTTPS at its edge in the normal tunnel topology; disclose that trust boundary. Mobile push is optional and may require Bitwarden-hosted services; normal sync should not require it.

### 5.1 Remote access state machine

```mermaid
stateDiagram-v2
  [*] --> Disabled
  Disabled --> Enabling: authorized enable / valid lease
  Enabling --> Enabled: policy and path verified
  Enabling --> Degraded: verification fails / fence closed
  Enabled --> Disabling: disable / expiry / uncertainty
  Disabling --> Disabled: managed fence verified
  Disabling --> Degraded: closure not fully verified
  Enabled --> Lockdown: emergency command
  Disabled --> Lockdown: emergency command
  Degraded --> Lockdown: emergency command
  Enabling --> Lockdown: emergency command
  Disabling --> Lockdown: emergency command
  Lockdown --> Disabled: explicit authorized unlock
  Degraded --> Disabled: reconcile and verify closure
```

Desired remote state is durable and authoritative. Default is disabled; remote ingress starts closed if policy, lease, time or controller state is unavailable. Reconciliation never overrides lockdown. Enable: check local path, prepare connector behind closed fence, validate configuration and authorization, open only managed remote path, verify. Disable: persist intent; immediately fence origin and terminate remote HTTP/WebSocket streams; stop connectors, withdraw managed public routing where appropriate; verify origin, local access and external access if possible; audit. Provider API failure must not prevent origin closure. Explicitly distinguish disabled at origin from externally verified and from failed/unverified closure. No restart of app/DB or healthy LAN sessions. A remote management session can disconnect itself; local recovery path is mandatory.

Remote disable does not delete previously synced client vault data, block unrelated outbound HTTPS, revoke all client sessions or eliminate unmanaged router/VPN paths. Emergency lockdown inhibits automatic/scheduled re-enable until local authorized unlock, returning to disabled. Outbound policy is separate (updates, backup, notifications, push, DNS and time); local-only does not imply air-gap. Cloud-only cannot satisfy LAN operation during WAN loss. Hybrid must keep critical local data-plane dependencies local if LAN autonomy is requested.

### 5.2 Dedicated private networks and IPAM (NET-018–NET-028)

VaultOps owns logical network boundaries, not the user's LAN. Default to isolated deployment-specific networks and explicit allowlisted flows; physical VLANs are optional. Example CIDR 10.80.0.0/16 with ingress .10.0/24, app .20.0/24, data .30.0/24, management .40.0/24 and backup .50.0/24 (illustrative only, not fixed allocation). Compact deployments may realize zones as container networks or policy groups rather than five routed subnets.

| Backend | Implementation and boundary |
|---|---|
| Single-host Compose | Dedicated bridge/internal networks; only approved local HTTPS listener published; enforce host/container ingress and egress, including runtime NAT/forwarding. |
| Multi-host Compose | Explicit placement and private routed/overlay links; authenticated encrypted transport across untrusted networks. No custom general-purpose SDN. |
| Kubernetes | CNI-managed pod/service CIDRs, namespaces, default-deny ingress/egress NetworkPolicies and qualified CNI; namespace alone is not isolation. Do not change existing cluster CIDRs. |
| Local VLAN | Optional approved existing VLAN/subnet mapping; validate routing, ACLs and equipment support; no automatic router/switch takeover. |
| Cloud | Dedicated VPC/equivalent for new managed deployments, private workload/data subnets and scoped routes/security groups; BYO validated; explicit egress costs and no mandatory NAT gateway. |
| Hybrid | Encrypted site-to-site connectivity with scoped routes, independent sites and explicit failover policy; no default WAN-stretched cluster. |

IPAM inspects known routes, interface addresses, container networks, pod/service CIDRs, VPN ranges and provider/peer networks. Allocate collision-free ranges from approved address pools, persist ownership and validate before apply; if topology is unknown require operator input rather than claim global uniqueness. Recheck on node join, migration and drift. Address changes require an approved migration plan. IPv6 must be explicitly supported and filtered or disabled for managed listeners without altering unrelated host networking.

Allowed flows: LAN clients to local HTTPS; remote clients only through fenced remote ingress when enabled; ingress to app; app to DB/files; authenticated manager to scoped control endpoints; monitoring to approved metrics; backup worker to necessary data and configured repositories. All other cross-zone flows denied unless explicitly justified; DNS, time, updates, notifications and backups use narrow outbound permissions. No public DB, backup or management ports. Hybrid management links must not become an alternate remote vault path; disable managed remote vault/management ingress and sessions under remote-off policy. LAN access and local node coordination must not depend on cloud DNS, VPN control planes or WAN.

Plan/apply must report ownership, address conflicts, routes, exposed ports and costs; validate effective firewall/runtime/CNI behavior with positive and negative probes. Detect drift, preserve unrelated rules, refuse unsupported isolation, fence unsafe remote paths and report degraded/unverified state. Back up owned network configuration and provide local rollback/recovery access. Never claim VLANs or separate CIDRs alone establish a security boundary.

## 6. Data lifecycle, backup and failover

### 6.1 Consistency contract

A recovery point includes coherent DB state, attachments, sends, RSA keys, relevant app config, version/digest, manifest and integrity metadata. SQLite uses consistent backup mechanism; PostgreSQL uses qualified logical dump or physical backup/WAL. Capture files and DB under bounded write quiescence or a proven equivalent consistency protocol. If quiescence affects availability, expose maintenance impact and enforce duration; do not claim live consistency without evidence. Stage with restrictive permissions, encrypt before off-host transfer, clean staging, redact secrets. A failed capture is not published as restorable.

Default hourly backups with retention of 24 hourly, 30 daily, 12 weekly, 12 monthly snapshots where feasible; retention is configurable and validated. Use independent local and optional offsite copy; encourage 3-2-1, clearly warn if only same-host storage exists. Repository credentials and recovery kit must be accessible outside the vault. Separate retention/delete privilege where supported; verify Restic compatibility with storage immutability. PITR of DB alone is not full vault PITR; associate file snapshot/checkpoint and validate alignment.

### 6.2 Recovery workflow

Choose compatible version and recovery point; verify manifest and repository; provision clean private environment; restore DB/files/keys/config; run structural and application checks; validate synthetic authenticated sync/attachment tests without reading real users' vault content; re-establish access policy (remote off by default); explicitly promote; report observed RPO/RTO. Isolated recurring verification never sends real push/email or exposes recovered vault. Test recovery on a fresh host without original manager. Do not delete source data until target verified and operator approves. A full restore may discard post-snapshot writes; warn and require approval. Record failures and actionable remediation.

### 6.3 Availability

P0 process health, bounded recovery/backoff, restart on reboot, disk alerts, independent recovery. P1 native Kubernetes rescheduling with data locality; P2 single-active app failover with fencing, independent durable control/lease, coordinated file storage and DB primary promotion, quorum, split-brain prevention and validated failure domains. Never use two active writers without upstream qualification. Prefer safe unavailability over unsafe writes. Multi-site recovery initially backup based; no default WAN-stretched Kubernetes or synchronous cross-region database. Replication is not a backup. Test network partition, stale lease, storage loss and former primary return before claiming automatic HA.

## 7. Management and update workflow

CLI can run locally with protected state; optional authenticated API/dashboard and agent provide remote host operations under explicit least privilege. API and CLI call the same operation engine; UI does not hold infrastructure credentials or Docker socket. Long-running actions have durable operation IDs, stage/checkpoint records, locks, progress and sanitized result. On crash/restart resume or reconcile safely; no concurrent restore/update/migration/destroy on same deployment. Management state has its own recoverable bundle; never require a live management service for LAN vault use or emergency fence closure.

Updates: discover release -> verify digest/provenance where available -> review compatibility/advisories -> create verified recovery point -> test candidate in isolation -> approve or pre-authorized maintenance policy -> apply -> verify health/sync -> record. Schema migrations require a data-aware rollback plan; never blindly downgrade DB or restore over new data. Host/runtime/DB upgrades have distinct support policies. Auto-update is opt-in within supported policy; alert when blocked, no unattended destructive rollback.

## 8. Proposed repository and stack

```text
cmd/vaultops/              # Go CLI
cmd/agent/                 # optional agent, only when needed
internal/config/           # schema and validation
internal/operations/       # plan, apply, durable workflows
internal/inventory/        # discovery, enrollment, topology, placement
internal/providers/        # narrow deployment, network, storage interfaces
internal/lifecycle/        # deploy, update, migration
internal/access/           # remote fence and lockdown
internal/recovery/         # backup, verification and restore
internal/security/         # audit and security policy
internal/observability/    # health, alerts and diagnostics
deployments/compose/      # templates and supported variants
deployments/helm/         # chart and optional integrations
infrastructure/           # OpenTofu, Ansible, optional cluster bootstrap
dashboard/                # optional React + TypeScript, shared API
schemas/                  # versioned JSON Schema and API contracts
examples/                 # supported configurations, not exam labs
tests/                    # integration, E2E, reliability, security
docs/adr/                 # approved decisions and alternatives
.github/workflows/        # CI, multi-arch build, release and checks
```

Proposed implementation defaults: Go (Cobra or equivalent CLI; Bubble Tea optional), YAML + JSON Schema, React/TypeScript only for dashboard, REST/OpenAPI, SOPS/Age or qualified secret integration, GitHub Actions, GoReleaser, Trivy, Cosign, Testcontainers and Playwright where useful. Prefer small modular core over microservices. No generic scheduler. Exact library/provider versions, license compatibility (including upstream distribution obligations), and supported platforms require ADR and verification before implementation.

## 9. Configuration example (illustrative; not a shipped schema)

```yaml
apiVersion: vaultops.io/v1alpha1
metadata: {name: home-vault}
deployment: {runtime: compose, location: local}
inventory:
  nodes:
    - {id: laptop, address: 192.168.1.101, reserveMemoryMiB: 2048}
    - {id: pi, address: 192.168.1.102, reserveMemoryMiB: 512}
networking:
  isolation: {provider: auto, cidr: auto, defaultIngress: deny, defaultEgress: deny}
  local: {hostname: vault.example.com, requireWanIndependence: true}
  remote: {enabled: false, provider: cloudflare}
  outbound: {updates: true, offsiteBackups: true, notifications: false, push: false}
database: {engine: sqlite, placement: laptop}
backup:
  schedule: "0 * * * *"
  destinations: [{provider: local-nas}, {provider: cloudflare-r2}]
  verification: {schedule: weekly}
availability: {selfHealing: true, requestedLevel: process}
security: {publicRegistration: false, privateAdmin: true}
updates: {policy: approval-required}
```

Secret references, not credentials, belong in config. Planner rejects impossible combinations and warns when desired protection differs from available protection. The user must explicitly approve cloud resources and cost estimates.

## 10. Architecture evolution

This blueprint is the end-state scope anchor. Changes are not forbidden, but must be intentional and approved through PRD governance and CODE_QUALITY.md. Keep diagram, requirements, threat model, roadmap and implementation consistent. Do not silently broaden scope to match an attractive dependency or a certification objective.
