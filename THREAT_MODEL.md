# VaultOps — Threat Model and Security Requirements

Status: Proposed baseline. This document is not an audit or security certification. It must evolve with approved architectural changes. Related: [PRD](PRD.md), [Architecture](ARCHITECTURE.md), [Roadmap](ROADMAP.md), [Code quality](CODE_QUALITY.md).

## 1. Security objectives and assumptions

VaultOps operates a security-sensitive upstream application and may hold infrastructure-level privileges. Protect vault availability, integrity, confidentiality, access policy and recoverability. Minimize the additional trust and attack surface introduced by the management layer. Prefer established tools and upstream cryptography; never collect master passwords or decrypt users' vault items.

Assume a trusted infrastructure owner and explicitly authorized operators; hostile internet, potentially hostile LAN clients, compromised dependencies, stolen credentials, failed hosts, misconfigured networks and malicious or compromised nodes are in scope. A trusted LAN is not an authentication mechanism. A compromised host or privileged operator can alter the web vault, steal infrastructure credentials, disrupt service or potentially capture future client secrets. Client-side encryption does not remove these risks. VaultOps cannot guarantee safety on a compromised host or client, control unknown router/VPN routes or erase offline client data remotely.

## 2. Assets and sensitivity

| Asset | Protection objective |
|---|---|
| Vault DB and encrypted items | Confidentiality of metadata/ciphertext; integrity; recoverability |
| Attachments, sends, app keys and config | Confidentiality, consistency, access control, recovery |
| Master passwords and decrypted items | Never collected, logged, requested by VaultOps or copied into tests |
| DB, backup, DNS, cloud and enrollment credentials | Least privilege, encrypted/protected storage, revocation, rotation |
| Recovery kit and encryption keys | Independent offline custody; accessible after original host/vault loss |
| Management state, access policy, leases | Integrity, durable lockdown, controlled access, auditability |
| Release artifacts, charts and manifests | Provenance, integrity and version compatibility |
| Metrics, logs and audit events | Minimize metadata, prevent secret leakage, retain locally by default |
| Node and provider identities | Authentication, authorization, ownership and lifecycle |
| TLS keys and certificate trust | Protected storage, monitored expiry, scoped trust |

## 3. Actors and trust boundaries

| Actor / boundary | Trust policy |
|---|---|
| Native vault client -> LAN or remote ingress | TLS and upstream authentication; LAN is not trusted identity |
| Public internet -> edge/tunnel | Untrusted; abuse controls that remain compatible with native clients |
| Cloudflare or external remote provider -> remote origin | Explicitly configured third-party trust; separate connector identity/path |
| Local ingress -> Vaultwarden | Only approved proxy/network; restricted trusted headers |
| Vaultwarden -> database/files | Minimal DB role, filesystem permissions, no public listeners |
| Operator -> CLI/API/dashboard | Authenticated and authorized; sensitive actions audited; no anonymous admin |
| Manager -> node/cluster/cloud provider | Scoped credentials; verified SSH identity or mutually authenticated agent |
| Backup worker -> repository | Encrypt first; least privilege; independent recovery and retention credentials |
| CI/release -> deployment | Trusted artifact identity/digest, reviewed configuration and provenance |
| Restore sandbox -> live infrastructure | Isolated network and credentials; no live DNS/push/email or unintended promotion |
| VaultOps network -> existing LAN/VPC/VPN | Explicit owned routes and policy; no implicit takeover; authenticated ingress; validate effective isolation |

Cloudflare can terminate client TLS; the public web vault and its code are within the third-party delivery trust boundary. Use local or private routes when users do not want that dependency. Disclose cloud storage, monitoring and push integrations and associated data flow. No external VaultOps control plane is required.

## 4. Threat register

Use STRIDE categories: S spoofing, T tampering, R repudiation, I disclosure, D denial of service, E privilege escalation. Priority is initial engineering urgency, not quantified risk. P0 must be mitigated or block first supported release; P1/P2 controls gate the capabilities they protect.

| ID | Threat / category | Required control | Verification evidence |
|---|---|---|---|
| T01 | Internet exposure despite disable (T/E/I) | Durable remote-off intent; isolated origin fence; close remote streams; stop connectors; reject fail-open startup | Disable under provider outage, cached DNS, active WS, reboot, IPv6; LAN remains usable |
| T02 | Remote path bypass via LAN proxy, headers or VPN routes (S/E) | Separate listeners/identity and network enforcement; no header-only trust; audit known alternative routes | Spoof headers, attempt direct origin and alternate managed routes; report unmanaged paths |
| T03 | Unintended scheduled re-enable (T/E) | Lockdown overrides reconciliation and schedules; durable expiration; fail closed on unknown time/lease | Restart/clock rollback/manager loss and unlock tests |
| T04 | Unauthorized manager/API operation (S/E) | Local/private bind; authentication, authorization and CSRF/session protections; explicit approval for sensitive actions | Authz matrix, unauthenticated and cross-origin negative tests |
| T05 | Malicious node enrollment (S/E) | Verified SSH identity or single-use expiring token, authenticated node identity, explicit approval and revocation | Expired/replayed token and revoked node tests |
| T06 | Node credential or agent compromise (I/E) | Narrow per-node scopes, protected keys, bounded operations, no unrestricted public shell API | Attempt cross-node actions; verify revocation and credential rotation |
| T07 | Management compromise reaches host (E/T) | Separate privileged worker; minimal OS/RBAC capabilities; no exposed Docker socket; no arbitrary command injection | Permission tests, input validation, audit privileged paths |
| T08 | Weak container/runtime isolation (E) | Non-root where supported, drop capabilities, no unnecessary mounts/privilege; seccomp/AppArmor where qualified | Inspect runtime manifest and admission results |
| T09 | Lateral movement in cluster (E/I) | Default deny where supported; explicit DNS/DB/ingress/backup flows; restricted service accounts | NetworkPolicy/RBAC negative tests on supported CNI |
| T10 | DB directly accessible or misconfigured role (I/T) | Private listener, least privilege, TLS/auth for external DB, scoped firewall | Port scan from disallowed segment; invalid role and cert tests |
| T11 | Secret in log, config, CI or artifact (I) | Secret references; redaction; restrict debug; secret scan; no plaintext credential persistence | Seed canary secrets, scan logs/artifacts/test reports |
| T12 | Plaintext backup or 1Password export leakage (I) | Restricted staging; encrypt before transfer; warn for plaintext migration export; no export ingestion into logs | Inspect staging/remote storage and import docs; test cleanup after failure |
| T13 | Inconsistent DB and file backup (T/D) | Coherent recovery point and manifest; bounded quiesce or qualified equivalent | Concurrent writes/attachments, interrupted capture, restore verification |
| T14 | Backup tampering or deletion (T/D) | Authenticated encryption, independent target, integrity checks, separate retention privilege/offline copy where supported | Corrupt repository, deny retention credential, restore independent copy |
| T15 | Backup key inaccessible after vault loss (D) | Offline recovery kit and credential guidance; clean-host drill | Recover without original host, vault or manager |
| T16 | Restore leaks live user data or sends alerts (I/T) | Isolated restore network, restricted access, disabled outbound integrations, no real secrets printed | Isolation and no-egress tests; synthetic sync checks |
| T17 | Accidental restore overwrites new writes (T/D) | Plan/approval, locks, preservation of source, data-loss warning, promotion verification | Conflict and post-snapshot write tests |
| T18 | Untrusted update or dependency (T/E) | Pin digests, verify available upstream signatures, sign our artifacts, scan, SBOM, review changes | Tampered digest/signature rejection; release pipeline checks |
| T19 | Unsafe upgrade or rollback (T/D) | Pre-update verified point, compatibility and schema-aware recovery, isolate test update | Failed migration, incompatible downgrade, interrupted update |
| T20 | Database or app split brain (T/D) | Single-active app, durable fencing, validated quorum and storage consistency; safe unavailability | Network partition, stale primary, node loss, former leader return |
| T21 | Host/disk/power/site failure (D) | Independent backups, health alerts; qualified redundancy based on failure domains | Kill process, host loss, disk loss and clean-host recovery |
| T22 | Resource starvation or log growth (D) | Reservations, bounded retries, disk thresholds, limits, retention | Low disk/memory and alert suppression tests |
| T23 | LAN DNS/TLS failure or MITM (S/D/I) | Trusted certificates, resolver availability, renewal monitoring, no silent HTTP downgrade | WAN disconnect, expired cert, invalid CA, DNS override tests |
| T24 | Provider outage, compromised token or unintended spend (D/E) | Origin fence independent of provider; scoped tokens; explicit cost/plan; managed ownership | Provider failure, token revocation, dry-run and deletion scope |
| T25 | Public registration, brute force or challenge incompatibility (S/D) | Controlled enrollment, signup off by default after bootstrap; MFA guidance; compatible rate limits | Native client login/sync, registration denied, abuse testing |
| T26 | Malicious input in YAML/path/SSH/API (T/E) | Strict schema, safe path handling, no shell interpolation, allowlisted action arguments | Fuzzing, path traversal and injection tests |
| T27 | Untracked administrative actions (R) | Structured local audit actor/action/result/operation ID; retention and access controls | Access toggles and recovery events traceable; no secrets in audit |
| T28 | Host compromise serves malicious web vault (I/T) | Harden host, minimize privileges, signed/pinned updates, recommend trusted clients, incident guidance | Baseline assessment and response exercise; disclose residual risk |
| T29 | Misleading health or HA status (T/D) | Explicit observed vs desired state; stale/unknown indication; evidence-based claims | Stale probe, failed external check, missing backup verification |
| T30 | Competing GitOps/controller or stale operation (T/D) | Exclusive ownership and operation locking; reconciliation conflict detection | Concurrent updates, stale plan and external drift tests |
| T31 | Rogue LAN client or stolen native device (S/I) | Vault authentication/MFA, TLS, upstream session revocation guidance; no LAN auth bypass | Negative auth tests; document cached offline vault limitation |
| T32 | Supply-chain or CI signing key theft (T/E) | Scoped CI permissions, protected environments, short-lived identity where supported, key rotation | CI permission review and revoked signature trust test |
| T33 | Air-gap bypass through optional outbound service (I) | Separate egress policy; explicit dependency inventory; offline feature limitations | Block WAN at network boundary; check no unexpected outbound connections |
| T34 | Unsafe discovery or deletion of user infrastructure (T/D) | Opt-in discovery, ownership records, plan and explicit approval; retain backups | Unowned resource deletion refused; no auto-enrollment |

| T35 | CIDR collision or unsafe route changes (D/T) | Validate known LAN/VPN/CNI/provider ranges; persist allocations and ownership; refuse conflicts; scoped rollback | Overlapping subnet and unknown topology tests; unrelated connectivity preserved |
| T36 | Firewall bypass via NAT, forwarding, IPv6 or ineffective CNI (E/I) | Verify actual runtime and host policy; default deny, narrow exceptions; fail closed on unsafe managed remote paths | Positive/negative probes across zones, direct origin and IPv6; reboot/drift tests |
| T37 | Hybrid/overlay bypass or rogue peer (S/E/I) | Authenticated encrypted links, scoped routes, peer revocation; no tunnel around remote fence | Attempt remote access via peer route with remote disabled; revoke peer; WAN outage test |
| T38 | VLAN/VPC misconfiguration or unintended public exposure (E/I/D) | Explicit network ownership and approved changes; validate routes, ACLs/security groups, private bindings and egress | BYO and managed-network tests, unauthorized port probes, deletion scope and cost review |

T35/T36 apply to P0; T37/T38 apply as relevant to P0 isolation and P1 distributed/cloud integrations. T01–T19 and T21–T32/T34 apply as relevant to P0 supported surfaces; T05/T06/T09/T20/T30 are gated when distributed/Kubernetes/HA functionality ships. T33 qualifies offline installation at P2; local WAN independence is P0. Absence of an optional control is not a vulnerability if the corresponding feature is absent and the baseline remains met.

## 5. Security baseline and deployment policy

### 5.1 Identity and access

- Use upstream Vaultwarden authentication and MFA; recommend strong master passwords, Argon2id where supported, hardware security keys and offline recovery codes. Never solicit user master passwords.
- Bootstrap only through a trusted local workflow; after account enrollment, disable registration by default. Keep upstream administrative interface private or disabled; if used, protect strong admin credential with supported hashed format.
- Bind manager to local interface/private authenticated path. Dashboard access requires explicit authentication; a local subnet alone is not enough. Public vault hostname must not expose management endpoints.
- RBAC roles (at minimum viewer/operator/admin where multi-user API is offered); restore, destroy, unlock and enrollment restricted. Sensitive actions require confirmation and audit. CLI honors OS identity and protected state.
- Agent identity scoped to deployment/node; use authenticated encrypted transport, short-lived enrollment, rotation and revocation. Pin or verify SSH host keys. Never silently accept new keys.

### 5.2 Host, container and cluster controls

- Supported OS/runtime versions; host patching documented and explicitly authorized. Dedicated logical private networks, minimal open ports, service separation and restricted bind addresses, including IPv6. Enforce actual runtime forwarding/NAT and host firewall policy, not only declared subnet or namespace boundaries. Preserve unrelated routes/rules and validate known CIDR conflicts before applying.
- Use supported non-root UID, read-only root filesystem where compatible, dropped capabilities, no privilege escalation, restricted writable mounts and resource bounds. Document tested exceptions and why required.
- Kubernetes: least privilege service accounts/RBAC, disable unused token auto-mount, Pod Security Standards, explicit NetworkPolicies (requires compatible CNI), scoped Secrets access and encryption at rest where supported; use external or encrypted secrets workflow where appropriate.
- Advanced options: Cilium, Kyverno, Falco, AppArmor, seccomp, optional sandbox runtime when supported. Privileged runtime sensors require isolated deployment and documented privileges. Do not enable incompatible controls blindly.
- Protect orchestration credentials; a Docker socket or cluster-admin token is effectively host/cluster privilege. Prefer separate constrained workers; never expose socket to dashboard or public API.

### 5.3 Secrets, logging and backups

- Config stores references; use file permissions/OS stores/SOPS+Age or qualified secret providers. Never pass sensitive values through shell arguments or debug traces if avoidable.
- Audit events exclude secret values and vault item contents; metrics avoid sensitive labels. Log retention bounded and configurable. No telemetry by default or requirement for remote analytics.
- Restic repositories encrypted, with scoped credentials and independent recovery kit. Backup DB plus app files/keys; encrypt before offsite transfer. Retention privileges separated when supported. Do not claim immutable backups merely from enabling object lock; qualify repository/retention behavior first.
- Recovery kit includes protected config, backup locator, necessary recovery credentials or instructions, version metadata and access recovery guidance. Keep a copy outside the managed vault and outside its failure domain.

## 6. Security verification and release process

CI gates: secret scanning, formatting/static checks, dependency and image vulnerability scanning, unit/integration tests, configuration policy checks, multi-architecture build and signed VaultOps artifacts/SBOM. Verify upstream provenance where available; otherwise record pinned digest, source and residual risk. Do not falsely claim upstream signing. Vulnerability exceptions require owner, reason, expiry and compensating control. Critical exploitable issues in supported paths block release unless formally mitigated and disclosed.

Run automated negative tests using synthetic data and disposable infrastructure, not production user passwords. Include WAN disconnection, remote access state transitions, provider failures, storage/restore corruption, concurrent operations, failed updates, credential redaction and network isolation. HA claims require partition and fencing tests on qualified topologies. Publish relevant supported version matrix, results and limitations. No certification labs or deliberate production sabotage.

## 7. Incident response and disclosure

Maintain public SECURITY.md with private reporting channel, supported versions, acknowledgment and triage policy. Proposed critical advisory review target: 24 hours after detection (not SLA). Confirm maintainer availability before public commitments.

When suspected compromise occurs: locally lock down remote ingress; preserve sanitized evidence; assess scope; rotate affected provider/admin/node/backup credentials using clean systems; review upstream vault session and recovery guidance; patch or rebuild trusted infrastructure; verify clean recovery and local access; re-enable remote access only after explicit review. If web vault/client delivery integrity may be compromised, advise affected users to assess credential exposure and rotate passwords as appropriate. Do not automatically destroy backups, erase logs or assume encryption makes incident harmless.

## 8. Residual risks and change control

No system is invulnerable. Physical theft, hostile administrator, compromised client, malicious upstream updates, prolonged site failure, expired local certificates, unavailable recovery keys, external provider access and unmanaged network paths remain important risks. Document risk and appropriate compensating controls; make capability degradation visible. An air-gapped option cannot have internet-based backup/push/updates without violating its policy. A single machine cannot guarantee physical HA.

Update this threat model whenever an approved change adds a component, privileges, public route, credential type, provider, storage format, or new failure mode. Record decision and tests before merging. Security exceptions are time-bound and auditable; no exception can override explicit hard limits or imply an untested guarantee.
