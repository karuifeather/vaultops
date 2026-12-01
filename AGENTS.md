# VaultOps — Repository Instructions for Coding Agents and Contributors

## Read before changing anything

These five documents are the canonical project baseline. Read the relevant sections before planning or implementation:

- [PRD.md](PRD.md): approved product scope, requirements and acceptance intent.
- [ARCHITECTURE.md](ARCHITECTURE.md): full end-state Mermaid blueprint, boundaries and provider contracts.
- [THREAT_MODEL.md](THREAT_MODEL.md): trust boundaries, security invariants and verification.
- [ROADMAP.md](ROADMAP.md): milestone sequencing and release gates.
- [CODE_QUALITY.md](CODE_QUALITY.md): mandatory engineering and code-size rules.

If documents conflict, surface the conflict and request maintainer resolution rather than silently picking a new architecture. This file is a short entry point, not a replacement for the canonical documents.

Milestone work records (`M*.md`) are local development notes under ignored `docs/`. Do not commit or link them from tracked files. Keep milestone labels out of source, tests, schemas, CI, comments and CLI output; use capability descriptions there instead.

## Non-negotiable product constraints

- Build a real self-hosted Vaultwarden lifecycle platform, not certification labs, generic cloud management or technology demos.
- Reuse upstream Vaultwarden, native Bitwarden clients and established security/backup/orchestration tools; no custom cryptography.
- Local, hybrid and cloud deployments are independent of feature availability. One old laptop must be sufficient to start on supported hardware; mixed AMD64/ARM64 nodes and full local homelabs are intended end-state capabilities.
- Security, backups, recovery, monitoring, updates and process resilience are baseline features. HA is qualified by actual hardware/failure domains, not marketing or replica count.
- Local-first access; remote off by default; origin-level fail-closed disable, stream cutoff and durable lockdown. LAN data-plane operation must not depend on WAN in local-independent deployments.
- No mandatory cloud, dashboard, Kubernetes, subscription, external telemetry or hosted control plane.
- Preserve data and independent backups. Never claim a backup verified, remote route closed, HA supported or a test passed without evidence.

## Implementation rules

- Default maximum 300 physical lines per hand-authored file; 301–999 only with approved documented exception; 1,000 or more is prohibited. Follow CODE_QUALITY.md for generated exclusions and CI gate.
- Follow SOLID, DRY, KISS, YAGNI and clean code; keep responsibilities cohesive and interfaces narrow.
- Do not add unapproved features, dependencies, providers, services or security exceptions. Do not rewrite unrelated code. Significant changes require an ADR and maintainer approval first.
- Use native Kubernetes scheduling/controllers and proven providers. Do not build a generic scheduler or a competing orchestrator.
- No plaintext secrets, master password collection, real vault fixtures, unsafe command interpolation, public privileged APIs or unattended destructive actions.
- Run applicable format, lint, tests, file-size and security checks. Do not weaken checks to pass. Document unexecuted checks honestly.

## Task workflow

1. Identify requirement ID(s), current milestone, relevant code and applicable threat/security invariants.
2. Make a focused plan with affected files and acceptance tests. If out of scope, propose a separate change rather than implementing it.
3. Implement the smallest complete in-scope solution; keep tests and docs in sync.
4. Run relevant verification, inspect diff and report actual results, limitations and remaining risks.
5. If architecture or product scope materially changes, obtain approval, record ADR and update canonical docs/diagram together before implementation.

Do not interpret the end-state blueprint as permission to implement all future features immediately. Follow milestone dependencies. Never modify live vaults, real infrastructure, credentials or persistent user data without explicit authorization and a safe recovery plan.
