# VaultOps — Engineering Standards and Code Quality

Status: Normative policy once adopted by the repository owner. Applies to human contributors and coding agents. Related: [PRD](PRD.md), [Architecture](ARCHITECTURE.md), [Threat model](THREAT_MODEL.md), [Roadmap](ROADMAP.md).

## 1. Engineering priorities

Correctness, security, data integrity, recoverability and simplicity come before implementation speed, feature count or technology novelty. Prefer boring, proven tools and clear interfaces. Build the smallest complete solution that satisfies an approved requirement. Avoid speculative infrastructure, unnecessary microservices and abstractions with no demonstrated use. Do not sacrifice a working local-first system to add an advanced feature.

All code must be maintainable by a contributor who did not write it. Quality rules apply to application code, scripts, IaC, CI workflows, charts, tests, API schemas and documentation as appropriate. No code is accepted merely because it compiles or an AI generated it.

## 2. File size policy — mandatory

| Physical lines per file | Policy |
|---|---|
| 1–300 | Normal limit; still require cohesive responsibility and readability. |
| 301–999 | Exception only: document why the file cannot reasonably be split, obtain maintainer approval and add scoped exception with review date. Prefer refactoring first. |
| 1,000 or more | Hard limit: reject the change. No exceptions for hand-authored implementation files. |

The 300-line limit is the default maximum for a hand-authored source file, not a goal to fill. The 1,000-line boundary is an absolute ceiling: a file must contain fewer than 1,000 physical lines. Count all physical lines, including comments, imports, whitespace and test cases, using a consistent line-count function that includes the final unterminated line. Do not compress code, remove valuable comments or bypass formatter rules to meet the limit.

Apply the same size checks to hand-authored tests, shell/Python/Go/TypeScript source, stylesheets, SQL, templates, Helm manifests, IaC and CI configuration. Prefer modular Markdown files around 300 lines as well. Machine-generated lockfiles, generated clients and schemas, vendored upstream code, binary assets and externally supplied fixtures are not hand-authored implementation files: exclude only via an explicit, reviewed generated/vendor allowlist. Never hide handwritten code behind a generated label. Generated files should be reproducible and kept out of handwritten directories where feasible.

### 2.1 Enforcement design

- Add `scripts/check-file-size` (or equivalent small implementation) and run it in local checks and CI. Check the whole tracked tree, not just the diff; exclude only approved categories and paths.
- Any file above 300 lines fails unless its exact path has an approved exception. Exceptions record owner, justification, maximum allowed line count, review/expiry date and related issue/PR. Expired or enlarged exceptions fail. A file at or above 1,000 lines fails regardless of any exception.
- Report path, measured lines, limit and remediation. No wildcard exceptions for handwritten directories; review changes to checker/allowlist as security-sensitive CI changes.
- Test the checker at 299, 300, 301, 999 and 1,000 lines, with and without trailing newline, valid/expired exceptions and generated exclusions.
- Recommended additional heuristics: functions around 30–50 lines, narrow modules, limited nesting and complexity. These are review signals, not excuses for fragmentation.

Do not pad out small files or split a cohesive function into meaningless wrappers simply to satisfy metrics. Split on responsibility, business rules, provider boundaries and independently testable behavior.

## 3. SOLID, DRY, KISS and YAGNI

| Principle | Expected practice |
|---|---|
| Single responsibility | One cohesive purpose per package, module, type or function. Separate config, planning, provider I/O, execution and presentation. |
| Open/closed | New qualified providers implement small stable contracts rather than modify every core workflow. Extend only when actual variation exists. |
| Liskov substitution | Provider implementations honor semantics, invariants and error contracts; unsupported capabilities are explicit, never fake success. |
| Interface segregation | Small consumer-owned interfaces, no giant provider/manager interfaces or obligatory unused methods. |
| Dependency inversion | Domain/operation logic depends on narrow contracts; real DB, SSH, cloud, time and filesystem implementations are injected at boundaries. |
| DRY | One source of truth for defaults, schema, security policy, operation rules and status semantics. Extract repeated knowledge, not merely similar syntax. |
| KISS | Prefer direct, readable solutions and native Kubernetes mechanisms to custom frameworks or scheduling systems. |
| YAGNI | No speculative provider, plugin, service, generic framework or feature unrelated to an approved requirement. |

Use composition over inheritance, explicit dependencies over globals, immutable values where practical and narrow public APIs. Do not introduce a dependency inversion framework or abstraction solely to demonstrate SOLID. A little intentional duplication may be safer than coupling unrelated behavior; document consequential tradeoffs.

## 4. Clean code and package boundaries

- Choose names that convey intent and domain semantics; use consistent terminology from PRD/architecture. Avoid ambiguous acronyms, unexplained numeric values, vague `utils` packages and god objects.
- Functions should do one thing at the appropriate abstraction level. Prefer early returns and simple control flow; minimize side effects and mutable shared state.
- Comments explain why, constraints, invariants and security decisions, not obvious syntax. Document exported contracts and non-obvious failure behavior. Keep docs and examples current.
- Keep core planning deterministic and independent of shell, HTTP, Kubernetes and cloud clients. Adapters translate external interfaces; workflow layer owns lifecycle semantics; UI owns presentation only.
- Keep config defaults and validation centralized, versioned and tested. Distinguish omitted, explicitly false, unsupported, unknown and invalid values. Reject unknown keys when supported by versioning policy.
- Prefer strongly typed states and errors over strings/booleans with overloaded meanings. No swallowed errors, broad recover-and-ignore logic, silent fallback to unsafe defaults or fake implementations returning success.
- Avoid circular dependencies; keep public package surface minimal. Do not import concrete providers from domain policy packages. Separate feature adapters without forcing a microservice architecture.
- Use established libraries for crypto, TLS, database backups and infrastructure APIs. Never write custom cryptography or shell-command wrappers that interpolate untrusted input.

## 5. Language and configuration standards

| Area | Baseline |
|---|---|
| Go | `gofmt`/`goimports`, `go vet`, pinned reviewed lint configuration, idiomatic errors and `context.Context` for cancellable I/O. Use race detector on supported test environments. |
| TypeScript/React | Strict TypeScript, ESLint, Prettier, typed API contracts, accessible components, minimal dependency/state complexity. Never place secrets in browser storage or bundles. |
| Shell | ShellCheck, shfmt, explicit quoting, checked exit codes, safe temp directories and cleanup; no unsafe piping of downloads into a privileged shell. |
| YAML/Helm/Kubernetes | Schema validation, lint/template rendering, policy tests and supported version matrix; pin images and specify resources/security context. |
| OpenTofu/Ansible | Format/validate/lint, plan review, idempotence, encrypted/protected state, no accidental destroy of unowned resources. |
| SQL/data migrations | Versioned migrations, compatibility and recovery tests, explicit destructive migration approvals; no blind rollback. |
| Markdown/Mermaid | Valid links, clear headings, accurate scope and diagrams, no undocumented required dependency or behavior. |

Pin tool and dependency versions in CI. Exact lint tools and versions chosen in M0 via documented decision, not silently assumed. Prefer standard library and maintained narrow dependencies; every new dependency needs license, supply-chain, resource and maintenance review proportional to risk.

## 6. Operational correctness standards

- All infrastructure changes are plan/apply with explicit ownership, prerequisites and verification. Detect stale plans and drift. Idempotence is required wherever possible; otherwise document the transactional/recovery behavior.
- Long-running workflows persist operation ID, stage and result; use bounded retries with backoff, cancellation and timeouts. Do not retry non-idempotent destructive operations blindly. Use locks/fencing for conflicts and document crash recovery.
- Remote access defaults closed, lockdown dominates scheduling, and any uncertainty is represented explicitly. Do not use DNS deletion alone as a security guarantee. Keep LAN and remote ingress paths independently enforceable.
- Database plus file state must form a coherent recovery point. Restores, migration, failover and rollback must never pretend state compatibility. Preserve source data and warn before discarding newer writes.
- Errors are actionable and sanitized; show desired versus observed state and evidence. Distinguish unhealthy, degraded, unknown, verified and unsupported. Never report an operation successful just because a subprocess returned zero.
- Structured logs include correlation/operation IDs but no credentials or vault contents. Metrics bounded in cardinality; audit sensitive changes; local operation independent from metrics/dashboard failure.
- Protect data, configuration and keys with appropriate filesystem permissions and safe atomic writes. Treat symlinks, path traversal, command injection, credential handling and privileged subprocesses as security boundaries.

## 7. Testing standard

Each behavior change includes tests or explicit documented verification. Regression fixes should demonstrate the original failure and the fix. Avoid tests that only verify mocks or implementation details; assert observable outcomes and invariants. Use synthetic vault items and test credentials. Never exercise destructive operations against live user installations.

| Layer | Required focus |
|---|---|
| Unit | Config, state transitions, planner constraints, error behavior, policy invariants, clock/lease and retry logic. |
| Integration | Real container/DB/provider interfaces where practical; compatibility, permissions, backup/restore and failure handling. |
| E2E | Fresh install, repeated apply, native client sync, backup, clean-host recovery, update, remote toggle and uninstall. |
| Security | Authn/authz, redaction, injection, network isolation, secret scanning, provider outage and fail-closed behavior. |
| Reliability | Fault injection, crash/resume, data consistency, disk exhaustion, node loss and partition/fencing for qualified HA. |
| Compatibility | AMD64/ARM64, supported OS/runtime/provider versions; native tests when required. |

Prefer table-driven tests for Go policy cases and deterministic fixtures; isolate tests, clean resources, avoid real time/network unless under explicit integration test control. Timeouts and test resource limits are mandatory for external operations. Proposed coverage goal: at least 80% statement coverage of core domain/policy packages, with all critical invariants and negative cases explicitly exercised. Coverage does not substitute for meaningful test assertions. Adopt exact baseline/coverage policy in M0; no fabricated coverage reports.

## 8. CI and release gates

Before merge, require appropriate checks for changed components:

1. Formatting, linting, type checks, line-size enforcement and Markdown/Mermaid validation.
2. Unit tests, regression tests and applicable integration tests; native architecture matrix for supported releases.
3. Secret scanning, dependency/container vulnerability scanning and policy/static checks.
4. Render/validate Helm/Compose/IaC changes; review plan output for destructive or privileged actions.
5. Relevant security/reliability acceptance tests and documentation updates.
6. Review changes to public APIs, config schemas, dependencies, privilege or architecture through change governance.

Release pipeline builds pinned artifacts, generates SBOM, signs project binaries/images where applicable, publishes checksums, changelog and compatibility matrix. Verify upstream provenance when available; record limitations. CI credentials least privilege; protect signing/release jobs. Never skip failed gates to ship a nominally production-ready release. Exceptions for noncritical warnings require reason, owner, expiry and explicit approval; no exception to the hard file limit or required safety invariant.

## 9. Scope discipline — prevent accidental feature drift

The PRD is the canonical feature scope; ARCHITECTURE.md (including the full end-state Mermaid diagram) defines system boundaries; THREAT_MODEL.md defines security invariants; ROADMAP.md defines delivery order. This policy controls implementation standards. If they conflict, do not guess: surface the conflict and resolve it through maintainer decision before changing behavior.

For every issue, PR or coding-agent task:

- Link applicable requirement IDs and milestone. State the user problem, affected component and acceptance tests.
- Read the relevant canonical docs before touching code. Inspect existing modules/interfaces before introducing another.
- Limit changes to the requested work; no opportunistic rewrites, dependency additions or unrelated features. Small in-scope refactors to satisfy quality or safety are welcome and must be explained.
- If a proposed change adds a component/provider/service, alters trust boundaries, breaks an invariant, changes a public contract, or expands scope, stop implementation of that change and propose it separately.
- Material architecture or scope changes require an ADR and maintainer approval. Include alternatives, user benefit, security/reliability impact, resource/cost impact, migration/rollback and tests. Update PRD, Mermaid diagram, threat model and roadmap as applicable before implementing the approved change.
- Intentional changes are allowed; accidental divergence is not. Do not retroactively edit the spec solely to justify unapproved work.

ADR template: title; status (proposed/accepted/rejected/superseded); requirement IDs; problem/context; options; decision and rationale; consequences/tradeoffs; security/operational impact; migration/recovery; tests; approval and date. Store accepted ADRs in `docs/adr/` with stable IDs.

## 10. Pull request and agent handoff checklist

- [ ] Requirement IDs and milestone identified; no out-of-scope functionality.
- [ ] Changes are cohesive, readable, SOLID/DRY where meaningful, and avoid unnecessary abstractions.
- [ ] All hand-authored files at most 300 lines or approved exception; none at or above 1,000.
- [ ] Error paths, cancellation, retries, recovery and security boundaries considered.
- [ ] Relevant tests added and executed; results and any unexecuted tests disclosed.
- [ ] No secret leaks, real vault data, unsafe defaults or unowned infrastructure modifications.
- [ ] Docs, schema, diagram and compatibility matrix updated if affected.
- [ ] Report tradeoffs, blockers, known limitations and verification evidence; no invented completion or benchmark claims.

Keep commits focused and reviewable. Use clear commit messages, semantic versioning, documented breaking changes and migration guidance. Prefer deleting obsolete code over keeping dead paths. Do not remove working tests or weaken security checks to make a change pass.
