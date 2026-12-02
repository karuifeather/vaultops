# Third-party notices and compatibility review

Original VaultOps source is licensed under [Apache-2.0](LICENSE).
Review covers the M0 source tree. Distribution obligations depend on the
contents of the actual artifact. Retain upstream copyrights, conditions,
disclaimers, notices and applicable source-access materials with each release.

| Component | Use and attribution | M0 compatibility assessment |
|---|---|---|
| Vaultwarden, the Vaultwarden project and contributors | Separate unmodified upstream service. [Source and AGPL-3.0 license](https://github.com/dani-garcia/vaultwarden/tree/1.37.5) | M0 distributes no server, web vault or image. Preserve upstream licensing. Packaging any upstream artifact requires a separate distribution and corresponding-source review. |
| Go runtime and standard library, The Go Authors | Compiled into the CLI. [Go license](https://go.dev/LICENSE) | BSD-style conditions permit binary distribution with the required notices. Include the exact toolchain license and applicable component notices with binaries. M0 adds zero external Go modules. |
| Git, Python | Contributor and CI tools. [Git license](https://git-scm.com/about/free-and-open-source), [Python license](https://docs.python.org/3/license.html) | Invoked as separate tools, absent from VaultOps distribution. Preserve their notices if future packaging changes that boundary. |
| GitHub Actions checkout, GitHub and contributors | CI only. The [CI workflow](.github/workflows/foundations.yml) pins the [upstream checkout action](https://github.com/actions/checkout/releases/tag/v6.1.0). | MIT-licensed checkout code runs on hosted workers. Upstream distributions include their own notices and bundled dependencies. |
| jsonschema, jsonschema-specifications, referencing and rpds-py (Julian Berman and contributors), attrs (Hynek Schlawack and contributors) | Test-only wheels. [Exact pins](.github/ci/requirements.txt). | All five projects declare MIT. CI uses upstream wheels privately and preserves their bundled notices. They are absent from VaultOps artifacts. Review bundled Rust components if distributing wheels. |
| Mermaid CLI and contributors | MIT-licensed CI renderer. [Project license](https://github.com/mermaid-js/mermaid-cli/blob/master/LICENSE). | Its upstream image includes Chromium and system libraries with separate terms. The renderer is outside VaultOps distribution. |
| Docker Official Images for Go and Python | CI build environments. [Go image](https://github.com/docker-library/golang), [Python image](https://github.com/docker-library/python). | Debian packages, compilers and utilities retain individual licenses. CI pulls the images directly. Reassess bundled notices if distributing these images. |
| Trivy, Aqua Security and contributors | CI scanner. [Source and Apache-2.0 license](https://github.com/aquasecurity/trivy/tree/v0.76.2) | Runs separately from the CLI. Its image remains upstream and carries additional component licenses. |
| React, TypeScript, Vite, ESLint, Prettier, Vitest | Optional local dashboard build and test dependencies ([manifest](dashboard/package.json), [lockfile](dashboard/package-lock.json)). | MIT / Apache-2.0 / BSD-style ecosystem dependencies isolated to `dashboard/` and absent from `vaultops` Go binaries. |

For dependency changes inventory direct and transitive components at exact
versions, identify how each is used and distributed, inspect upstream license
and NOTICE files, and record compatibility, required notices, source delivery
and approval in the PR. Unknown, conflicting or changed terms block adoption.
Reconcile release contents against the inventory and SBOM before distribution.
