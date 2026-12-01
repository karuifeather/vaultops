# Security reporting and support

VaultOps is in pre-release development. There are no supported releases or security update branches.

Report vulnerabilities only through GitHub Private Vulnerability Reporting
via GitHub Security Advisories. Never report a vulnerability in a public issue,
discussion or pull request.

1. Open the official VaultOps repository on GitHub and select the Security tab.
2. Select **Report a vulnerability**, describe the impact and affected revision,
   and submit the private advisory form.
3. Use that advisory for follow-up with the maintainers.

The maintainer approved this channel on 2026-11-30. Its availability on the
official repository remains unverified. If the form is missing, withhold
sensitive details until the repository owner makes the private channel available.
[GitHub reporting instructions](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately).

Include the affected revision, component, observed impact and sanitized
evidence from a disposable environment. Omit vault contents, master passwords,
tokens and recovery keys.

The maintainer acknowledges privately, assesses severity and affected versions,
coordinates remediation and retesting, and publishes an advisory with upgrade
or recovery guidance when appropriate. Reviewing critical advisories within
24 hours of detection is a proposed target pending staffing confirmation.

See the [threat model and incident response procedure](THREAT_MODEL.md).
