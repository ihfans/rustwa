# Security Policy

RUSTWA handles WhatsApp session keys, provider tokens, contact data and message content for many tenants. We take vulnerability reports seriously and appreciate coordinated disclosure.

> **Status:** pre-alpha. There are no supported releases yet. This policy applies to the `main` branch and, once released, to every supported version.

## Reporting a vulnerability

**Please do not open a public GitHub issue, discussion or pull request for security problems.**

Report privately through one of:

1. **GitHub Private Vulnerability Reporting** — "Report a vulnerability" on the repository's *Security* tab (preferred once the repository is public).
2. **Email:** `security@sumberdev.com` ⚠️ *PLACEHOLDER — mailbox and PGP key not yet provisioned. Do not rely on it until this notice is removed.*

Please include:

- affected version / commit and deployment mode (self-host binary, Docker, Cloud);
- a description of the issue and its impact (e.g. cross-tenant access, credential exposure, RCE);
- steps to reproduce or a proof of concept;
- whether you believe it is being actively exploited;
- how you would like to be credited (or if you prefer to stay anonymous).

Please do not include real personal data of third parties in your report.

## Our commitments

| Step | Target |
| --- | --- |
| Initial response (acknowledgement) | **≤ 2 business days** |
| Triage (validity, severity, affected versions) | **≤ 5 business days** |
| Coordinated disclosure embargo | **90 days** standard, adjustable by mutual agreement (shorter if a fix ships sooner or the issue is actively exploited) |

Remediation targets after triage (from initial mitigation to patched release for supported versions):

| Severity | Initial mitigation | Patch released |
| --- | --- | --- |
| Critical, or actively exploited (CISA KEV) | ≤ 24 hours | ≤ 72 hours |
| High | ≤ 72 hours | ≤ 7 days |
| Medium | — | ≤ 30 days |
| Low | — | ≤ 90 days / next release |

Severity is assessed with CVSS plus exploitation status (KEV), EPSS and reachability. We publish advisories via GitHub Security Advisories (requesting CVE IDs through GitHub as CNA), a security changelog, and VEX documents per release.

## Scope

In scope:

- this repository's code: `rustwa-server`, crates, CLI, embedded dashboard (`web/`), deployment artifacts (`deploy/`, Dockerfile, install scripts);
- SumberDev Cloud (once launched), within the rules below.

Out of scope:

- vulnerabilities in WhatsApp/Meta services themselves (report them to Meta);
- issues that depend on a deliberately insecure configuration (e.g. `--insecure-allow-http`) without another flaw;
- reports from automated scanners without a demonstrated impact;
- social engineering of SumberDev staff, physical attacks, and denial-of-service / volumetric testing against Cloud;
- missing best-practice headers without a demonstrable exploit;
- the known, documented risk that the **unofficial** Web provider may get a number banned.

## Safe harbor

We consider security research conducted in good faith and in line with this policy to be authorized. We will not pursue or support legal action against researchers who:

- make a good-faith effort to avoid privacy violations, data destruction, and service disruption;
- only access the minimum data needed to demonstrate the issue, do not access or modify other tenants' data beyond that, and delete any data obtained once the report is closed;
- use only accounts/tenants they own or have explicit permission to test;
- do not send messages to real third-party phone numbers or run campaigns against them;
- give us reasonable time to remediate before any public disclosure, respecting the embargo above.

If legal action is initiated by a third party against you for activities conducted under this policy, we will make it known that your actions were authorized. If in doubt, ask us first at the contact above.

## Bug bounty

There is no bug bounty yet. A private program is planned for the Cloud beta and a public one after Cloud GA.

## Security contact metadata

An RFC 9116 `security.txt` example lives at [`docs/security/security.txt`](docs/security/security.txt); the server will serve it at `/.well-known/security.txt`.

## Supported versions

| Version | Supported |
| --- | --- |
| `main` (pre-alpha) | Best effort |
| Released versions | None yet. Regular releases every 4–6 weeks; LTS every 12 months with 24 months of security patches (planned). |
