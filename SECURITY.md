# Security Policy

This is the Rust client SDK of AXIAM, an identity and access-management system, so a
weakness here is a weakness in every application that trusts it. Reports are welcome and
taken seriously. The server's policy is in
<https://github.com/ilpanich/axiam/blob/main/SECURITY.md>.

## Supported versions

Security fixes land on `main` and ship in the next release. Only the latest release of
this SDK is supported.

| Version | Supported |
|---|---|
| Latest release | yes |
| Any earlier release | no |
| Any `alpha`, `beta` or release-candidate pre-release | no |

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Report it privately through GitHub's private vulnerability reporting:

**<https://github.com/ilpanich/axiam-rust-sdk/security/advisories/new>**

The report is visible only to you and the maintainers. If you cannot use GitHub advisories,
open a public issue that says only that you have a security report to send and asks for a
private channel, with no details.

If the weakness is in the server or in the SDK contract rather than in this client, report it
at <https://github.com/ilpanich/axiam/security/advisories/new>.

### What to include

- The version or commit of this SDK, and of the AXIAM server if one is involved.
- What an attacker can achieve: the impact, not only the anomaly.
- Reproduction steps or a proof of concept, plus the configuration it needs.

Please test only against your own instance, and do not access, modify or retain data that is
not yours.

### What to expect

- **Acknowledgement** within 5 working days.
- **An initial assessment** (severity, affected versions, whether we can reproduce it) within
  10 working days.
- **Progress updates** at least every 14 days while the issue is open.
- **Coordinated disclosure**: we ask for 90 days from the acknowledgement before public
  disclosure, or until a fix ships if that comes sooner. If a fix will take longer, we will say
  so and agree a date with you.
- **Credit** in the advisory and release notes, unless you prefer to stay anonymous.
