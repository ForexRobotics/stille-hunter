# Security Policy

stille-hunter plants canary records and looks them up in leak sources, so a
flaw in it could expose the data it is meant to protect. We take
vulnerabilities in it seriously.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Preferred: use GitHub's private vulnerability reporting:
**Security → Report a vulnerability** on
<https://github.com/ForexRobotics/stille-hunter/security/advisories>.

Alternatively, email **security@forexrobotics.jp** with:

- a description of the issue and its impact,
- steps to reproduce (a minimal PoC if possible),
- the stille-hunter version (`stille-hunter --version`) and OS.

Please **start the subject line with `[VULN]`** (for example
`[VULN] command injection in apply`). security@ receives a lot of spam, so
mail without this tag gets no automatic acknowledgement and is only reviewed
in batches later.

We aim to acknowledge reports within **5 business days** and to agree a
disclosure timeline with you. We support coordinated disclosure and will credit
reporters who wish to be named.

## Scope

In scope: the stille-hunter code itself. For example:

- canary tokens or the canary registry leaking to a place they should not go
  (logs, reports, lookups sent to a third party in a form that reveals more
  than the lookup needs);
- a crafted response from a leak source that makes stille-hunter crash, hang,
  exhaust memory, or write outside its data directory;
- a way to make stille-hunter contact a system other than the sources you
  configured.

Out of scope: the leak sources themselves and the data they publish, and
vulnerabilities in Python or third-party packages; please report those
upstream.

## Supported versions

During the `0.x` series, only the latest released version receives security
fixes.
