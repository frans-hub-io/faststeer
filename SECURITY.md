# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/frans-hub-io/faststeer/security/advisories/new) for this
repository, or by email to [info@franshub.io](mailto:info@franshub.io). Do not open public issues, pull requests or
discussions for security problems.

Include the affected version or commit, a description of the problem and its impact, and steps to reproduce. We
acknowledge reports within a few working days, keep you informed while we work on a fix, and credit you in the
advisory unless you prefer otherwise. Please give us reasonable time to release a fix before disclosing.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |

Security fixes go into the latest release of the newest minor version. Releases are signed; see
[Releases and verification](https://faststeer.franshub.io/releases/) to check what you install.

## Principles

- Every API, WebSocket and MCP route that reads or changes something requires authentication. Health, readiness and
  metrics are on a separate port.
- A session is usable only by its owner or the holder of its session token; session ids are random.
- Browser sessions run in their own pods without credentials, as non-root, with network egress restricted by policy.
- Clients choose from allow-lists; they never supply pod specifications, images or executables.
- Every input has a size limit, and every session event is audited.
