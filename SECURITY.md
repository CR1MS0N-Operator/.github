# Security Policy

## Reporting a vulnerability

Report vulnerabilities in this repository — the shared commit policy, the reusable
workflows or `secscan` — privately through **Security > Report a vulnerability** on
[CR1MS0N-Operator/.github](https://github.com/CR1MS0N-Operator/.github/security). Do not
open a public issue for an undisclosed vulnerability.

Include what is affected, how to reproduce it and the impact on a repository that calls
these workflows.

## Why this repository is security-sensitive

Every repository in the estate runs the workflows here with its own `GITHUB_TOKEN`, and
`secscan` decides whether a change passes its security gate. A change here therefore
reaches every caller:

- Third-party actions are pinned to full commit shas; `secscan` fails the build on an
  unpinned one.
- Workflows declare the narrowest `permissions` they need; the scan job is `contents: read`.
- `secscan` reads files and writes a report. It makes no network calls and executes
  nothing from the scanned repository except `git ls-files`.
- A rule may only be removed or weakened in a reviewed pull request that says why.

## Supported versions

Only `main` is supported. Callers that pin a commit sha should move to a current one
when a fix lands.
