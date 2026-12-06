# Deterministic security scanning

`secscan` is the estate's security scan. It is a Go program (standard library only,
in [`secscan/`](../secscan)), a reusable workflow
([`.github/workflows/security-scan.yml`](../.github/workflows/security-scan.yml)) and an
agent skill ([`skills/secscan/SKILL.md`](../skills/secscan/SKILL.md)). All three run the
same binary, so a person, CI and any model or agent harness get the same findings.

## What "deterministic" means here

- A fixed rule set compiled into the binary; `secscan rules` lists it.
- No network, no clock, no randomness. Files are listed with `git ls-files` (tracked plus
  untracked, honouring `.gitignore`), or walked when the directory is not a work tree.
- Evidence is redacted: any secret on a matched line is masked in every finding's
  evidence, not only the secrets rule's.
- Findings are sorted by path, line, rule and fingerprint, and maps are never iterated
  into the output, so the same tree gives byte-identical JSON, SARIF and text.
- A finding's fingerprint is `sha256(rule, path, matched line)`: it survives code moving
  within a file and changes when the matched text changes.
- `Version` in `secscan/scanner/scan.go` is bumped whenever a rule changes what it
  matches. Pin `secscan-ref` to a commit sha to make a scan exactly reproducible.

## Rules

| Area | Rules |
|------|-------|
| Secrets (also scanned in docs and tests) | private keys, AWS key ids, GitHub/Slack/OpenAI tokens, hard-coded credentials |
| Transport and crypto | cleartext `ldap://`, cleartext http/ftp/telnet to non-loopback hosts, disabled TLS verification, MD5/SHA-1, non-crypto randomness for tokens |
| Injection | shell strings built from values, `eval`/`pickle.loads`/unsafe YAML, unbounded C string functions, `system`/`popen`, string-built SQL |
| Exposure and filesystem | listening on all interfaces, world-writable modes, fixed `/tmp` paths, `curl \| sh` |
| GitHub Actions | `uses:` not pinned to a full commit sha (or a container digest), `pull_request_target`, `write-all`, untrusted context inside a `run:` or `script:` value (an `env:` binding is the fix, not a finding) |

Only the secrets rules run over documentation (`*.md`, `*.txt`, `*.html`, licences) and
test files (`*_test.go`, `*.test.ts`, `tests/`, `testdata/`, …) by default; prose and
tests are not shipped behaviour. `scan_docs` / `scan_tests` widen every rule.

## Per-repository config: `.security/secscan.json`

```json
{
  "exclude": ["third_party/**"],
  "fail_on": "medium",
  "severity_overrides": { "SEC-NET-LISTEN-ALL-INTERFACES": "high" },
  "disable_rules": [{ "rule": "SEC-FS-PREDICTABLE-TEMP", "reason": "…" }],
  "baseline": ".security/secscan-baseline.json",
  "scan_docs": false,
  "scan_tests": false
}
```

Every field is optional. Unknown fields, unknown rule ids and a disabled rule without a
reason are errors (exit 2), so a typo cannot silently turn a rule off. Disabled rules are
printed in every report.

## Suppressions and accepted risk

- **Inline**, for a false positive: `secscan:ignore <RULE-ID> -- <reason>` on the matched
  line or the line above it. No reason text, no suppression.
- **Baseline**, for an accepted risk decided by the repository owner:

  ```json
  { "accepted": [ { "fingerprint": "…", "rule": "…", "path": "…", "reason": "…", "owner": "…", "expires": "2027-06-30" } ] }
  ```

  Entries that no longer match anything are reported under `stale_baseline`.

The estate has no accepted risks today, so no repository carries a baseline.

## Exit status

`0` no unsuppressed finding at or above `fail_on` (default `high`) · `1` findings ·
`2` the scan could not run.

## Using it

Locally or from any agent:

```bash
(cd secscan && GOWORK=off go build -trimpath -o "$HOME/.local/bin/secscan" ./cmd/secscan)
secscan scan -format json -out secscan.json /path/to/repo
```

In CI:

```yaml
name: Security Scan

on:
  pull_request:
  push:
    branches: [main]

jobs:
  security-scan:
    permissions:
      contents: read
    uses: CR1MS0N-Operator/.github/.github/workflows/security-scan.yml@main
```

To publish results to code scanning (public repositories, or private ones with GitHub
Advanced Security), pass `upload-sarif: true` and grant `security-events: write` (plus
`actions: read` on a private repository).

## Adding a rule

Add it to `Rules` in `secscan/scanner/rules.go`, add a positive and a negative case to
`TestEveryRuleHasPositiveAndNegativeCase` (the test fails for a rule without one), bump
`Version`, and run `go test ./...` in `secscan/`.
