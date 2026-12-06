---
name: secscan
description: Run the CR1MS0N-Operator deterministic security scan (secscan) on a repository, read its findings, triage them, and fix or suppress each one with a recorded reason. Use when asked to security-scan, re-scan, or check a CR1MS0N-Operator repository, to triage or fix secscan findings, or to add the scan to a repository's CI.
---

# secscan — deterministic security scan

`secscan` is a Go program (standard library only) in `CR1MS0N-Operator/.github/secscan`.
It applies a fixed rule set to a repository's files and writes the same report, byte
for byte, every time it runs on the same tree. Nothing depends on a model, a network
call or the clock, so every agent, harness and CI run sees the same findings.

## 1. Get the binary

```bash
set -eu
SECSCAN_DIR=$(mktemp -d)   # private, fresh directory: never run a pre-existing binary
git clone --depth 1 https://github.com/CR1MS0N-Operator/.github "$SECSCAN_DIR/src"
(cd "$SECSCAN_DIR/src/secscan" && GOWORK=off go build -trimpath -o "$SECSCAN_DIR/secscan" ./cmd/secscan)
SECSCAN="$SECSCAN_DIR/secscan"
"$SECSCAN" version
```

Needs Go ≥ the version in `secscan/go.mod`. Pin the clone to a commit sha when results
must be comparable across runs.

## 2. Scan

Run from the repository root (flags go before the directory):

```bash
"$SECSCAN" scan -format json -out "$SECSCAN_DIR/report.json" .   # machine-readable, for you
"$SECSCAN" scan .                                                # human-readable
```

- Exit `0` pass, `1` findings at or above `fail_on`, `2` the scan could not run (bad
  config, unreadable file). Treat `2` as an error to fix, never as a pass.
- The repository's config is `.security/secscan.json` (see
  `docs/security-scanning.md` in `CR1MS0N-Operator/.github`). `-fail-on` overrides it.
- `"$SECSCAN" rules` lists every rule with its severity; `-format json` adds the
  description and remediation.

## 3. Triage each finding

Read `findings[]` in the JSON report. Each has `rule_id`, `severity`, `path`, `line`,
`evidence` (secrets are redacted), `remediation` and a stable `fingerprint`.

For every finding, open the code at `path:line` and decide one of:

1. **Real** — the pattern is reachable and matters for someone adopting the project.
   The estate's projects are meant for outside, multi-user adoption: do not downgrade a
   finding because "only the operator runs it".
2. **Real, different severity** — record the severity the finding has in this code and
   why. A repository-wide re-rating goes in `severity_overrides`.
3. **False positive** — the matched text is not the risky behaviour (a string that names
   the scheme it rejects, a hash used as a non-security cache key). Cite the code path.

Do not treat any finding as an accepted risk unless the repository owner has said so.

## 4. Fix or suppress

- **Fix** using the finding's `remediation`, then re-scan and confirm the fingerprint is
  gone. Run the repository's own build and tests too.
- **Suppress a false positive** on the matched line or the line above it, with a reason:

  ```go
  // secscan:ignore SEC-CRYPTO-WEAK-HASH -- etag for cache validation, not integrity
  ```

  A suppression without reason text (a bare `--`, an empty `/* */`) is ignored on purpose.
- **Accept a risk** only on the owner's decision: add the finding's fingerprint to the
  baseline file named by `baseline` in the config, with `reason` and `owner`. The report
  lists baseline entries that no longer match under `stale_baseline`; delete those.

## 5. Add it to CI

```yaml
jobs:
  security-scan:
    permissions:
      contents: read
    uses: CR1MS0N-Operator/.github/.github/workflows/security-scan.yml@main
```

Inputs: `config`, `fail-on`, `secscan-ref`, `upload-sarif` (code scanning upload; the
caller then also grants `security-events: write`, and `actions: read` on a private repo).

## Report back

Give the scan's summary line, then each finding as `path:line rule_id severity — verdict
(real / re-rated / false positive) — action taken`, and the re-scan result after fixes.
