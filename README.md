# BurnGate GitHub Action — v1 (2026-12-02; base v0.2, 2026-11-28)

Status: **v1 published to the public repo `qkrtpal574-hub/burngate-action`
(branch `v1`) on 2026-12-02.** Paid v1 behavior: PR comments are FREE on
public repositories (no key, no server call); on private repositories
they require a valid Pro license, verified by POST {key, repo_hash} to
https://burngate.dev/api/verify (repo_hash = SHA-256 of "owner/name" —
the repo name itself never leaves the runner). One comment per PR
(hidden marker, updated in place); if posting fails (fork PRs get a
read-only token) the report lands in the job summary instead, and the
check never fails over a comment. Baseline/diff mode from v0.2 is
unchanged. The canonical source files live in `build/action/`; the
public repo is a copy of them.

## What it is

A composite GitHub Action that runs the BurnGate deterministic engine
(`burngate-engine.js`, spec 0.2.0, rules v1.4.0 (OG-KEY-03 only; OG-COST-01/OG-AUTH-02 stay 1.3.0) — byte-identical copy of
`build/public/burngate-engine.js`, sha256
`33d52af6c90db46674b09f439085922c007984ebfe493c850dae41d66a48f0b3`)
inside the customer's CI runner. Customer code never leaves their runner;
the only network call is the optional license check (license key +
SHA-256 hash of the repo name, private repos only, no source code),
and it fails open.

## Customer install (published as `qkrtpal574-hub/burngate-action`)

```yaml
# .github/workflows/burngate.yml
name: BurnGate
on: [pull_request]
permissions:
  contents: read
  pull-requests: write   # only needed for the PR comment
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: qkrtpal574-hub/burngate-action@v1
        with:
          license-key: ${{ secrets.BURNGATE_LICENSE_KEY }}
          license-worker-url: https://license.burngate.dev
```

Inputs: `license-key` (optional), `license-worker-url` (optional),
`fail-on-high` (default `false` — warn-only, per contract mode
`READ_ONLY_WARN`; with `baseline=true` only NEW HIGH findings count),
`paths` (default `.`), `report-path`
(default `burngate-report.json`), `baseline` (default `false`),
`baseline-path` (default `burngate-baseline.json`). Outputs:
`report-path`, `findings-count`, `status`, plus baseline-mode-only
`new-findings-count` and `baseline-mode` (declared in `action.yml`
and wired from the scan step's `$GITHUB_OUTPUT` writes in `run.mjs`).

`paths` caveat (matches `run.mjs` exactly): the value is a list of
directory roots used **only** when git yields no files at all (fallback
walk, e.g. a shallow checkout without a base ref). Files collected via
`git diff` / `git ls-files` are **not** filtered by `paths`, and glob
patterns are not expanded — each token is treated as a plain directory
path.

## Design decisions (confirm before publishing)

1. **PR scope:** on `pull_request` only changed files are scanned
   (`git diff base...HEAD`); on other events, all tracked source files.
   If git yields nothing, the runner walks the repo instead of reporting
   a silent 0-file scan.
2. **License is advisory, fail-open.** No key → scan still runs, no PR
   comment, report marked `licenseStatus: unlicensed`. Worker unreachable
   or HTTP error → scan still runs, `licenseStatus: unknown`. This is
   deliberate and disclosed: the Action code is visible in the runner,
   so the check is bypassable. Enforcement rests on conscience +
   updates/support, not DRM (route doc 2026-11-27). Never fail a
   customer's CI because BurnGate's server is down.
3. **Quota lives in the license Worker** (Pro 500 / Team 2,000 PR scans
   per license key per month, per the landing page; each key is bound
   to the first org that verifies with it). The Action only reports
   `remaining`; it does not enforce the quota locally.
4. **PR comment only with a valid license.** This is the paid feature
   that makes the key worth having; the scan itself stays free to run.
   The comment additionally requires a `pull_request` event, a PR
   number in `GITHUB_REF`, and a `GITHUB_TOKEN`/`GH_TOKEN` (the
   workflow needs `pull-requests: write`, as in the install snippet);
   if any of those is missing, no comment is posted and the scan result
   still stands.
5. **Baseline/diff mode (v0.2, Pro).** With `baseline: true` and a
   `burngate-baseline.json` on the base branch, a PR scan covers the
   WHOLE repo (changed-file-only + baseline misclassifies unscanned
   debt as "resolved" — measured in evolution round 3, scenario S5:
   legacy scan saw 0 findings, diff vs baseline falsely claimed
   resolved=2). The baseline is read from the base ref only
   (`git show origin/<base>:<path>`), never from the PR's own tree;
   if the PR edits the baseline file, the comment flags the
   fingerprint-count delta. The comment shows new violations up
   front, collapses existing debt, lists resolved findings, and
   `fail-on-high` counts only NEW HIGH findings. If the scan is
   PARTIAL (truncated), "resolved" is SUSPENDED
   (`resolvedSuspended=true`, stated in the comment). Without a
   baseline file on the base branch, behavior is unchanged (legacy
   mode). Baseline generation (`burngate-baseline.json` creation) is
   not implemented yet — see evolution round 3 README §5.
6. **File-cap tripwire (v0.2, fixes a v0.1 hole).** v0.1 stopped
   collecting at exactly 100 files, so the engine never saw the
   101st file, never fired its own cap check, and reported
   COMPLETED with files silently unscanned. The runner now hands
   the engine 101 files when a repo has more, so the engine
   reports PARTIAL. Measured in evolution round 3, scenario S6
   (110 files → PARTIAL, resolved suspended).
5. **Engine copy discipline:** `burngate-engine.js` here must be
   re-copied from `build/public/burngate-engine.js` on every engine
   change, and the sha256 in this README updated. A parity check
   (run both against `build/corpus/`) belongs in the publish checklist.

## Security notes & known limits (round-4 cross-check, 2026-11-27)

- **License Worker URL (H-06, fixed):** the runner POSTs the raw
  license key to `license-worker-url`, so it now refuses any value
  that is not a valid `https://` URL — the key is not sent, a warning
  is logged, and the scan continues with `licenseStatus: unknown`
  (fail-open, as documented above). There is **no host allowlist and
  no response signature**: the real Worker URL is fixed only at deploy
  time, the input stays configurable, and the verify response is
  advisory (a forged `valid` buys only a PR comment). A non-default
  host is named in the log so a copied workflow template that points
  the key at a third-party host is at least visible. Only put your
  key in a workflow whose `license-worker-url` you have checked.
- **Report snippets (M-03, fixed):** every finding's
  `evidenceSnippet` — not just OG-KEY-03's — now has detected secret
  shapes (the engine's key patterns, plus `sk-ant-` and `Bearer`
  tokens) masked in the engine itself, so `burngate-report.json` is
  safe to upload as an artifact on that axis. Secrets in shapes the
  engine does not detect can still appear; treat the report as
  code-adjacent data, not as a public document.
- **Report path (M-05, fixed):** `report-path` is resolved against
  the workspace; a value that escapes it (`../`, absolute path)
  falls back to `burngate-report.json` in the workspace root with a
  warning, instead of writing outside the repo.
- **Executed-code integrity (M-04, KNOWN LIMIT — partially
  mitigated):** `run.mjs` loads the engine bundle with `eval` and
  now first checks its sha256 against a digest pinned in `run.mjs`,
  refusing to run a mismatched bundle. That catches a corrupted or
  partially copied bundle only: an attacker who compromises this
  action repo can change the bundle and the pinned digest together.
  The real defense is on the referencing side — the install examples
  use movable tags (`actions/checkout@v4`, `…burngate-action@v1`).
  For sensitive repos, pin every action by **full commit SHA**
  instead, e.g. `uses: qkrtpal574-hub/burngate-action@<full-commit-sha>`
  and `uses: actions/checkout@<full-commit-sha>`, and review the
  referenced commit before bumping it.

## Still to verify before publishing (NOT_RUN)

- [ ] Run this Action on a real test repo + real PR: changed-files
      scope, PR comment posting, `fail-on-high` exit code.
- [ ] License Worker URL is a placeholder (`https://license.burngate.dev`
      does not exist yet) — fill in after the license Worker deploys.
- [x] The action repo exists: public repo
      `qkrtpal574-hub/burngate-action`, published on branch `v1` with
      `action.yml` + `run.mjs` + `burngate-engine.js`. Note: the
      2026-11-28 doc patches in this folder (outputs wiring, `paths`
      wording), the 2026-11-27 round-4 security patches (H-06
      https refusal, M-03 snippet masking + new engine sha256,
      M-04 bundle integrity check, M-05 report-path containment),
      the 2026-11-28 evolution round 4 rules 1.3.0 bundle + digest,
      and the 2026-11-28 evolution round 5 v0.2 baseline/diff mode
      (run.mjs + baseline-lib.mjs + fingerprint.mjs + action.yml),
      and the 2026-11-29 evolution round 6 rules 1.4.0 (OG-KEY-03 only)
      bundle + digest
      must be re-pushed to that repo before they take effect
      for customers — that push is a separate, approved step.
- [ ] Re-check the engine-copy sha256 after any engine patch.

## What this draft does NOT do

- No GitHub Marketplace listing (ruled out 2026-11-24: paid Marketplace
  sales must go through GitHub).
- No server-side scan, no code upload, no D1/Turnstile in this path
  (the old pilot Worker is a different thing and must not be deployed
  as the license Worker).
