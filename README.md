# BurnGate GitHub Action — DRAFT v0.1 (2026-11-27)

Status: **draft, not published, not tested on a real PR yet.** Files live in
`build/action/` only. Nothing here is deployed, and no new repo exists yet.

## What it is

A composite GitHub Action that runs the BurnGate deterministic engine
(`burngate-engine.js`, spec 0.2.0, rules v1.1.0 — byte-identical copy of
`build/public/burngate-engine.js`, sha256
`90ed6e01004aae35f6b4fa138b3d06374b67119619642d36b9f3dd9fa1442c9f`)
inside the customer's CI runner. Customer code never leaves their runner;
the only network call is the optional license check (key + org + repo,
no source code), and it fails open.

## Customer install (after publishing, e.g. as `burngate/burngate-action`)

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
      - uses: burngate/burngate-action@v1
        with:
          license-key: ${{ secrets.BURNGATE_LICENSE_KEY }}
          license-worker-url: https://license.burngate.dev
```

Inputs: `license-key` (optional), `license-worker-url` (optional),
`fail-on-high` (default `false` — warn-only, per contract mode
`READ_ONLY_WARN`), `paths` (default `.`), `report-path`
(default `burngate-report.json`). Outputs: `report-path`,
`findings-count`, `status`.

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
   per org per month, per the landing page). The Action only reports
   `remaining`; it does not enforce the quota locally.
4. **PR comment only with a valid license.** This is the paid feature
   that makes the key worth having; the scan itself stays free to run.
5. **Engine copy discipline:** `burngate-engine.js` here must be
   re-copied from `build/public/burngate-engine.js` on every engine
   change, and the sha256 in this README updated. A parity check
   (run both against `build/corpus/`) belongs in the publish checklist.

## Still to verify before publishing (NOT_RUN)

- [ ] Run this Action on a real test repo + real PR: changed-files
      scope, PR comment posting, `fail-on-high` exit code.
- [ ] License Worker URL is a placeholder (`https://license.burngate.dev`
      does not exist yet) — fill in after the license Worker deploys.
- [ ] The action repo itself does not exist yet — create a public repo,
      push `action.yml` + `run.mjs` + `burngate-engine.js`, tag `v1`.
- [ ] Re-check the engine-copy sha256 after any engine patch.

## What this draft does NOT do

- No GitHub Marketplace listing (ruled out 2026-11-24: paid Marketplace
  sales must go through GitHub).
- No server-side scan, no code upload, no D1/Turnstile in this path
  (the old pilot Worker is a different thing and must not be deployed
  as the license Worker).
