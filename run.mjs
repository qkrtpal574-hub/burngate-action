// BurnGate Action runner — v1 (2026-12-02, paid v1; base v0.2 2026-11-28, evolution round 5)
// Node 20+, zero dependencies. Loads the vendored browser engine bundle
// (burngate-engine.js, spec 0.2.0, rules 1.3.0 — OG-KEY-03 1.4.0) with a `window` shim —
// the bundle exposes window.BurnGateEngine and has no module system.
// Baseline/diff mode (Pro) integrated from the evolution round 3
// prototype (hidden_files/evolution-r3/); adopted into the origin here.
// Paid v1 (2026-12-02): this folder ships as burngate-action@v1.
//
// What it does, in order:
//   1. Collect files: on pull_request, only files changed in the PR
//      (git diff base...HEAD) — unless a baseline is active, in which
//      case the WHOLE repo is scanned (changed-file-only + baseline
//      misclassifies unscanned debt as "resolved"). Otherwise all
//      tracked source files. Only .ts/.tsx/.js/.jsx/.mts/.mjs, skipping
//      node_modules, .git, dist, build, coverage. Engine caps still
//      apply (100 files, 200KB/file, 10MB total, 8s) and are reported
//      as PARTIAL, never hidden. The runner hands the engine 101 files
//      when a repo has more, so the engine's own cap check fires
//      (v0.1 silently stopped at 100 and reported COMPLETED).
//   2. License resolution (paid v1): repository visibility comes from
//      the event payload (repository.private). PUBLIC repos need no key
//      and no server call — PR comments are free. PRIVATE repos without
//      a key get no comment (one log line). PRIVATE repos with a key
//      POST {key, repo_hash} to the license Worker's /api/verify — only
//      the key and the SHA-256 of "owner/name" leave the runner, never
//      the repo name or any code. Fail-open on any network/worker error
//      ('unknown' = grace pass, comment still posted). The raw key is
//      sent only over HTTPS — a non-https or malformed
//      license-worker-url is refused (key not sent, scan continues;
//      round-4 H-06). The key is never printed to logs.
//   3. Scan locally with scanRepository(), write the ScanReport JSON.
//      With a baseline, the report gains a `baseline` block
//      (new/debt/resolved counts, resolvedSuspended on PARTIAL) and
//      fail-on-high counts only NEW HIGH findings.
//   4. On pull_request, post a warn-only PR comment via the GitHub API
//      (GITHUB_TOKEN) when the license resolution allows it (public /
//      valid / grace). One comment per PR: a hidden marker lets later
//      runs UPDATE the same comment instead of stacking new ones. If
//      posting fails — fork PRs receive a read-only token — the comment
//      body is written to the job summary instead. Comment or license
//      failures never fail the check.
//   5. Exit 0 unless fail-on-high is true and a HIGH finding exists
//      (new HIGH only, when a baseline is active).
//
// The license key is NOT required to scan. This is deliberate: the
// engine is the product, the license gates the counted quota + the PR
// comment, and a missing/invalid key must not block a customer's merge.
//
// Integration decision (this round — see hidden_files/evolution-r3/README.md):
//   (a) When a baseline is present, PR mode scans the WHOLE repo, not just
//       the PR diff. Changed-file-only scanning + baseline misclassifies
//       unscanned debt as "resolved" (demonstrated numerically in the
//       harness: legacy changed-file scan on a 2-finding baseline reports
//       resolved=2 when the PR touched neither file). Correctness beats
//       the saved scan time; the engine caps (100 files / 10MB / 8s) bound
//       the cost, and the timing measurement in the harness quantifies it.
//   (b) When the scan is PARTIAL (truncated), "resolved" is SUSPENDED —
//       the report says resolvedSuspended=true and the comment says so.
//       New-vs-debt classification still applies, but only to files the
//       scan actually saw (stated in the comment).
//   (c) fail-on-high counts ONLY new HIGH findings when a baseline is
//       active. Existing debt never blocks a merge — that is the point
//       of baseline mode. Without a baseline, legacy behavior is unchanged
//       (any HIGH fails when fail-on-high=true).
//   (d) In PR mode the baseline is read from the BASE ref
//       (git show origin/<base>:<path>), never from the PR's own working
//       tree — a PR must not judge itself by a baseline it edited.
//       If the PR edits the baseline file, the comment shows the
//       fingerprint-count delta (+N/−N) as a review cue.
//   (e) No baseline file -> legacy behavior, byte-for-byte the same
//       comment format and gate as v0.1.
//   (f) File-cap tripwire: the runner hands the engine MAX_FILES+1 files
//       when a repo has more, so the engine's own cap check fires and the
//       report says PARTIAL instead of silently scanning only the first
//       100 and reporting COMPLETED (a v0.1 hole, measured in S6).
//
// Local-verification hook: BURNGATE_COMMENT_PREVIEW=1 writes the comment
// body that WOULD be posted to burngate-comment-preview.md next to the
// report (the real GitHub API post still needs a valid license, which
// cannot be stubbed locally — the license URL must be https).

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { createBaseline, diffReport, gateDecision } from "./baseline-lib.mjs";

const ENGINE_PATH = new URL("./burngate-engine.js", import.meta.url);
// 1.4.0 bundle digest (measured 2026-11-29, evolution round 6 —
// sha256 of build/action/burngate-engine.js, the 1.4.0 mirror from
// evolution round 6). The origin previously pinned d0d97f40… (a
// pre-1.2.0 bundle) and refused to run its own bundle; evolution
// round 3 reproduced that failure in its harness (S0). The pinned
// digest MUST be re-measured on every bundle re-copy.
// Round-4 M-04 (partial): this refuses to eval a bundle whose bytes
// differ from the pinned digest. It catches a corrupted or
// partially-copied bundle; it does NOT protect against compromise
// of the action repo itself (an attacker who can edit the bundle can
// edit this constant too) — customers should also pin the action
// reference by full commit SHA (see README "Known limits").
const EXPECTED_ENGINE_SHA256 = "33d52af6c90db46674b09f439085922c007984ebfe493c850dae41d66a48f0b3";

// --- inputs (composite action passes them as env) -------------------------
const LICENSE_KEY = process.env.INPUT_LICENSE_KEY || "";
const LICENSE_WORKER_URL = (process.env.INPUT_LICENSE_WORKER_URL || "").replace(/\/$/, "");
const FAIL_ON_HIGH = (process.env.INPUT_FAIL_ON_HIGH || "false").toLowerCase() === "true";
const PATHS = (process.env.INPUT_PATHS || ".").split(/\s+/).filter(Boolean);
const REPORT_PATH = process.env.INPUT_REPORT_PATH || "burngate-report.json";
const BASELINE_ENABLED = (process.env.INPUT_BASELINE || "false").toLowerCase() === "true";
const BASELINE_PATH = process.env.INPUT_BASELINE_PATH || "burngate-baseline.json";
const COMMENT_PREVIEW = process.env.BURNGATE_COMMENT_PREVIEW === "1";

const REPO = process.env.GITHUB_REPOSITORY || "";
const ORG = REPO.split("/")[0] || "";
const EVENT = process.env.GITHUB_EVENT_NAME || "";

// Paid v1: repository visibility comes from the event payload
// (repository.private) — the documented source of truth for whether a
// PR's repo is public. The payload also carries the PR number.
function loadEventPayload() {
  try {
    const p = process.env.GITHUB_EVENT_PATH;
    if (!p) return null;
    return JSON.parse(fs.readFileSync(p, "utf8"));
  } catch {
    return null;
  }
}
const EVENT_PAYLOAD = loadEventPayload();
const REPO_PRIVATE =
  typeof EVENT_PAYLOAD?.repository?.private === "boolean" ? EVENT_PAYLOAD.repository.private : null;
const PR_NUMBER =
  EVENT_PAYLOAD?.pull_request?.number ??
  (process.env.GITHUB_REF?.match(/^refs\/pull\/(\d+)\//)?.[1]
    ? Number(process.env.GITHUB_REF.match(/^refs\/pull\/(\d+)\//)[1])
    : null);
const COMMENT_MARKER = "<!-- burngate:pr-scan -->";

function repoHash() {
  return createHash("sha256").update(REPO).digest("hex");
}
const SHA = process.env.GITHUB_SHA || "";
const WORKSPACE = process.env.GITHUB_WORKSPACE || process.cwd();

const SCAN_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs"]);
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", "coverage", ".next"]);

function git(args) {
  try {
    return execFileSync("git", args, { cwd: WORKSPACE, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    return "";
  }
}

function baseRef() {
  return process.env.GITHUB_BASE_REF ? `origin/${process.env.GITHUB_BASE_REF}` : "origin/HEAD";
}

// Decision (d): baseline source. PR mode reads the BASE ref's copy only.
// Non-PR mode (baseline generation context) reads the workspace file.
function loadBaseline() {
  if (!BASELINE_ENABLED) return { baseline: null, source: "disabled" };
  if (EVENT === "pull_request") {
    const raw = git(["show", `${baseRef()}:${BASELINE_PATH}`]);
    if (!raw) {
      console.log(`BurnGate: baseline enabled but ${BASELINE_PATH} not found on ${baseRef()} — running in legacy mode (no baseline).`);
      return { baseline: null, source: "missing-on-base" };
    }
    try {
      const parsed = JSON.parse(raw);
      if (parsed.format !== "burngate-baseline") throw new Error(`unexpected format ${parsed.format}`);
      return { baseline: parsed, source: `base-ref:${baseRef()}` };
    } catch (e) {
      console.log(`BurnGate: baseline on ${baseRef()} is unreadable (${e.message}) — running in legacy mode.`);
      return { baseline: null, source: "unreadable-on-base" };
    }
  }
  const abs = path.join(WORKSPACE, BASELINE_PATH);
  if (!fs.existsSync(abs)) return { baseline: null, source: "missing-in-workspace" };
  try {
    const parsed = JSON.parse(fs.readFileSync(abs, "utf8"));
    if (parsed.format !== "burngate-baseline") throw new Error(`unexpected format ${parsed.format}`);
    return { baseline: parsed, source: "workspace" };
  } catch (e) {
    console.log(`BurnGate: workspace baseline unreadable (${e.message}) — running in legacy mode.`);
    return { baseline: null, source: "unreadable-in-workspace" };
  }
}

// Decision (a): with a baseline, PR mode scans the whole repo (git ls-files).
// Without one, legacy behavior: PR diff only.
function collectFiles(baselineActive) {
  let names = [];
  if (baselineActive) {
    names = git(["ls-files"]).split("\n").filter(Boolean);
  } else if (EVENT === "pull_request") {
    const diff = git(["diff", "--name-only", "--diff-filter=ACMR", `${baseRef()}...HEAD`]);
    names = diff ? diff.split("\n").filter(Boolean) : [];
  }
  if (names.length === 0 && EVENT !== "pull_request") {
    names = git(["ls-files"]).split("\n").filter(Boolean);
  }
  // Fallback if git gives nothing (e.g. shallow checkout without base):
  // walk the requested roots instead of silently scanning zero files.
  if (names.length === 0) {
    const walk = (dir) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        if (e.isDirectory()) {
          if (!SKIP_DIRS.has(e.name) && !e.name.startsWith(".")) walk(path.join(dir, e.name));
        } else if (e.isFile()) {
          names.push(path.relative(WORKSPACE, path.join(dir, e.name)));
        }
      }
    };
    for (const root of PATHS) walk(path.join(WORKSPACE, root));
  }
  const files = [];
  let truncatedByRunner = false;
  for (const rel of names) {
    const ext = path.extname(rel).toLowerCase();
    if (!SCAN_EXTS.has(ext)) continue;
    if (rel.split(path.sep).some((seg) => SKIP_DIRS.has(seg))) continue;
    const abs = path.join(WORKSPACE, rel);
    try {
      const stat = fs.statSync(abs);
      if (!stat.isFile() || stat.size > 200_000) continue; // engine cap; oversize files are skipped, not read
      files.push({ path: rel.split(path.sep).join("/"), content: fs.readFileSync(abs, "utf8") });
    } catch {
      // deleted / unreadable file: skip, do not fail the scan
    }
    // Engine cap tripwire (round-3 finding): the engine only reports
    // PARTIAL when it RECEIVES more than MAX_FILES (100). If the runner
    // stops at exactly 100, the engine reports COMPLETED and the 101st+
    // files vanish silently — v0.1 had this hole. So collect one extra
    // file (101) to trip the engine's own cap check, and log it.
    if (files.length >= 101) { truncatedByRunner = true; break; }
  }
  if (truncatedByRunner) {
    console.log("BurnGate: note: more than 100 scannable files — the engine will report PARTIAL (only the first 100 are scanned).");
  }
  return files;
}

async function resolveLicense() {
  // Returns { status: 'public'|'valid'|'invalid'|'unlicensed'|'unknown', plan?, reason? }
  // Paid v1 rules (2026-12-02):
  //   public repo        -> 'public': no key, no server call, comment is free.
  //   private + no key   -> 'unlicensed': no comment, one log line.
  //   private + key      -> POST {key, repo_hash} to /api/verify (default
  //                         host burngate.dev). Only the key and the SHA-256
  //                         of "owner/name" leave the runner.
  //   worker/Creem down  -> 'unknown': grace pass, comment still posted.
  if (REPO_PRIVATE === false) return { status: "public" };
  if (!LICENSE_KEY) return { status: "unlicensed" };
  if (!LICENSE_WORKER_URL) return { status: "unknown", note: "no license-worker-url configured" };
  // Round-4 H-06 (kept): the raw license key is POSTed to this URL, so
  // refuse anything that is not a valid https:// URL — a workflow (or a
  // copied template) pointing this input at a plaintext or malformed
  // endpoint must not receive the key. Refusal is fail-open like every
  // other license failure: the scan still runs and the status is
  // 'unknown'. There is deliberately no host allowlist and no response
  // signature: the input is documented as configurable, and the verify
  // response is advisory (a forged {status:'valid'} buys only a PR
  // comment, never code exec). A non-default host is surfaced in the
  // log instead of blocked.
  let parsed;
  try {
    parsed = new URL(LICENSE_WORKER_URL);
  } catch {
    console.log("BurnGate: warning: license-worker-url is not a valid URL; license key was NOT sent, scan continues without a license check.");
    return { status: "unknown", note: "license-worker-url is not a valid URL; key not sent" };
  }
  if (parsed.protocol !== "https:") {
    console.log(`BurnGate: warning: license-worker-url uses ${parsed.protocol} — the license key was NOT sent (https required), scan continues without a license check.`);
    return { status: "unknown", note: "license-worker-url is not https; key not sent" };
  }
  if (parsed.hostname !== "burngate.dev") {
    console.log(`BurnGate: note: license key will be sent to non-default host ${parsed.hostname} (license-worker-url input).`);
  }
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 5000);
    const res = await fetch(`${LICENSE_WORKER_URL}/api/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key: LICENSE_KEY, repo_hash: repoHash() }),
      signal: ctrl.signal,
    });
    clearTimeout(t);
    const data = await res.json().catch(() => null);
    if (data && data.status === "valid") return { status: "valid", plan: data.plan ?? undefined };
    if (data && data.status === "invalid") return { status: "invalid", reason: data.reason };
    return { status: "unknown", note: `license worker HTTP ${res.status}` };
  } catch (e) {
    return { status: "unknown", note: `license check failed: ${e.message}` };
  }
}

// Round-4 M-05: report-path must stay inside the workspace. Resolve
// it against the workspace and reject anything that escapes (../,
// absolute paths, symlinks are not followed here — plain resolution).
// On rejection, warn and fall back to the default name in the
// workspace root rather than failing the scan.
function resolveReportTarget() {
  const ws = path.resolve(WORKSPACE);
  const resolved = path.resolve(ws, REPORT_PATH);
  if (resolved.startsWith(ws + path.sep)) {
    return { abs: resolved, rel: REPORT_PATH };
  }
  console.log(`BurnGate: warning: report-path "${REPORT_PATH}" escapes the workspace; writing burngate-report.json in the workspace root instead.`);
  return { abs: path.join(ws, "burngate-report.json"), rel: "burngate-report.json" };
}

function appendOutput(name, value) {
  const out = process.env.GITHUB_OUTPUT;
  if (out) fs.appendFileSync(out, `${name}=${value}\n`);
}

// Baseline-file change in this PR (round-6 §5 review cue): compare the
// PR's own baseline fingerprint count against the base baseline's.
function baselineFileDelta(baseBaseline) {
  if (EVENT !== "pull_request" || !baseBaseline) return null;
  const changed = git(["diff", "--name-only", "--diff-filter=ACMR", `${baseRef()}...HEAD`]);
  const names = changed ? changed.split("\n").filter(Boolean) : [];
  if (!names.includes(BASELINE_PATH)) return null;
  try {
    const prBaseline = JSON.parse(fs.readFileSync(path.join(WORKSPACE, BASELINE_PATH), "utf8"));
    const prCount = prBaseline.fingerprints?.length ?? prBaseline.entries?.length ?? null;
    const baseCount = baseBaseline.fingerprints?.length ?? baseBaseline.entries?.length ?? null;
    if (prCount == null || baseCount == null) return { changed: true, delta: null };
    return { changed: true, delta: prCount - baseCount, prCount, baseCount };
  } catch {
    return { changed: true, delta: null };
  }
}

function licenseLine(license) {
  if (license.status === "public") return "License: public repository — PR comments are free.";
  if (license.status === "valid") return `License: valid${license.plan ? ` (${license.plan})` : ""}.`;
  if (license.status === "unknown") return "License: check unavailable — comment posted as a grace pass.";
  return `License: ${license.status}.`;
}

// Paid v1: every comment ends with this scan's limits summary; public
// repos also get the free/Pro line as the very last line.
function limitsBlock(report, license) {
  const lines = [
    ``,
    `---`,
    `Limits of this scan: ${report.scannedFiles} files scanned, ${report.skippedFiles} skipped${report.truncated ? " · coverage truncated (PARTIAL)" : ""}.${report.openUncertainties.length ? ` Known limits: ${report.openUncertainties.join(" ")}` : ""}`,
  ];
  if (license.status === "public") lines.push(`Free on public repos. Private repos: Pro.`);
  return lines;
}

function buildLegacyComment(report, license) {
  const high = report.findings.filter((f) => f.severity === "HIGH").length;
  const lines = [
    `## BurnGate scan — ${report.status} (${report.findings.length} findings, ${high} HIGH)`,
    ``,
    `Engine ${report.engineVersion} · rules OG-COST-01/OG-AUTH-02 v1.3.0, OG-KEY-03 v1.4.0 · ${report.scannedFiles} files scanned, ${report.skippedFiles} skipped${report.truncated ? " · coverage truncated (PARTIAL)" : ""}.`,
    licenseLine(license),
    ``,
  ];
  if (report.findings.length === 0) {
    lines.push(`No findings. This is a warn-only check — it never blocks a merge.`);
  } else {
    for (const f of report.findings.slice(0, 20)) {
      lines.push(`- **${f.ruleId}** (${f.severity}/${f.confidence}) \`${f.filePath}:${f.line}\` — ${f.whyItCostsMoneyOrBreaks}`);
    }
    if (report.findings.length > 20) lines.push(`- …and ${report.findings.length - 20} more (see burngate-report.json).`);
  }
  lines.push(...limitsBlock(report, license));
  return lines.join("\n");
}

// Baseline comment: round-6 renderComment + PARTIAL suspension note +
// baseline-file-change line + license line. New findings up front, debt
// collapsed in <details>, resolved listed.
function buildBaselineComment(report, diff, gate, license, extra) {
  const lines = [];
  lines.push(`## BurnGate scan — ${report.status} (${diff.counts.total} findings: 신규 ${diff.counts.new}건, 기존 부채 ${diff.counts.debt}건)`);
  lines.push(``);
  lines.push(`Engine ${report.engineVersion} · baseline ${diff.baselineCreatedAt ?? "없음"} (commit ${diff.baselineCommitSha ?? "?"}) · ${report.scannedFiles} files scanned${report.truncated ? " · coverage truncated (PARTIAL)" : ""}.`);
  lines.push(licenseLine(license));
  lines.push(``);
  if (extra?.resolvedSuspended) {
    lines.push(`⚠️ 스캔이 잘렸습니다 (PARTIAL). 보지 못한 범위에서는 "해소"를 판단할 수 없어 해소 판정을 보류합니다. 아래 신규/부채 분류도 스캔한 파일 범위에만 해당합니다.`, ``);
  }
  if (extra?.baselineDelta?.changed) {
    const d = extra.baselineDelta.delta;
    lines.push(`이 PR은 베이스라인 파일을 변경합니다${d == null ? "" : ` (${d >= 0 ? "+" : ""}${d}건)`} — 신규 위반을 베이스라인에 넣어 숨기지 않았는지 리뷰에서 확인하세요.`, ``);
  }
  if (diff.counts.new === 0) lines.push(`### 신규 위반 0건`);
  else {
    lines.push(`### 신규 위반 ${diff.counts.new}건 — 이 PR이 새로 만든 것`);
    for (const f of diff.newFindings) lines.push(`- **${f.ruleId}** (${f.severity}/${f.confidence}) \`${f.filePath}:${f.line}\` [${f.fingerprint}] — ${f.whyItCostsMoneyOrBreaks}`);
  }
  lines.push(``);
  lines.push(`<details><summary>기존 부채 ${diff.counts.debt}건 (베이스라인에 이미 있던 것 — 이번 판정에서 제외)</summary>`);
  lines.push(``);
  if (diff.counts.debt === 0) lines.push(`(없음)`);
  for (const f of diff.debtFindings) lines.push(`- ${f.ruleId} \`${f.filePath}:${f.line}\` [${f.fingerprint}]`);
  lines.push(``, `</details>`, ``);
  if (!extra?.resolvedSuspended && diff.counts.resolved > 0) lines.push(`✅ 기존 부채 ${diff.counts.resolved}건이 해소됐습니다 (베이스라인 대비 감소). 베이스라인 갱신을 검토하세요.`, ``);
  if (gate) lines.push(`차단 판정(fail-on-high=${gate.failOnHigh}): 신규 HIGH ${gate.newHigh}건 기준 → ${gate.wouldFail ? "FAIL" : "PASS (기존 부채만으로는 차단하지 않음)"}`, ``);
  lines.push(...limitsBlock(report, license));
  return lines.join("\n");
}

// One BurnGate comment per PR: the hidden marker lets later runs find
// and UPDATE the same comment instead of stacking a new one per push.
async function postOrUpdatePrComment(body) {
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  if (!token || !PR_NUMBER || !REPO) return false;
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: "application/vnd.github+json",
    "Content-Type": "application/json",
  };
  const marked = `${COMMENT_MARKER}\n${body}`;
  try {
    const listRes = await fetch(
      `https://api.github.com/repos/${REPO}/issues/${PR_NUMBER}/comments?per_page=100`,
      { headers }
    );
    if (listRes.ok) {
      const comments = await listRes.json();
      const mine = Array.isArray(comments)
        ? comments.find((c) => typeof c?.body === "string" && c.body.includes(COMMENT_MARKER))
        : null;
      if (mine) {
        const patch = await fetch(`https://api.github.com/repos/${REPO}/issues/comments/${mine.id}`, {
          method: "PATCH",
          headers,
          body: JSON.stringify({ body: marked }),
        });
        return patch.ok;
      }
    }
    const res = await fetch(`https://api.github.com/repos/${REPO}/issues/${PR_NUMBER}/comments`, {
      method: "POST",
      headers,
      body: JSON.stringify({ body: marked }),
    });
    return res.ok;
  } catch {
    return false;
  }
}

// Fork PRs receive a read-only GITHUB_TOKEN, so commenting can fail
// even when everything else worked. The job summary is the fallback
// surface; a comment failure never fails the check.
function writeStepSummary(markdown) {
  const file = process.env.GITHUB_STEP_SUMMARY;
  if (!file) return false;
  try {
    fs.appendFileSync(file, markdown + "\n");
    return true;
  } catch {
    return false;
  }
}

async function main() {
  // Load the engine bundle with a window shim (bundle has no module system).
  globalThis.window = globalThis;
  const bundleBuf = fs.readFileSync(ENGINE_PATH);
  const digest = createHash("sha256").update(bundleBuf).digest("hex");
  if (digest !== EXPECTED_ENGINE_SHA256) {
    console.error("BurnGate: engine bundle integrity check failed (sha256 mismatch) — refusing to run an unverified bundle.");
    process.exitCode = 1;
    return;
  }
  const code = bundleBuf.toString("utf8");
  // eslint-disable-next-line no-eval
  eval(code);
  const engine = globalThis.BurnGateEngine;
  if (!engine || typeof engine.scanRepository !== "function") {
    console.error("BurnGate: engine bundle did not expose BurnGateEngine.scanRepository");
    process.exitCode = 1;
    return;
  }

  const license = await resolveLicense();
  const { baseline, source } = loadBaseline();
  const baselineActive = !!baseline;
  const files = collectFiles(baselineActive);
  const t0 = Date.now();
  const report = engine.scanRepository(files, { target: REPO || "repo", commitSha: SHA || undefined });
  const scanMs = Date.now() - t0;
  report.licenseStatus = license.status; // extra field, outside the 0.2.0 contract — informational only
  if (license.plan) report.licensePlan = license.plan;

  // Baseline diff (decision b: PARTIAL suspends "resolved").
  let diff = null, gate = null, resolvedSuspended = false;
  let baselineDelta = null;
  if (baselineActive) {
    diff = diffReport(report, baseline);
    baselineDelta = baselineFileDelta(baseline);
    if (report.status === "PARTIAL") {
      resolvedSuspended = true;
      diff.resolved = [];
      diff.counts.resolved = 0;
    }
    gate = gateDecision(diff, { failOnHigh: FAIL_ON_HIGH });
    report.baseline = {
      mode: diff.mode,
      counts: diff.counts,
      baselineCommitSha: diff.baselineCommitSha ?? null,
      baselineSource: source,
      resolvedSuspended,
      baselineFileChanged: baselineDelta?.changed ?? false,
      baselineDelta: baselineDelta?.delta ?? null,
    };
  }

  const reportTarget = resolveReportTarget();
  fs.mkdirSync(path.dirname(reportTarget.abs), { recursive: true });
  fs.writeFileSync(reportTarget.abs, JSON.stringify(report, null, 2) + "\n");
  const high = report.findings.filter((f) => f.severity === "HIGH").length;
  const newHigh = baselineActive ? diff.newFindings.filter((f) => f.severity === "HIGH").length : high;
  console.log(`BurnGate: status=${report.status} files=${report.scannedFiles} findings=${report.findings.length} high=${high} license=${license.status} baseline=${baselineActive ? `${source} new=${diff.counts.new} debt=${diff.counts.debt} resolved=${resolvedSuspended ? "SUSPENDED" : diff.counts.resolved}` : "off"} scanMs=${scanMs}`);
  appendOutput("report-path", reportTarget.rel);
  appendOutput("findings-count", String(report.findings.length));
  appendOutput("status", report.status);
  if (baselineActive) {
    appendOutput("new-findings-count", String(diff.counts.new));
    appendOutput("baseline-mode", diff.mode);
  }

  const commentBody = baselineActive
    ? buildBaselineComment(report, diff, gate, license, { resolvedSuspended, baselineDelta })
    : buildLegacyComment(report, license);
  if (COMMENT_PREVIEW) {
    const previewPath = path.join(path.dirname(reportTarget.abs), "burngate-comment-preview.md");
    fs.writeFileSync(previewPath, commentBody + "\n");
    console.log(`BurnGate: comment preview written to ${previewPath} (local hook BURNGATE_COMMENT_PREVIEW=1)`);
  }

  if (EVENT === "pull_request") {
    if (license.status === "public" || license.status === "valid" || license.status === "unknown") {
      // 'unknown' is the grace pass: a BurnGate/Creem outage must not
      // silence the comment (paid v1 design: unavailable -> comment).
      const posted = await postOrUpdatePrComment(commentBody);
      if (posted) {
        console.log("BurnGate: PR comment posted/updated.");
      } else if (writeStepSummary(commentBody)) {
        console.log("BurnGate: PR comment could not be posted (read-only token on a fork PR?); the report was written to the job summary instead.");
      } else {
        console.log("BurnGate: PR comment could not be posted.");
      }
    } else if (license.status === "invalid") {
      console.log(`BurnGate: no PR comment — license invalid${license.reason ? ` (${license.reason})` : ""}. ${license.reason === "limit" ? "One Pro key covers up to 5 private repositories." : "Check the BURNGATE_LICENSE_KEY secret."}`);
    } else {
      console.log("BurnGate: no PR comment — this is a private repository without a license key. PR comments on private repos are Pro: https://burngate.dev/#pricing");
    }
  }

  // Decision (c): with a baseline, fail-on-high counts only NEW high findings.
  const failCount = baselineActive ? newHigh : high;
  if (FAIL_ON_HIGH && failCount > 0) {
    console.log(`BurnGate: failing the check because fail-on-high is true and ${baselineActive ? "new " : ""}HIGH findings exist (${failCount}).`);
    process.exitCode = 1;
  }
}

main().catch((e) => {
  console.error(`BurnGate: runner error: ${e.message}`);
  process.exitCode = 1;
});
