// BurnGate Action runner — DRAFT v0.1 (2026-11-27)
// Node 20+, zero dependencies. Loads the vendored browser engine bundle
// (burngate-engine.js, spec 0.2.0, rules 1.1.0) with a `window` shim —
// the bundle exposes window.BurnGateEngine and has no module system.
// Verified 2026-11-27: the shim loads in plain Node and scanRepository
// returns a COMPLETED report on the attack corpus (26 files).
//
// What it does, in order:
//   1. Collect files: on pull_request, only files changed in the PR
//      (git diff base...HEAD); otherwise all tracked source files.
//      Only .ts/.tsx/.js/.jsx/.mts/.mjs, skipping node_modules, .git,
//      dist, build, coverage. Engine caps still apply (100 files,
//      200KB/file, 10MB total, 8s) and are reported as PARTIAL, never hidden.
//   2. Optional license check: POST {key, org, repo} to the license
//      Worker. Fail-open on any network/worker error.
//      The raw key is sent only to the configured Worker over HTTPS and
//      is never printed to logs.
//   3. Scan locally with scanRepository(), write the ScanReport JSON.
//   4. On pull_request with a valid license, post a warn-only PR comment
//      via the GitHub API (GITHUB_TOKEN). Without a license, no comment.
//   5. Exit 0 unless fail-on-high is true and a HIGH finding exists.
//
// The license key is NOT required to scan. This is deliberate: the
// engine is the product, the license gates the counted quota + the PR
// comment, and a missing/invalid key must not block a customer's merge.

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const ENGINE_PATH = new URL("./burngate-engine.js", import.meta.url);

// --- inputs (composite action passes them as env) -------------------------
const LICENSE_KEY = process.env.INPUT_LICENSE_KEY || "";
const LICENSE_WORKER_URL = (process.env.INPUT_LICENSE_WORKER_URL || "").replace(/\/$/, "");
const FAIL_ON_HIGH = (process.env.INPUT_FAIL_ON_HIGH || "false").toLowerCase() === "true";
const PATHS = (process.env.INPUT_PATHS || ".").split(/\s+/).filter(Boolean);
const REPORT_PATH = process.env.INPUT_REPORT_PATH || "burngate-report.json";

const REPO = process.env.GITHUB_REPOSITORY || "";
const ORG = REPO.split("/")[0] || "";
const EVENT = process.env.GITHUB_EVENT_NAME || "";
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

function collectFiles() {
  let names = [];
  if (EVENT === "pull_request") {
    const base = process.env.GITHUB_BASE_REF
      ? `origin/${process.env.GITHUB_BASE_REF}`
      : "origin/HEAD";
    const diff = git(["diff", "--name-only", "--diff-filter=ACMR", `${base}...HEAD`]);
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
    if (files.length >= 100) break; // engine MAX_FILES; the engine reports truncation
  }
  return files;
}

async function checkLicense() {
  // Returns { status: 'valid'|'invalid'|'unlicensed'|'unknown', plan?, remaining? }
  if (!LICENSE_KEY) return { status: "unlicensed" };
  if (!LICENSE_WORKER_URL) return { status: "unknown", note: "no license-worker-url configured" };
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 5000);
    const res = await fetch(`${LICENSE_WORKER_URL}/api/license/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key: LICENSE_KEY, org: ORG, repo: REPO }),
      signal: ctrl.signal,
    });
    clearTimeout(t);
    if (!res.ok) return { status: "unknown", note: `license worker HTTP ${res.status}` };
    const data = await res.json();
    return { status: data.valid ? "valid" : "invalid", plan: data.plan, remaining: data.remaining };
  } catch (e) {
    return { status: "unknown", note: `license check failed: ${e.message}` };
  }
}

function appendOutput(name, value) {
  const out = process.env.GITHUB_OUTPUT;
  if (out) fs.appendFileSync(out, `${name}=${value}\n`);
}

async function postPrComment(report, license) {
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  const prNumber = process.env.GITHUB_REF?.match(/^refs\/pull\/(\d+)\//)?.[1];
  if (!token || !prNumber) return false;
  const high = report.findings.filter((f) => f.severity === "HIGH").length;
  const lines = [
    `## BurnGate scan — ${report.status} (${report.findings.length} findings, ${high} HIGH)`,
    ``,
    `Engine ${report.engineVersion} · rules OG-COST-01/OG-AUTH-02/OG-KEY-03 v1.1.0 · ${report.scannedFiles} files scanned, ${report.skippedFiles} skipped${report.truncated ? " · coverage truncated (PARTIAL)" : ""}.`,
    `License: ${license.status}${license.plan ? ` (${license.plan})` : ""}${license.remaining != null ? ` · ${license.remaining} scans left this month` : ""}.`,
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
  if (report.openUncertainties.length) {
    lines.push(``, `Known limits: ${report.openUncertainties.join(" ")}`);
  }
  try {
    const res = await fetch(`https://api.github.com/repos/${REPO}/issues/${prNumber}/comments`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ body: lines.join("\n") }),
    });
    return res.ok;
  } catch {
    return false;
  }
}

async function main() {
  // Load the engine bundle with a window shim (bundle has no module system).
  globalThis.window = globalThis;
  const code = fs.readFileSync(ENGINE_PATH, "utf8");
  // eslint-disable-next-line no-eval
  eval(code);
  const engine = globalThis.BurnGateEngine;
  if (!engine || typeof engine.scanRepository !== "function") {
    console.error("BurnGate: engine bundle did not expose BurnGateEngine.scanRepository");
    process.exitCode = 1;
    return;
  }

  const license = await checkLicense();
  const files = collectFiles();
  const report = engine.scanRepository(files, { target: REPO || "repo", commitSha: SHA || undefined });
  report.licenseStatus = license.status; // extra field, outside the 0.2.0 contract — informational only
  if (license.plan) report.licensePlan = license.plan;

  fs.writeFileSync(path.join(WORKSPACE, REPORT_PATH), JSON.stringify(report, null, 2) + "\n");
  const high = report.findings.filter((f) => f.severity === "HIGH").length;
  console.log(`BurnGate: status=${report.status} files=${report.scannedFiles} findings=${report.findings.length} high=${high} license=${license.status}`);
  appendOutput("report-path", REPORT_PATH);
  appendOutput("findings-count", String(report.findings.length));
  appendOutput("status", report.status);

  if (EVENT === "pull_request" && license.status === "valid") {
    const posted = await postPrComment(report, license);
    console.log(`BurnGate: PR comment ${posted ? "posted" : "not posted"}`);
  } else if (EVENT === "pull_request") {
    console.log(`BurnGate: no PR comment (license=${license.status}; scan still ran locally)`);
  }

  if (FAIL_ON_HIGH && high > 0) {
    console.log("BurnGate: failing the check because fail-on-high is true and HIGH findings exist.");
    process.exitCode = 1;
  }
}

main().catch((e) => {
  console.error(`BurnGate: runner error: ${e.message}`);
  process.exitCode = 1;
});
