// baseline-lib.mjs — create baseline + diff + render comment. No engine changes.
import { fingerprintOf, normalizePath, normalizeSnippet } from "./fingerprint.mjs";

export const BASELINE_FORMAT = "burngate-baseline";
export const BASELINE_VERSION = "1.0.0";

export function createBaseline(report, { createdAt = new Date().toISOString(), createdFrom = "local-prototype" } = {}) {
  // Group by fingerprint to preserve multiplicity (count) — identical snippet+rule+path duplicates collapse to one entry with count>1.
  const byFp = new Map();
  for (const f of report.findings ?? []) {
    const { fingerprint, snippetHash } = fingerprintOf(f);
    const prev = byFp.get(fingerprint);
    if (prev) { prev.count += 1; prev.lines.push(f.line); }
    else byFp.set(fingerprint, {
      fingerprint, ruleId: f.ruleId, ruleVersion: f.ruleVersion,
      filePath: normalizePath(f.filePath), snippetHash,
      evidenceSnippet: normalizeSnippet(f.evidenceSnippet),
      severity: f.severity, confidence: f.confidence,
      count: 1, lines: [f.line], // lines kept ONLY as human hint at creation time; never used for matching
    });
  }
  const entries = [...byFp.values()].sort((a, b) => a.fingerprint < b.fingerprint ? -1 : 1);
  const byRule = {};
  for (const e of entries) byRule[e.ruleId] = (byRule[e.ruleId] ?? 0) + e.count;
  return {
    format: BASELINE_FORMAT, baselineVersion: BASELINE_VERSION,
    createdAt, createdFrom,
    engineVersion: report.engineVersion, specVersion: report.specVersion,
    target: report.target, commitSha: report.commitSha ?? null,
    summary: { totalFindings: (report.findings ?? []).length, uniqueFingerprints: entries.length, byRule },
    entries,
    fingerprints: entries.map(e => e.fingerprint),
  };
}

export function diffReport(report, baseline) {
  if (!baseline) {
    const all = (report.findings ?? []).map(f => ({ ...f, ...fingerprintOf(f) }));
    return { mode: "NO_BASELINE", newFindings: all, debtFindings: [], resolved: [], counts: { new: all.length, debt: 0, resolved: 0, total: all.length } };
  }
  const baseByFp = new Map(baseline.entries.map(e => [e.fingerprint, e]));
  const currentByFp = new Map();
  for (const f of report.findings ?? []) {
    const fp = fingerprintOf(f).fingerprint;
    if (!currentByFp.has(fp)) currentByFp.set(fp, []);
    currentByFp.get(fp).push({ ...f, ...fingerprintOf(f) });
  }
  const newFindings = [], debtFindings = [];
  for (const [fp, list] of currentByFp) {
    const baseCount = baseByFp.get(fp)?.count ?? 0;
    list.forEach((f, i) => { (i < baseCount ? debtFindings : newFindings).push(f); });
  }
  const resolved = [];
  for (const e of baseline.entries) {
    const curCount = currentByFp.get(e.fingerprint)?.length ?? 0;
    if (curCount < e.count) resolved.push({ ...e, resolvedCount: e.count - curCount });
  }
  return {
    mode: "WITH_BASELINE",
    baselineCreatedAt: baseline.createdAt, baselineCommitSha: baseline.commitSha ?? null,
    currentStatus: report.status, currentCommitSha: report.commitSha ?? null,
    newFindings, debtFindings, resolved,
    counts: { new: newFindings.length, debt: debtFindings.length, resolved: resolved.reduce((a, r) => a + r.resolvedCount, 0), total: (report.findings ?? []).length },
  };
}

// Gate policy proposed for prototype: fail-on-high considers ONLY new HIGH findings when a baseline exists.
export function gateDecision(diff, { failOnHigh = false } = {}) {
  const newHigh = diff.newFindings.filter(f => f.severity === "HIGH").length;
  return { failOnHigh, newHigh, wouldFail: !!(failOnHigh && newHigh > 0) };
}

export function renderComment(report, diff, gate) {
  const lines = [];
  lines.push(`## BurnGate scan — ${report.status} (${diff.counts.total} findings: 신규 ${diff.counts.new}건, 기존 부채 ${diff.counts.debt}건)`);
  lines.push("");
  lines.push(`Engine ${report.engineVersion} · baseline ${diff.mode === "WITH_BASELINE" ? diff.baselineCreatedAt : "없음"} · ${report.scannedFiles} files scanned`);
  lines.push("");
  if (diff.counts.new === 0) lines.push(`### 신규 위반 0건`);
  else {
    lines.push(`### 신규 위반 ${diff.counts.new}건 — 이 PR이 새로 만든 것`);
    for (const f of diff.newFindings) lines.push(`- **${f.ruleId}** (${f.severity}/${f.confidence}) \`${f.filePath}:${f.line}\` [${f.fingerprint}] — ${f.whyItCostsMoneyOrBreaks}`);
  }
  lines.push("");
  lines.push(`<details><summary>기존 부채 ${diff.counts.debt}건 (베이스라인에 이미 있던 것 — 이번 판정에서 제외)</summary>`);
  lines.push("");
  if (diff.counts.debt === 0) lines.push(`(없음)`);
  for (const f of diff.debtFindings) lines.push(`- ${f.ruleId} \`${f.filePath}:${f.line}\` [${f.fingerprint}]`);
  lines.push("", `</details>`, "");
  if (diff.counts.resolved > 0) lines.push(`✅ 기존 부채 ${diff.counts.resolved}건이 해소됐습니다 (베이스라인 대비 감소). 베이스라인 갱신을 검토하세요.`, "");
  if (gate) lines.push(`차단 판정(fail-on-high=${gate.failOnHigh}): 신규 HIGH ${gate.newHigh}건 기준 → ${gate.wouldFail ? "FAIL" : "PASS (기존 부채만으로는 차단하지 않음)"}`, "");
  return lines.join("\n");
}
