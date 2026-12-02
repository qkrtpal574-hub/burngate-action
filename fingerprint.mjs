// fingerprint.mjs — Round 6 baseline prototype. Engine unchanged.
// Fingerprint definition (v1):
//   fingerprint = "bgfp1:" + sha256hex( ruleId + "\n" + normalizedPath + "\n" + normalizedSnippet )[0:16]
//   normalizedPath    = filePath with backslashes -> "/", no leading "./"
//   normalizedSnippet = evidenceSnippet trimmed, internal whitespace runs collapsed to one space
// Line and column are deliberately EXCLUDED (see round6-baseline-diff.md for rationale + limits).
// Snippet is the engine's already-secret-masked evidenceSnippet (max 1 line, truncated to 200 chars by engine).
import { createHash } from "node:crypto";

export function normalizePath(p) {
  return String(p).replace(/\\/g, "/").replace(/^\.\//, "");
}
export function normalizeSnippet(s) {
  return String(s ?? "").trim().replace(/\s+/g, " ");
}
export function snippetHash(snippet) {
  return createHash("sha256").update(normalizeSnippet(snippet), "utf8").digest("hex");
}
export function fingerprintOf(finding) {
  const payload = `${finding.ruleId}\n${normalizePath(finding.filePath)}\n${normalizeSnippet(finding.evidenceSnippet)}`;
  const digest = createHash("sha256").update(payload, "utf8").digest("hex");
  return { fingerprint: `bgfp1:${digest.slice(0, 16)}`, snippetHash: `sha256:${snippetHash(finding.evidenceSnippet)}` };
}
export function fingerprintFinding(finding) {
  const { fingerprint, snippetHash: sh } = fingerprintOf(finding);
  return { ...finding, fingerprint, snippetHash: sh };
}
