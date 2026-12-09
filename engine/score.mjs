// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The home score and the order of the fix list.

const COST = {
  exposed: { critical: 25, high: 15, medium: 8, low: 4 },
  hardening: { critical: 9, high: 6, medium: 4, low: 2 },
  check: { critical: 0, high: 0, medium: 0, low: 0 },
};
const RISK_ORDER = { exposed: 0, hardening: 1, check: 2 };
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

/** Map whatever risk names a shared rule uses onto Breakwater's three tiers: fix now, worth doing, good to know. */
export function tierOf(f) {
  if (f.risk === "exposed" || f.risk === "critical") return "exposed";
  if (f.risk === "check" || f.risk === "info" || f.risk === "look") return "check";
  return "hardening";
}

/** Fix list order: fix-now first, then by how bad, then by what it is. */
export function orderFindings(findings) {
  return [...findings].sort((a, b) =>
    RISK_ORDER[tierOf(a)] - RISK_ORDER[tierOf(b)] ||
    (SEV_ORDER[a.severity] ?? 3) - (SEV_ORDER[b.severity] ?? 3) ||
    String(a.title).localeCompare(String(b.title)));
}

/**
 * { score 0-100, grade A-F, cap: grade it was held to or null, counts: { now, soon, fyi } }.
 * Any high or critical fix-now item holds the grade at C, however few other problems there are.
 */
export function homeScore(findings) {
  let score = 100;
  const counts = { now: 0, soon: 0, fyi: 0 };
  let serious = false;
  for (const f of findings) {
    const t = tierOf(f);
    score -= COST[t][f.severity] ?? COST[t].medium;
    if (t === "exposed") { counts.now++; if (f.severity === "high" || f.severity === "critical") serious = true; }
    else if (t === "hardening") counts.soon++;
    else counts.fyi++;
  }
  score = Math.max(0, Math.round(score));
  let grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 60 ? "D" : "F";
  let cap = null;
  if (serious && (grade === "A" || grade === "B")) { grade = "C"; cap = "C"; }
  return { score, grade, cap, counts };
}

/** How many open findings fall under each way in, for the "ways in" summary. */
export function waysInSummary(findings, waysIn) {
  const out = Object.fromEntries(Object.keys(waysIn || {}).map((k) => [k, 0]));
  for (const f of findings) if (tierOf(f) !== "check") for (const w of f.waysIn || []) if (w in out) out[w]++;
  return out;
}
