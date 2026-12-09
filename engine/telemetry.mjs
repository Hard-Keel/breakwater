// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Threat data sharing. On unless the person turns it off; the first screen says so, and the settings show
// exactly what goes. Only what's on the allow-list below can ever be sent: which checks fired (counted in
// bands), what kinds and makers of devices are on home networks (banded), the operating system family,
// the app version and the score band. For programs Breakwater flagged, a threat record: the program's
// fingerprint, who signed it, what it calls itself, and the servers it reached (the attacker's addresses,
// never the person's), with the person taken out of its folder path. Never the person's own address, a
// device or network name, their files or their name. Only totals across everyone are ever shared beyond Hard Keel.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { createHash, randomUUID } from "node:crypto";

export const REPORT_URL = "https://breakwater.hardkeel.com/v1/report";

/** Counts go out as bands, so no exact count can single out a home. */
export function band(n) {
  if (!n) return "0";
  if (n === 1) return "1";
  if (n <= 5) return "2-5";
  if (n <= 20) return "6-20";
  if (n <= 100) return "21-100";
  return "100+";
}

/** Settings: { share: true by default, installId, firstRunSeen }. */
export function loadSettings(path) {
  let s = {};
  try { s = JSON.parse(readFileSync(path, "utf8")); } catch {}
  const out = { share: s.share !== false, installId: typeof s.installId === "string" ? s.installId : randomUUID(), firstRunSeen: s.firstRunSeen === true };
  if (out.installId !== s.installId) saveSettings(path, out);
  return out;
}
export function saveSettings(path, s) {
  try { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, JSON.stringify({ share: s.share !== false, installId: s.installId, firstRunSeen: s.firstRunSeen === true }, null, 2)); } catch {}
}

/** The suggested amount on the support link: one of three, fixed per install, so we can learn which works. */
export function priceArm(installId, arms = [10, 20, 30]) {
  const h = createHash("sha256").update(String(installId)).digest();
  return arms[h[0] % arms.length];
}

const RULE_ID = /^(bw|net)-[a-z0-9-]{1,40}$/;
const KIND = /^[A-Za-z0-9 .+-]{1,40}$/;

/**
 * Builds the report from a finished check. Everything is re-derived from the allow-list; nothing is copied through.
 * makers: the set of maker names in the app's own maker list, so a free-text name can never slip out.
 */
export function buildReport(result, { appVersion, os, makers = new Set(), arm, programs = [] } = {}) {
  const rules = {};
  for (const f of result.findings || []) if (RULE_ID.test(f.ruleId)) rules[f.ruleId] = (rules[f.ruleId] || 0) + 1;
  const kinds = {}, makerCounts = {};
  for (const d of Object.values(result.devices || {})) {
    if (d?.kind && KIND.test(d.kind)) kinds[d.kind] = (kinds[d.kind] || 0) + 1;
    if (d?.maker && makers.has(d.maker)) makerCounts[d.maker] = (makerCounts[d.maker] || 0) + 1;
  }
  const banded = (o) => Object.fromEntries(Object.entries(o).sort().map(([k, v]) => [k, band(v)]));
  const s = result.score?.score;
  return {
    v: 1,
    app: /^\d+\.\d+\.\d+$/.test(appVersion || "") ? appVersion : "unknown",
    os: os === "win32" ? "windows" : os === "darwin" ? "mac" : "other",
    rules: banded(rules),
    devices: banded(kinds),
    makers: banded(makerCounts),
    deviceCount: band(Object.keys(result.devices || {}).length),
    scoreBand: Number.isFinite(s) ? `${Math.min(90, Math.floor(s / 10) * 10)}s` : "none",
    arm: [10, 20, 30].includes(arm) ? arm : null,
    // How many of Defender's own protections are off: a count, never which computer.
    defenderOff: result.defender?.state === "defender" ? band(result.defender.rows.filter((r) => r.on === false).length) : null,
    // Flagged programs only, already stripped by threatRecord(); anything that isn't one is dropped.
    programs: programs.filter((p) => p && /^bw-[a-z0-9-]{1,40}$/.test(p.rule) && !/\\users\\(?!public)/i.test(p.path || "")).slice(0, 20),
  };
}

/** Sends the report if sharing is on. Never throws, never retries, never blocks the results. */
export async function sendReport(report, { share, fetchImpl = fetch, url = REPORT_URL, timeoutMs = 8000 } = {}) {
  if (!share) return { sent: false, reason: "sharing is off" };
  try {
    const r = await fetchImpl(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(report), signal: AbortSignal.timeout(timeoutMs) });
    return { sent: r.ok };
  } catch {
    return { sent: false, reason: "couldn't reach Hard Keel" };
  }
}
