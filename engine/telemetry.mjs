// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Threat data sharing. On unless the person turns it off; the first screen says so, and the settings show
// exactly what goes. After each check, at most 3 times a UTC day, one report goes to Hard Keel's herd server
// as { lane: "breakwater-check", token, report } and nothing else. The token is a day token made on this
// computer from the install id (HMAC-SHA256 over "hk-check|<UTC day>"); the install id itself never leaves.
// The report is rebuilt from an allow-list: which checks fired (counted in bands), what kinds and makers of
// devices are on home networks (banded), the operating system family, the app version, the score band and
// how many Defender protections are off. For programs Breakwater flagged, a threat record: the program's
// fingerprint, who signed it, what it calls itself, its file name, what started it, whether it starts itself,
// and the public servers it reached (the attacker's addresses, never the person's). Never a folder path,
// a download site, the person's own address, a device or network name, their files or their name. Only
// totals across everyone are ever shared beyond Hard Keel.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { createHash, createHmac, randomUUID } from "node:crypto";
import { isPublicIp } from "./herd.mjs";

export const REPORT_URL = "https://herd.hardkeel.com/v1/report";
export const REPORT_LANE = "breakwater-check";
export const REPORTS_PER_DAY = 3; // the server keeps at most 3 batches per token a day
export const REPORT_KEYS = ["v", "app", "os", "rules", "devices", "makers", "deviceCount", "scoreBand", "defenderOff", "programs"];
export const PROGRAM_KEYS = ["rule", "sha256", "signature", "signer", "product", "company", "file", "parent", "startsItself", "servers"];
const MAX_PROGRAMS = 20, MAX_SERVERS = 12;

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

const str = (v, n) => (typeof v === "string" && v ? v.slice(0, n) : null);

/**
 * One flagged program as it may leave the computer: exactly PROGRAM_KEYS, nothing copied through.
 * No folder path, no download site. Servers only where the address is on the public internet.
 * Returns null for anything that isn't a threat record with a real fingerprint.
 */
export function shareProgram(p) {
  if (!p || typeof p !== "object" || !/^bw-[a-z0-9-]{1,40}$/.test(p.rule || "")) return null;
  if (!/^[a-f0-9]{64}$/i.test(p.sha256 || "")) return null;
  return {
    rule: p.rule,
    sha256: p.sha256.toLowerCase(),
    signature: str(p.signature, 20),
    signer: str(p.signer, 80),
    product: str(p.product, 80),
    company: str(p.company, 80),
    file: str(p.file, 60),
    parent: str(p.parent, 40),
    startsItself: p.startsItself === true,
    servers: (Array.isArray(p.servers) ? p.servers : []).filter((x) => x && isPublicIp(x.ip)).slice(0, MAX_SERVERS)
      .map((x) => ({ ip: String(x.ip), port: Number.isInteger(Number(x.port)) && Number(x.port) > 0 && Number(x.port) < 65536 ? Number(x.port) : null, host: str(x.host, 120), owner: str(x.owner, 80) })),
  };
}

/**
 * Builds the report from a finished check. Everything is re-derived from the allow-list; nothing is copied through.
 * makers: the set of maker names in the app's own maker list, so a free-text name can never slip out.
 */
export function buildReport(result, { appVersion, os, makers = new Set(), programs = [] } = {}) {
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
    // How many of Defender's own protections are off: a count, never which computer.
    defenderOff: result.defender?.state === "defender" ? band(result.defender.rows.filter((r) => r.on === false).length) : null,
    // Flagged programs only, rebuilt field by field; anything that isn't one is dropped.
    programs: (Array.isArray(programs) ? programs : []).map(shareProgram).filter(Boolean).slice(0, MAX_PROGRAMS),
  };
}

const utcDay = (t) => new Date(t).toISOString().slice(0, 10);

/** Today's token for this install: HMAC-SHA256(install id, "hk-check|YYYY-MM-DD"), first 16 bytes as hex. */
export function checkToken(installId, now = Date.now()) {
  return createHmac("sha256", Buffer.from(String(installId), "utf8")).update(`hk-check|${utcDay(now)}`).digest().subarray(0, 16).toString("hex");
}

/** The exact body the server takes: three keys, the report trimmed to REPORT_KEYS. */
export function reportBody(report, installId, now = Date.now()) {
  const r = report && typeof report === "object" ? report : {};
  const clean = Object.fromEntries(REPORT_KEYS.map((k) => [k, k === "programs" ? (Array.isArray(r.programs) ? r.programs : []).map(shareProgram).filter(Boolean).slice(0, MAX_PROGRAMS) : r[k] ?? null]));
  clean.v = 1;
  return { lane: REPORT_LANE, token: checkToken(installId, now), report: clean };
}

/** The day's send counter, kept next to the sharing settings: { day, sends }. */
export function loadSendCount(path, now = Date.now()) {
  let c = {};
  try { c = JSON.parse(readFileSync(path, "utf8")); } catch {}
  const day = utcDay(now);
  return { day, sends: c && c.day === day && Number.isInteger(c.sends) && c.sends > 0 ? c.sends : 0 };
}
function saveSendCount(path, c) {
  try { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, JSON.stringify(c)); } catch {}
}

/**
 * Sends the report if sharing is on, at most REPORTS_PER_DAY a UTC day (counted per try, so a failure never
 * turns into a loop). Never throws, never retries, never blocks the results.
 * countPath: where the day's counter lives; without one, nothing is sent.
 */
export async function sendReport(report, { share, installId, countPath, fetchImpl = fetch, url = REPORT_URL, timeoutMs = 8000, now = Date.now() } = {}) {
  if (!share) return { sent: false, reason: "sharing is off" };
  if (typeof installId !== "string" || !installId || !countPath) return { sent: false, reason: "no install id" };
  try {
    const c = loadSendCount(countPath, now);
    if (c.sends >= REPORTS_PER_DAY) return { sent: false, reason: "today's reports are sent" };
    saveSendCount(countPath, { day: c.day, sends: c.sends + 1 });
    const body = JSON.stringify(reportBody(report, installId, now));
    const r = await fetchImpl(url, { method: "POST", headers: { "content-type": "application/json" }, body, signal: AbortSignal.timeout(timeoutMs) });
    return { sent: !!r && r.status >= 200 && r.status < 300 };
  } catch {
    return { sent: false, reason: "couldn't reach Hard Keel" };
  }
}
