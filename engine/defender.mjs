// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The Defender checkup. Breakwater works alongside Microsoft Defender, never against it: Defender judges
// files, Breakwater watches behavior. So the first thing it checks is that Defender itself is fully on.
// Pure: fed by the facts pc-windows.mjs reads. It only reads settings; it never changes them.

/** One row per protection, in the order people see them. */
export const CHECKUP = [
  ["on", "Virus protection is on"],
  ["current", "It's up to date"],
  ["tamper", "Tamper protection"],
  ["ransomware", "Ransomware protection"],
  ["behavior", "Watching how programs behave"],
  ["cloud", "Cloud protection"],
  ["pua", "Blocking unwanted apps"],
];
/** Days without new virus definitions before "up to date" turns off. Defender normally updates daily. */
export const SIG_STALE_DAYS = 4;

const R = {
  ransomware: { ruleId: "bw-def-ransomware", algorithm: "Defender checkup", risk: "check", severity: "low", waysIn: ["spyware"],
    title: "Ransomware protection is off",
    fix: "Controlled folder access stops unknown programs from changing your Documents, Pictures and Desktop, which is what ransomware does. Turn it on in Windows Security > Virus & threat protection > Ransomware protection. If a program you trust is blocked later, allow it on the same page." },
  behavior: { ruleId: "bw-def-behavior", algorithm: "Defender checkup", risk: "hardening", severity: "high", waysIn: ["spyware"],
    title: "Defender isn't watching how programs behave",
    fix: "Behavior monitoring catches harmful programs that no virus list knows yet. Harmful software switches it off on purpose. Turn on Tamper protection and Real-time protection in Windows Security > Virus & threat protection > Manage settings; if it stays off, run a Microsoft Defender Offline scan from Scan options." },
  cloud: { ruleId: "bw-def-cloud", algorithm: "Defender checkup", risk: "hardening", severity: "medium", waysIn: ["spyware"],
    title: "Defender's cloud protection is off",
    fix: "Cloud protection lets Defender check a new file against Microsoft's latest information in seconds. Turn it on in Windows Security > Virus & threat protection > Manage settings > Cloud-delivered protection." },
  pua: { ruleId: "bw-def-pua", algorithm: "Defender checkup", risk: "check", severity: "low", waysIn: ["tracking", "spyware"],
    title: "Defender lets unwanted apps install",
    fix: "These are the toolbars, \"PC cleaners\" and ad software that come bundled with free downloads. Turn on blocking in Windows Security > App & browser control > Reputation-based protection settings > Potentially unwanted app blocking." },
};
const make = (rule) => ({ area: "pc", primitive: "setting", internetFacing: false, target: "This computer", ...rule });

/**
 * facts.defender: { antivirus, realtime, sigAgeDays, tamper, mode, behavior, cfa, pua, cloud }.
 * otherAv: names of other antivirus products that are on.
 * Returns { state: "defender" | "other" | "none" | "unknown", rows: [{ key, label, on, note }], findings }.
 * on is true, false or null (couldn't tell). Rows already covered by the main checks (on, current,
 * tamper) raise no findings here, so nothing is reported twice.
 */
export function defenderCheckup(facts, otherAv = []) {
  const d = facts?.defender;
  if (!d) return { state: otherAv.length ? "other" : "unknown", rows: [], findings: [], other: otherAv[0] || null };
  const active = Boolean(d.antivirus && d.realtime) && !/passive/i.test(d.mode || "");
  if (!active && otherAv.length) return { state: "other", rows: [], findings: [], other: otherAv[0] };
  const bool = (v) => (typeof v === "boolean" ? v : null);
  const num = (v, on) => (Number.isInteger(v) ? on(v) : null);
  const rows = [
    ["on", active],
    ["current", Number.isInteger(d.sigAgeDays) ? d.sigAgeDays <= SIG_STALE_DAYS : null],
    ["tamper", bool(d.tamper)],
    ["ransomware", num(d.cfa, (v) => v === 1)],
    ["behavior", bool(d.behavior)],
    ["cloud", num(d.cloud, (v) => v > 0)],
    ["pua", num(d.pua, (v) => v === 1)],
  ].map(([key, on]) => ({ key, label: CHECKUP.find((c) => c[0] === key)[1], on }));
  rows.find((r) => r.key === "ransomware").note = "Off by default in Windows. Worth turning on.";
  const findings = [];
  if (active) for (const r of rows) if (r.on === false && R[r.key]) findings.push(make(R[r.key]));
  return { state: active ? "defender" : "none", rows, findings, other: null };
}
