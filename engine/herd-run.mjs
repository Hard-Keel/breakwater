// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Herd protection at work: each reading of the listening watch is held up against the herd list.
// herdSample() is pure: it says what to show (yellow lines and pop-ups) and what this copy could report.
// main.js does the rest: it shows the pop-ups, ends a program only on a stop or the person's "Stop it",
// and keeps what the person answered.
import { createPrivateKey, sign } from "node:crypto";
import { herdHash, decide, herdReport, floodSigns, isPublicIp, reasonWords, sightingsWords, FEED_FORMAT, LANE } from "./herd.mjs";

const USER_FOLDER = /\\(appdata|temp|users\\public|programdata|downloads|desktop)\\/i;
const base = (p) => String(p || "").split(/[\\/]/).pop();

/** This computer's own view of a program: suspicious when it has no valid signature and lives in a user folder, or another check flagged it. */
export function locallySuspicious(info, flaggedPaths = new Set()) {
  if (!info?.path) return false;
  if (flaggedPaths.has(String(info.path).toLowerCase())) return true;
  return USER_FOLDER.test(info.path) && info.signature !== "Valid";
}

const herdFinding = (rule, extra) => ({ area: "pc", primitive: "herd", internetFacing: false, risk: "hardening", severity: "high", waysIn: ["spyware"], ...rule, ...extra });

/**
 * One watch reading against the herd list. Returns { findings, popups, reports, want }.
 * sample: { procs: [{ pid, name, path }], conns: [{ pid, remote, port }], dns: [{ name, data }], syn? }.
 * ctx: { active (Map from activeEntries), watch (Set of "kind|hash" on watch), memory, info(path),
 *   seenPids (Set), seenConns (Set), flaggedPaths (Set of lower-case paths), installedAt, now }.
 */
export function herdSample(sample, ctx) {
  const { active, watch = new Set(), memory, info, seenPids = new Set(), seenConns = new Set(), flaggedPaths = new Set(), installedAt, now = Date.now() } = ctx;
  const findings = [], popups = [], reports = [], want = [];
  const shownLine = new Set();
  const procByPid = new Map((sample.procs || []).map((p) => [p.pid, p]));

  const line = (e, f) => { const k = `${e.kind}|${e.hash}`; if (shownLine.has(k)) return; shownLine.add(k); findings.push(f); };
  const programLine = (e, name, path) => herdFinding({ ruleId: "bw-herd-program", algorithm: "Herd warning", target: name, path,
    title: `Other Breakwater users flagged ${name}`,
    fix: `${sightingsWords(e)}: it ${reasonWords(e.reason)}. If you don't know what it is, uninstall it from Settings > Apps > Installed apps, and run a full scan in Windows Security.` });

  // Programs that are running.
  if (active.size || watch.size) {
    for (const p of sample.procs || []) {
      if (!p?.path) continue;
      const i = info(p.path);
      if (!i?.sha256) { want.push(p.path); continue; }
      const hash = herdHash("program", i.sha256);
      const id = `program|${hash}`;
      const local = locallySuspicious(i, flaggedPaths);
      if (watch.has(id)) { const r = herdReport({ kind: "program", hash, verdict: local ? "flagged" : "clean", band: local ? "high" : "low", installedAt, now }); if (r) reports.push(r); }
      const e = active.get(id);
      if (!e) continue;
      const name = base(p.path);
      const level = decide(e, { memory, moment: !seenPids.has(p.pid), localSuspicious: local, now });
      if (level === "caution") line(e, programLine(e, name, p.path));
      else if (level === "ask" || level === "block") popups.push({ level, entry: e, pid: p.pid, path: p.path, name, why: `${sightingsWords(e)}: it ${reasonWords(e.reason)}.` });
    }
  }

  // Servers this computer is talking to, by name and by address.
  const names = new Map();
  for (const d of sample.dns || []) { const k = String(d.data); if (!names.has(k)) names.set(k, []); names.get(k).push(String(d.name)); }
  for (const c of sample.conns || []) {
    const remote = String(c.remote || "");
    if (!isPublicIp(remote)) continue;
    const proc = procByPid.get(c.pid);
    const pname = proc?.path ? base(proc.path) : proc?.name || "A program";
    for (const kind of ["server-ip", "ddos-ip"]) {
      const e = active.get(`${kind}|${herdHash(kind, remote)}`);
      if (!e || memory?.allowed?.[`${kind}|${e.hash}`]) continue;
      line(e, herdFinding({ ruleId: kind === "ddos-ip" ? "bw-herd-flood-source" : "bw-herd-server", algorithm: "Herd warning", target: `${pname} to ${remote}`, path: proc?.path,
        title: kind === "ddos-ip" ? `This computer is connected to an address other Breakwater users saw flooding connections` : `${pname} is talking to an address other Breakwater users flagged`,
        fix: kind === "ddos-ip" ? "It may be nothing: addresses change hands. If your connection is slow or dropping, restart your router to get a new address, and call your internet provider if it keeps happening."
          : `${sightingsWords(e, "saw it")}: it ${reasonWords(e.reason || "server")}. If you don't know ${pname}, uninstall it, and run a full scan in Windows Security.` }));
    }
    for (const host of names.get(remote) || []) {
      const e = active.get(`server-domain|${herdHash("server-domain", host)}`);
      if (!e) continue;
      const i = proc?.path ? info(proc.path) : null;
      const local = locallySuspicious(i, flaggedPaths);
      const first = !seenConns.has(`${c.pid}|${remote}`);
      const level = decide(e, { memory, moment: first, localSuspicious: local, now });
      if (level === "caution") line(e, herdFinding({ ruleId: "bw-herd-server", algorithm: "Herd warning", target: `${pname} to ${host}`, path: proc?.path,
        title: `${pname} is talking to ${host}, which other Breakwater users flagged`,
        fix: `${sightingsWords(e, "saw it")}: it ${reasonWords(e.reason || "server")}. If you don't know ${pname}, uninstall it, and run a full scan in Windows Security.` }));
      else if ((level === "ask" || level === "block") && proc) popups.push({ level, entry: e, pid: c.pid, path: proc.path, name: pname, server: host, why: `${pname} just reached ${host}. ${sightingsWords(e, "saw it")}: it ${reasonWords(e.reason || "server")}.` });
    }
  }

  // A flood: warn only. The attackers' addresses can be reported as fingerprints; this computer's own never is.
  const flood = floodSigns(sample.syn);
  if (flood) {
    findings.push(herdFinding({ ruleId: "bw-flood", algorithm: "Connection flood", waysIn: ["network"], target: "This computer",
      title: "Something may be flooding this computer's connection",
      fix: `${flood.sources} different places are opening connections to this computer at once. Restart your router: it usually gets a new address, which ends the flood. If it keeps happening, call your internet provider and tell them you're seeing a flood (a denial-of-service attack).` }));
    // Only the list's salted fingerprint of each attacker's address goes in a report, never the address itself.
    for (const ip of flood.attackers) { const r = herdReport({ kind: "ddos-ip", hash: herdHash("ddos-ip", ip), verdict: "flagged", band: "high", installedAt, now }); if (r) reports.push(r); }
  }

  // One pop-up per thing per reading, stops first.
  const seen = new Set();
  const order = popups.sort((a, b) => (a.level === "block" ? 0 : 1) - (b.level === "block" ? 0 : 1)).filter((x) => { const k = `${x.entry.kind}|${x.entry.hash}`; if (seen.has(k)) return false; seen.add(k); return true; });
  return { findings, popups: order, reports, want: [...new Set(want)] };
}

/** Adds reports to the outbox, once per thing per day, keeping the newest 500. Pure. */
export function addToOutbox(outbox, reports) {
  const list = Array.isArray(outbox) ? [...outbox] : [];
  const key = (r) => `${r.kind}|${r.hash || r.ip}|${r.verdict || ""}|${r.day}`;
  const have = new Set(list.map(key));
  for (const r of reports) if (r && !have.has(key(r))) { have.add(key(r)); list.push(r); }
  return list.slice(-500);
}

// ---------- the test list (test copies only) ----------

/** A herd list signed with a key, in the exact shape the real one will have. */
export function signedFeed(entries, key, { now = Date.now(), paused = false, watch = [] } = {}) {
  const body = Buffer.from(JSON.stringify({ format: FEED_FORMAT, lane: LANE, issued: new Date(now).toISOString(), paused, entries, watch }, null, 1));
  const priv = createPrivateKey({ key: Buffer.from(key.ed25519Private, "base64"), format: "der", type: "pkcs8" });
  return { body, sig: { key: key.id, ed25519: sign(null, body, priv).toString("base64"), mldsa65: null } };
}

/** A pretend entry for the test list: big enough numbers to reach the level asked for. */
export function testEntry(kind, value, level, { now = Date.now(), reason = "spyware" } = {}) {
  const n = { caution: [3, 3, 2], ask: [6, 8, 3], block: [20, 25, 5] }[level] || [3, 3, 2];
  const days = kind === "program" ? 120 : kind === "server-domain" ? 12 : 2;
  return { kind, hash: herdHash(kind, value), level, reason, flagged: n[0], met: n[1], networks: n[2], firstSeen: new Date(now).toISOString(), expires: new Date(now + days * 86_400_000).toISOString(), reviewed: false, test: true };
}
