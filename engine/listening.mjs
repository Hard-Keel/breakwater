// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The listening watch: which apps have the microphone or camera on, and who they're talking to while
// they do. Windows records when each app uses the mic or camera, and separately which program has which
// internet connection; Breakwater puts the two together. Pure, fed by the samples watch-windows.mjs takes.
// The log of who listened stays on this computer.
import { USER_WRITABLE, UNSIGNED, baseName } from "./keystroke.mjs";

export const KINDS = { microphone: "microphone", webcam: "camera" };
const DAY = 86_400_000;

/** True for an address on the internet (not this computer, the home network, or link-local/multicast). */
export function isPublic(ip) {
  const a = String(ip || "").toLowerCase().replace(/^::ffff:/, "");
  if (!a || a === "::" || a === "::1" || a === "0.0.0.0") return false;
  if (a.includes(":")) return !/^(fe8|fe9|fea|feb|fc|fd|ff)/.test(a);
  const p = a.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [x, y] = p;
  return !(x === 10 || x === 127 || x === 0 || x >= 224 || (x === 172 && y >= 16 && y <= 31) || (x === 192 && y === 168) || (x === 169 && y === 254) || (x === 100 && y >= 64 && y <= 127));
}

/** One consent-store entry, with the non-packaged app's path turned back from C:#Program Files#... into a path. */
export function consentApp(e) {
  const packaged = !e.nonPackaged;
  const path = packaged ? "" : String(e.app || "").replace(/#/g, "\\");
  const start = Date.parse(e.start), stop = Date.parse(e.stop);
  return {
    kind: KINDS[e.kind] || e.kind, packaged, id: String(e.app || ""), path,
    label: packaged ? String(e.app || "").split("_")[0].split(".").pop() : baseName(path),
    live: Number.isFinite(start) && !Number.isFinite(stop),
    lastUsed: Number.isFinite(stop) ? new Date(stop).toISOString() : Number.isFinite(start) ? new Date(start).toISOString() : null,
  };
}

/** The running processes that belong to a consent-store app. */
export function processesFor(app, procs) {
  if (!app.packaged) return procs.filter((p) => String(p.path || "").toLowerCase() === app.path.toLowerCase());
  const [name, publisher] = [app.id.split("_")[0].toLowerCase(), app.id.split("_").pop().toLowerCase()];
  return procs.filter((p) => {
    const m = String(p.path || "").toLowerCase().match(/\\windowsapps\\([^\\]+)\\/);
    return m && m[1].startsWith(`${name}_`) && m[1].endsWith(`__${publisher}`);
  });
}

/** Is this one of the apps people expect to use the mic or camera online (calls, meetings, browsers, streaming)? */
export function expectedApp(app, threats) {
  const label = `${app.label} ${baseName(app.path)} ${app.id}`;
  return (threats.listeningApps || []).some((k) => k.match.some((p) => new RegExp(p, "i").test(label)));
}

const R = {
  unknownLive: { ruleId: "bw-watch-mic-unknown", algorithm: "Listening watch", risk: "exposed", severity: "critical", waysIn: ["spyware"],
    fix: "A program nobody vouches for is using your {kind} and sending data over the internet. If you didn't start it, open Task Manager, right-click it, choose End task, then run a Microsoft Defender Offline scan: Windows Security > Virus & threat protection > Scan options. To stop any app using the {kind}, open Settings > Privacy & security > {Kind}." },
  signedLive: { ruleId: "bw-watch-mic-app", algorithm: "Listening watch", risk: "hardening", severity: "high", waysIn: ["spyware"],
    fix: "This isn't a calling or meeting app Breakwater knows. If you're using it on purpose, there's nothing to do. If not, close it, and turn off its {kind} access in Settings > Privacy & security > {Kind}." },
  sideChannel: { ruleId: "bw-watch-side-upload", algorithm: "Listening watch", risk: "hardening", severity: "high", waysIn: ["spyware"],
    fix: "While your {kind} was on, another program that nobody vouches for was also sending data out. Spyware sometimes passes what it hears to a helper like this. If you don't know the program, end it in Task Manager and run a Microsoft Defender Offline scan." },
  pastUnknown: { ruleId: "bw-watch-mic-history", algorithm: "Listening watch", risk: "hardening", severity: "high", waysIn: ["spyware"],
    fix: "Windows records every app that uses the {kind}. This one isn't signed and runs from a folder any program can write to. If you don't know it, turn off its access in Settings > Privacy & security > {Kind} and run a Microsoft Defender Offline scan." },
};
const fill = (rule, kind) => ({ ...rule, fix: rule.fix.replaceAll("{kind}", kind).replaceAll("{Kind}", kind[0].toUpperCase() + kind.slice(1)) });
const make = (rule, kind, extra) => ({ area: "pc", primitive: "behavior", internetFacing: false, target: "This computer", ...fill(rule, kind), ...extra });

/**
 * sample: { at, consent: [{ kind, app, nonPackaged, start, stop }], conns: [{ pid, remote, port }], procs: [{ pid, name, path }] }
 * Returns { live: [{ kind, label, path, expected, servers }], online: [processes with internet connections], findings }.
 */
export function watchSample(sample, { threats, signatures = {}, now = Date.parse(sample?.at) || Date.now() } = {}) {
  const procs = sample?.procs || [];
  const byPid = new Map(procs.map((p) => [p.pid, p]));
  const serversOf = new Map();
  for (const c of sample?.conns || []) if (isPublic(c.remote)) {
    const s = serversOf.get(c.pid) || new Set();
    s.add(`${c.remote}:${c.port}`);
    serversOf.set(c.pid, s);
  }
  const online = [...serversOf.keys()].map((pid) => byPid.get(pid)).filter(Boolean);
  const apps = (sample?.consent || []).map(consentApp);
  const live = [], findings = [];
  const liveKinds = new Set(), livePids = new Set();

  for (const app of apps.filter((a) => a.live)) {
    const ps = processesFor(app, procs);
    ps.forEach((p) => livePids.add(p.pid));
    const servers = [...new Set(ps.flatMap((p) => [...(serversOf.get(p.pid) || [])]))];
    const expected = expectedApp(app, threats);
    live.push({ kind: app.kind, label: app.label, path: app.path, expected, servers });
    liveKinds.add(app.kind);
    if (!servers.length || expected) continue;
    const sig = app.packaged ? "Valid" : signatures[app.path];
    if (UNSIGNED.has(sig)) findings.push(make(R.unknownLive, app.kind, { target: app.label, title: `An unknown program is using your ${app.kind} and sending data out: ${app.label}`, path: app.path, kind: app.kind }));
    else if (sig === "Valid" || app.packaged) findings.push(make(R.signedLive, app.kind, { target: app.label, title: `${app.label} is using your ${app.kind} and talking to ${servers.length} ${servers.length === 1 ? "server" : "servers"}`, path: app.path || undefined, kind: app.kind }));
  }

  if (liveKinds.size) {
    const kind = liveKinds.has("microphone") ? "microphone" : "camera";
    for (const p of online) {
      if (livePids.has(p.pid) || !USER_WRITABLE.test(p.path || "") || !UNSIGNED.has(signatures[p.path])) continue;
      const label = baseName(p.path) || p.name;
      findings.push(make(R.sideChannel, kind, { target: label, title: `While your ${kind} was on, an unsigned program was also sending data out: ${label}`, path: p.path, kind }));
    }
  }

  for (const app of apps) {
    if (app.live || app.packaged || !app.lastUsed || now - Date.parse(app.lastUsed) > 30 * DAY) continue;
    if (expectedApp(app, threats) || !USER_WRITABLE.test(app.path) || !UNSIGNED.has(signatures[app.path])) continue;
    findings.push(make(R.pastUnknown, app.kind, { target: app.label, title: `An unsigned program used your ${app.kind} recently: ${app.label}`, path: app.path, kind: app.kind }));
  }
  const serversByPath = {};
  for (const p of online) if (p.path) serversByPath[p.path.toLowerCase()] = [...new Set([...(serversByPath[p.path.toLowerCase()] || []), ...serversOf.get(p.pid)])];
  return { live, online, findings, serversByPath };
}

/**
 * The local log of who listened: one entry per app per session, with the servers it talked to.
 * open: sessions still going (keyed by kind|label). Returns { open, closed } where closed are newly ended.
 */
export function updateSessions(open = {}, result, at) {
  const next = {}, closed = [];
  for (const l of result.live) {
    const key = `${l.kind}|${l.label}`;
    const s = open[key] || { kind: l.kind, label: l.label, start: at, servers: [] };
    next[key] = { ...s, last: at, servers: [...new Set([...s.servers, ...l.servers])].slice(0, 50) };
  }
  for (const [key, s] of Object.entries(open)) if (!next[key]) closed.push({ ...s, end: at });
  return { open: next, closed };
}
