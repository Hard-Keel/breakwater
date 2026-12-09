// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Change alerts for the places harmful software hides: what starts with Windows, scheduled tasks,
// trusted certificates, the web proxy, and who answers name lookups. Each check keeps a small
// snapshot; the next one compares. Kept quiet: a change that's almost always harmless is listed in the
// window and never pops up. Pure, fed by the facts pc-windows.mjs reads.
import { resolverKind, normalizeIp } from "./pc-windows.mjs";
import { UNSIGNED, USER_WRITABLE } from "./keystroke.mjs";

const arr = (x) => (Array.isArray(x) ? x : x == null ? [] : [x]);
const base = (p) => String(p || "").split(/[\\/]/).pop();

/** What to remember about this computer for next time. Small, and nothing personal: names and paths of programs only. */
export function snapshot(facts) {
  if (!facts) return null;
  const p = facts.proxy || {};
  const winhttp = /direct access/i.test(p.winhttp || "") ? "" : (String(p.winhttp || "").match(/Proxy Server\(s\)\s*:\s*(\S+)/i) || [])[1] || "";
  return {
    startup: arr(facts.startup).map((s) => ({ key: `${s.source}|${s.name}|${String(s.path || "").toLowerCase()}`, name: s.name, path: s.path || "", signature: s.signature || null })),
    tasks: arr(facts.tasks).map((t) => ({ key: `${t.folder}${t.name}|${String(t.path || "").toLowerCase()}`, name: t.name, path: t.path || "", signature: t.signature || null })),
    roots: arr(facts.roots).map((r) => ({ key: r.thumb || `${r.subject}|${r.issuer}`, subject: r.subject, user: Boolean(r.user) })),
    proxy: { on: Number(p.enabled) === 1 ? String(p.server || "") : "", pac: String(p.pac || ""), winhttp },
    dns: [...new Set(arr(facts.dns).flatMap((d) => arr(d.servers)).map(normalizeIp).filter(Boolean))].sort(),
  };
}

const risky = (x) => UNSIGNED.has(x.signature) || (USER_WRITABLE.test(x.path) && x.signature !== "Valid");
const ALERT = {
  startup: (x) => ({ kind: "drift", name: x.name, light: risky(x) ? "yellow" : null, title: `New program that starts with Windows: ${x.name}`,
    fix: risky(x) ? "It isn't signed by a known maker, or it runs from a folder any program can write to. If you didn't just install something that explains it, open Task Manager > Startup apps, disable it, and run a Microsoft Defender Offline scan." : "If you just installed something, that explains it. If not, you can disable it in Task Manager > Startup apps." }),
  tasks: (x) => ({ kind: "drift", name: x.name, light: risky(x) ? "yellow" : null, title: `New scheduled task: ${x.name}`,
    fix: risky(x) ? `It runs ${base(x.path) || "a program"}, which isn't signed by a known maker. Harmful software uses scheduled tasks to come back after it's removed. If you don't know it, open Task Scheduler, find it, and disable it, then run a Microsoft Defender Offline scan.` : "Programs add these to check for updates. If you just installed something, that explains it." }),
  roots: (x) => ({ kind: "drift", light: "yellow", title: `A new certificate is trusted on this computer: ${x.subject.replace(/^CN=/, "").split(",")[0]}`,
    fix: "A trusted certificate can let a program read your secure web traffic. Work and school computers, antivirus and developer tools add these on purpose. If none of those explain it, search the Start menu for \"Manage user certificates\", find it under Trusted Root Certification Authorities, and delete it." }),
};

/**
 * prev, curr: snapshots. threats: for the list of known DNS resolvers.
 * Returns alerts [{ kind: "drift", light: "yellow" | null, title, fix }]. light null means: show it in
 * the window, don't pop up a notice.
 */
export function driftAlerts(prev, curr, threats) {
  if (!prev || !curr) return [];
  const out = [];
  for (const area of ["startup", "tasks", "roots"]) {
    const had = new Set(arr(prev[area]).map((x) => x.key));
    for (const x of arr(curr[area])) if (!had.has(x.key)) out.push(ALERT[area](x));
  }
  const pp = prev.proxy || {}, cp = curr.proxy || {};
  for (const [k, what] of [["on", "a proxy"], ["pac", "a proxy setup script"], ["winhttp", "a system proxy"]]) {
    if (cp[k] && cp[k] !== pp[k]) out.push({ kind: "drift", light: "yellow", title: `Web traffic now goes through ${what}: ${cp[k]}`,
      fix: "Every page you visit passes through it, so whoever runs it can see and change your traffic. Workplaces and some VPNs set this on purpose. If neither explains it, turn it off: Settings > Network & internet > Proxy, and turn off \"Use a proxy server\" and \"Use setup script\"." });
    else if (!cp[k] && pp[k]) out.push({ kind: "drift", light: null, title: `Web traffic no longer goes through ${what}`, fix: "" });
  }
  const had = new Set(arr(prev.dns));
  for (const ip of arr(curr.dns)) {
    if (had.has(ip)) continue;
    const r = resolverKind(ip, threats?.resolvers || []);
    if (r.kind !== "other") continue; // the router, or a resolver we know: networks change as you move around
    out.push({ kind: "drift", light: "yellow", title: `Name lookups now go to a server Breakwater doesn't know: ${ip}`,
      fix: "Whoever answers name lookups can send you to fake copies of real sites. Harmful software changes this on purpose. If you didn't set it, open Settings > Network & internet, choose your connection, and set DNS server assignment back to Automatic." });
  }
  return out;
}
