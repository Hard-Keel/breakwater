// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Keyloggers and spy programs: known names, and programs that start with Windows from a user folder
// without a valid signature. Pure, fed by the startup list the Windows read collects.
// Breakwater can't see every kind of keylogger, and the wording never says it can.
import { cleanName } from "./keystroke.mjs";

const arr = (x) => (Array.isArray(x) ? x : x == null ? [] : [x]);
const matchAny = (text, patterns) => patterns.some((p) => new RegExp(p, "i").test(String(text || "")));
const baseName = (p) => String(p || "").split(/[\\/]/).pop();

/** Folders anyone logged in can write to: a program starting from here was put there without an installer's rights. */
const USER_WRITABLE = /\\appdata\\|\\temp\\|\\users\\public\\|\\programdata\\|\\downloads\\/i;
const UNSIGNED = new Set(["NotSigned", "NotTrusted", "UnknownError"]);

const R = {
  known: { ruleId: "bw-keylogger-known", algorithm: "Keyloggers and spy programs", risk: "exposed", severity: "critical", waysIn: ["spyware"],
    fix: "Programs like this record what's typed, including passwords, and often take screenshots. If you didn't install it yourself, uninstall it from Settings > Apps > Installed apps, restart, then change your important passwords from a different device, starting with your email. If you think someone in your home put it there to watch you and you feel unsafe, removing it can alert them: talk to a domestic violence hotline first about how to do it safely." },
  tampered: { ruleId: "bw-startup-tampered", algorithm: "Programs that start with Windows", risk: "exposed", severity: "high", waysIn: ["spyware"],
    fix: "This program's file was changed after its maker signed it, which is what happens when malware hides inside a real program. Run a full scan: Windows Security > Virus & threat protection > Scan options > Microsoft Defender Offline scan. Then reinstall the program from its maker's own website." },
  unsigned: { ruleId: "bw-startup-unsigned", algorithm: "Programs that start with Windows", risk: "hardening", severity: "high", waysIn: ["spyware"],
    fix: "It starts every time you sign in, from a folder any program can write to, and nobody vouches for it with a signature. Many are harmless, but keyloggers start the same way. If you don't recognize it, search its name online. To stop it starting, open Task Manager > Startup apps and disable it; if it isn't listed there, open Task Scheduler and disable the task with that name." },
};
const make = (rule, extra) => ({ area: "pc", primitive: "setting", internetFacing: false, target: "This computer", ...rule, ...extra });

/**
 * facts: { startup: [{ source, name, command, path, signature, signer }], apps: [names], processes: [{ name }] }
 * Returns { findings, good, checked, skipped } like the other this-PC checks.
 */
export function spywareFindings(facts, threats) {
  const findings = [], good = [], checked = [], skipped = [];
  if (!facts) return { findings, good, checked, skipped };
  const startup = arr(facts.startup);
  const apps = arr(facts.apps).map(String);
  const procs = arr(facts.processes).map((p) => String(p?.name || ""));
  if (!Array.isArray(facts.startup)) skipped.push({ target: "Programs that start with Windows", reason: "Windows didn't list them" });
  else checked.push("Programs that start with Windows");

  const flagged = new Set();
  for (const k of threats.keyloggers || []) {
    const hit = apps.find((a) => matchAny(a, k.match)) || procs.find((p) => matchAny(p, k.match))
      || startup.find((s) => matchAny(s.name, k.match) || matchAny(baseName(s.path), k.match));
    if (!hit) continue;
    findings.push(make(R.known, { target: k.name, title: `A known keylogger or spy program is on this computer: ${k.name}` }));
    for (const s of startup) if (matchAny(s.name, k.match) || matchAny(baseName(s.path), k.match)) flagged.add(s);
  }

  for (const s of startup) {
    if (flagged.has(s) || !s.signature) continue;
    const label = s.name || baseName(s.path) || "unnamed";
    // The title shows the clean name; when Windows glued an id on, the fix gives the full name to look for.
    const shown = cleanName(label) || label;
    const where = shown !== label && s.source === "task" ? ` In Task Scheduler the task's full name is ${label}.` : "";
    if (s.signature === "HashMismatch") findings.push(make(R.tampered, { target: label, title: `A program that starts with Windows has been altered: ${shown}`, path: s.path || undefined, ...(where ? { fix: R.tampered.fix + where } : {}) }));
    else if (UNSIGNED.has(s.signature) && USER_WRITABLE.test(s.path || ""))
      findings.push(make(R.unsigned, { target: label, title: `An unsigned program in a user folder starts with Windows: ${shown}`, path: s.path || undefined, ...(where ? { fix: R.unsigned.fix + where } : {}) }));
  }

  if (checked.length && !findings.length)
    good.push("No known keylogger or spy program was found, and every program that starts with Windows from a user folder is signed. Breakwater can't see every kind of keylogger, so keep virus protection on.");
  return { findings, good, checked, skipped };
}
