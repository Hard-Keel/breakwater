// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Programs that can read keystrokes and are talking to the internet. A Windows program has to ask Windows
// for the keyboard by name, and those names are listed in the program file itself (its import table), so
// reading the file tells us what it can do. Signed programs are left to their makers and to Defender;
// Breakwater speaks up about unsigned ones that are online. It can't see programs written in scripts or
// ones that load these calls at run time, and the wording never says it can.

/** Windows calls that read or hook the keyboard. GetKeyState is left out: nearly every windowed app uses it. */
export const KEY_APIS = new Set(["SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "RegisterRawInputDevices", "GetRawInputData"]);
/** Libraries a program uses to reach the network. */
export const NET_DLLS = new Set(["ws2_32.dll", "wsock32.dll", "wininet.dll", "winhttp.dll", "urlmon.dll"]);
export const UNSIGNED = new Set(["NotSigned", "NotTrusted", "HashMismatch", "UnknownError"]);
const USER_WRITABLE = /\\appdata\\|\\temp\\|\\users\\public\\|\\programdata\\|\\downloads\\/i;
// Script engines: what they run isn't in their own import table, so they're judged by being online at all.
const SCRIPT_HOSTS = { "mshta.exe": "red", "wscript.exe": "red", "cscript.exe": "red", "autohotkey.exe": "yellow", "autohotkey64.exe": "yellow" };

/**
 * The import table of a Windows program file (PE32 or PE32+): Map of library name (lower case) to the
 * set of function names it imports. Returns null for anything that isn't a readable program file.
 */
export function peImports(buf) {
  try {
    if (!buf || buf.length < 0x40 || buf.readUInt16LE(0) !== 0x5a4d) return null;
    const pe = buf.readUInt32LE(0x3c);
    if (pe + 24 > buf.length || buf.readUInt32LE(pe) !== 0x00004550) return null;
    const sections = buf.readUInt16LE(pe + 6);
    const optSize = buf.readUInt16LE(pe + 20);
    const opt = pe + 24;
    const magic = buf.readUInt16LE(opt);
    const wide = magic === 0x20b;
    if (!wide && magic !== 0x10b) return null;
    const dirs = opt + (wide ? 112 : 96);
    const importRva = buf.readUInt32LE(dirs + 8);
    const table = [];
    for (let i = 0, s = opt + optSize; i < sections && s + 40 <= buf.length; i++, s += 40)
      table.push({ va: buf.readUInt32LE(s + 12), vsize: Math.max(buf.readUInt32LE(s + 8), buf.readUInt32LE(s + 16)), raw: buf.readUInt32LE(s + 20) });
    const off = (rva) => {
      const sec = table.find((t) => rva >= t.va && rva < t.va + t.vsize);
      const o = sec ? rva - sec.va + sec.raw : -1;
      return o >= 0 && o < buf.length ? o : -1;
    };
    const str = (o) => { const end = buf.indexOf(0, o); return end < 0 ? "" : buf.toString("latin1", o, Math.min(end, o + 256)); };
    const out = new Map();
    if (!importRva) return out;
    let d = off(importRva);
    for (let n = 0; d >= 0 && d + 20 <= buf.length && n < 512; n++, d += 20) {
      const lookup = buf.readUInt32LE(d) || buf.readUInt32LE(d + 16);
      const nameRva = buf.readUInt32LE(d + 12);
      if (!lookup && !nameRva) break;
      const dll = str(off(nameRva)).toLowerCase();
      const names = out.get(dll) || new Set();
      let t = off(lookup);
      for (let k = 0; t >= 0 && k < 4096; k++, t += wide ? 8 : 4) {
        if (t + (wide ? 8 : 4) > buf.length) break;
        const lo = buf.readUInt32LE(t), hi = wide ? buf.readUInt32LE(t + 4) : 0;
        if (!lo && !hi) break;
        if (wide ? hi & 0x80000000 : lo & 0x80000000) continue; // imported by number, no name
        const h = off(lo);
        if (h >= 0) names.add(str(h + 2));
      }
      if (dll) out.set(dll, names);
    }
    return out;
  } catch { return null; }
}

/** What a program file says it can do: read the keyboard, reach the network. */
export function capabilities(imports) {
  if (!imports) return { keys: false, net: false, keyCalls: [] };
  const keyCalls = [];
  let net = false;
  for (const [dll, names] of imports) {
    if (NET_DLLS.has(dll)) net = true;
    if (dll === "user32.dll") for (const n of names) if (KEY_APIS.has(n)) keyCalls.push(n);
  }
  return { keys: keyCalls.length > 0, net, keyCalls };
}

const baseName = (p) => String(p || "").split(/[\\/]/).pop();

/**
 * A program or task name as a person should read it. Windows and installers often glue an id onto the end
 * of a scheduled task's or startup entry's name: a run of digits, a {GUID} or an account SID. So
 * "provjobd.exe3007746899" reads "provjobd.exe". The full name stays where it's needed to find the entry.
 */
export function cleanName(name) {
  const n = String(name ?? "").trim();
  const id = String.raw`(?:\{[0-9a-f-]{8,}\}|S-1-[0-9-]{5,})`;
  const glued = n.match(new RegExp(String.raw`^(.+?\.(?:exe|dll|bat|cmd|vbs|js|ps1|scr|com))[ _-]?(?:\d{4,}|${id})$`, "i"));
  if (glued) return glued[1];
  const tail = n.replace(new RegExp(String.raw`[ _-]?${id}$`, "i"), "").replace(/(?<=[a-z])\d{8,}$/i, "").trim();
  return tail || n;
}

const R = {
  keyreader: { ruleId: "bw-watch-keyreader", algorithm: "Listening watch", risk: "exposed", severity: "critical", waysIn: ["spyware"],
    fix: "An unsigned program that can read what you type is sending data over the internet. That is how keyloggers work. If you don't know it, open Task Manager, right-click it, choose End task, then run a full scan: Windows Security > Virus & threat protection > Scan options > Microsoft Defender Offline scan. Afterwards, change your important passwords from another device, starting with your email." },
  script: { ruleId: "bw-watch-script-online", algorithm: "Listening watch", waysIn: ["spyware"],
    fix: "A script is running and talking to the internet. Windows itself rarely does this, and spyware often does. If you didn't start it, open Task Manager, end it, and run a Microsoft Defender Offline scan." },
};
const make = (rule, extra) => ({ area: "pc", primitive: "behavior", internetFacing: false, target: "This computer", ...rule, ...extra });

/**
 * online: [{ pid, name, path }] processes with connections to the internet right now.
 * signatures: { [path]: Authenticode status }. caps: { [path]: capabilities() }.
 */
export function keystrokeFindings(online, { signatures = {}, caps = {} } = {}) {
  const findings = [], seen = new Set();
  for (const p of online) {
    const path = String(p.path || ""), name = baseName(path) || String(p.name || "");
    if (seen.has(path.toLowerCase())) continue;
    seen.add(path.toLowerCase());
    const host = SCRIPT_HOSTS[name.toLowerCase()];
    if (host) {
      findings.push(make(R.script, { target: name, risk: host === "red" ? "exposed" : "hardening", severity: "high", title: `A script engine is talking to the internet: ${name}`, path }));
      continue;
    }
    if (!UNSIGNED.has(signatures[path])) continue;
    if (caps[path]?.keys) findings.push(make(R.keyreader, { target: name, title: `An unsigned program that can read your keystrokes is sending data out: ${name}`, path }));
  }
  return findings;
}

export { USER_WRITABLE, baseName };
