// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Looking into a program before saying anything about it. "Unknown program" helps nobody, so when
// Breakwater flags something it first works out what it can from this computer alone: who signed it,
// what it says it is, where it came from, what started it, whether it starts itself, and who it talks to.
// Then it says, in plain words, what the program is and what to do. Pure: the facts come from
// watch-windows.mjs. Nothing here goes online.
import { createHash } from "node:crypto";
import { UNSIGNED, baseName } from "./keystroke.mjs";

/** A program first seen this many days ago or less counts as new. */
export const NEW_DAYS = 9;
const DAY = 86_400_000;

const USER_WRITABLE = /\\appdata\\|\\temp\\|\\users\\public\\|\\programdata\\|\\downloads\\/i;
// Programs that run other things. A program started by one of these was started by a script, not by a person.
const LAUNCHERS = new Set(["wscript.exe", "cscript.exe", "mshta.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "wmiprvse.exe"]);
// Names Windows uses for its own programs. A copy of one living outside the Windows folder is dressing up.
const WINDOWS_NAMES = new Set(["svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "explorer.exe", "dwm.exe", "smss.exe", "taskhostw.exe", "spoolsv.exe", "conhost.exe", "runtimebroker.exe", "searchindexer.exe", "wininit.exe", "ctfmon.exe"]);

// Who runs a server, read from its name. Enough to say "a server rented from Amazon" instead of a number.
export const NETWORKS = [
  [/(^|\.)(amazonaws\.com|cloudfront\.net|aws\.dev|awsglobalaccelerator\.com)$/i, "Amazon Web Services"],
  [/(^|\.)(1e100\.net|googleusercontent\.com|google\.com|googleapis\.com|gstatic\.com|gvt1\.com)$/i, "Google"],
  [/(^|\.)(microsoft\.com|msedge\.net|azure\.com|azureedge\.net|cloudapp\.net|windows\.net|live\.com|office\.com|skype\.com|teams\.microsoft\.com|trafficmanager\.net)$/i, "Microsoft"],
  [/(^|\.)(cloudflare\.com|cloudflare\.net|workers\.dev|pages\.dev)$/i, "Cloudflare"],
  [/(^|\.)(akamaitechnologies\.com|akamaiedge\.net|akamai\.net|edgekey\.net|edgesuite\.net)$/i, "Akamai"],
  [/(^|\.)(fastly\.net|fastlylb\.net)$/i, "Fastly"],
  [/(^|\.)(digitaloceanspaces\.com|digitalocean\.com)$/i, "DigitalOcean"],
  [/(^|\.)(linode\.com|linodeusercontent\.com|akamaiconnected\.net)$/i, "Linode"],
  [/(^|\.)(vultrusercontent\.com|vultr\.com)$/i, "Vultr"],
  [/(^|\.)(your-server\.de|hetzner\.com|hetzner\.cloud)$/i, "Hetzner"],
  [/(^|\.)(ovh\.net|ovh\.com|ovh\.ca|kimsufi\.com)$/i, "OVH"],
  [/(^|\.)(zoom\.us|zoom\.com)$/i, "Zoom"],
  [/(^|\.)(discord\.gg|discord\.com|discord\.media)$/i, "Discord"],
  [/(^|\.)(apple\.com|icloud\.com|aaplimg\.com)$/i, "Apple"],
  [/(^|\.)(facebook\.com|fbcdn\.net|whatsapp\.net)$/i, "Meta"],
  [/(^|\.)(ngrok\.io|ngrok\.app|ngrok-free\.app|trycloudflare\.com|duckdns\.org|no-ip\.com|ddns\.net|hopto\.org)$/i, "a free tunnel service"],
];
// Owners where a hidden program talking to them is worth saying out loud: anyone can point a name there.
const ANYONE_CAN_RENT = new Set(["DigitalOcean", "Linode", "Vultr", "Hetzner", "OVH", "a free tunnel service"]);

/** Who runs the server with this name, or "" when the name doesn't say. */
export function networkOf(host) {
  const h = String(host || "").toLowerCase().replace(/\.$/, "");
  if (!h) return "";
  for (const [re, name] of NETWORKS) if (re.test(h)) return name;
  return "";
}

/** The organization named in a certificate subject ("CN=Zoom Video Communications, Inc., O=..."). */
export function signerName(subject) {
  const m = String(subject || "").match(/(?:^|,\s*)CN="?([^",]+(?:,\s*(?:Inc|LLC|Ltd|GmbH|Corp|Co)\.?)?)"?/i);
  return m ? m[1].trim() : "";
}

/**
 * A path with the person taken out of it, for anything that leaves the computer. The user's own folders
 * become their Windows name (%APPDATA% and the like) and every folder in between is dropped, so a folder
 * called "Smith taxes" can never go anywhere. Program Files and Windows paths are the same on every PC and stay.
 */
export function scrubPath(path) {
  const p = String(path || "").replace(/\//g, "\\");
  const file = baseName(p);
  if (!file) return "";
  const known = [
    [/^[a-z]:\\users\\[^\\]+\\appdata\\local\\temp\\/i, "%TEMP%"],
    [/^[a-z]:\\users\\[^\\]+\\appdata\\local\\/i, "%LOCALAPPDATA%"],
    [/^[a-z]:\\users\\[^\\]+\\appdata\\roaming\\/i, "%APPDATA%"],
    [/^[a-z]:\\users\\public\\/i, "%PUBLIC%"],
    [/^[a-z]:\\users\\[^\\]+\\downloads\\/i, "%DOWNLOADS%"],
    [/^[a-z]:\\users\\[^\\]+\\/i, "%USERPROFILE%"],
    [/^[a-z]:\\programdata\\/i, "%PROGRAMDATA%"],
    [/^[a-z]:\\windows\\temp\\/i, "%WINDIR%\\Temp"],
  ];
  for (const [re, name] of known) if (re.test(p)) return `${name}\\…\\${file}`;
  if (/^[a-z]:\\(program files( \(x86\))?|windows)\\/i.test(p)) return p.replace(/^[a-z]:/i, "%SYSTEMDRIVE%");
  return `…\\${file}`;
}

/** A site name from the "downloaded from" note Windows keeps on files from the internet, without the path. */
export function hostOf(url) {
  try { return new URL(String(url)).hostname.replace(/^www\./, ""); } catch { return ""; }
}

/** The SHA-256 of a program file, as the threat list writes it. */
export const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
const daysAgo = (iso, now) => {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return null;
  return Math.max(0, Math.floor((now - t) / DAY));
};
const whenWords = (d) => (d === 0 ? "today" : d === 1 ? "yesterday" : `${d} days ago`);

/**
 * Everything Breakwater found about one program, turned into plain words.
 * d: { path, sha256, signature, signer, company, product, description, originalName, created,
 *      from: { url, referrer, zone }, parent: { name, path }, startup: { source, name }, servers: [{ ip, port, host }],
 *      caps: { keys, net } }
 * Returns { name, maker, verdict, what, clues, facts: [[label, value]], acts, threat }.
 *   verdict: "bad" (on the threat list), "remote" (a remote-control tool), "suspicious", "unclear", "ok"
 *   what: one or two sentences someone's mother could read. acts: what to do, as action ids the window offers.
 */
export function describeProgram(d = {}, threats = {}, { now = Date.now(), kind = null } = {}) {
  const file = baseName(d.path || "") || d.name || "";
  const lower = file.toLowerCase();
  const signed = d.signature === "Valid";
  const unsigned = UNSIGNED.has(d.signature);
  const by = signerName(d.signer);
  const name = String(d.product || d.description || "").trim() || (d.originalName ? baseName(d.originalName).replace(/\.exe$/i, "") : "") || file.replace(/\.exe$/i, "") || "This program";
  const maker = signed ? by : "";
  const claimed = !signed && d.company ? String(d.company).trim() : "";
  const label = `${name} ${file} ${d.originalName || ""} ${d.company || ""}`;
  const listed = (list) => (list || []).find((t) => (t.sha256 && d.sha256 && t.sha256.toLowerCase() === d.sha256.toLowerCase()) || (t.match || []).some((p) => new RegExp(p, "i").test(label)));

  const age = daysAgo(d.created, now);
  const fromHost = hostOf(d.from?.url) || hostOf(d.from?.referrer);
  const parent = String(d.parent?.name || "").toLowerCase();
  const servers = (d.servers || []).map((s) => ({ ...s, owner: networkOf(s.host) }));
  const owners = [...new Set(servers.map((s) => s.owner).filter(Boolean))];
  const unnamed = servers.filter((s) => !s.host).length;

  // Strongest signs first: the plain account names the first three.
  const clues = [];
  const add = (key, words) => clues.push({ key, words });
  if (WINDOWS_NAMES.has(lower) && !/^[a-z]:\\windows\\/i.test(d.path || "")) add("disguise", `it's named like a part of Windows (${file}) but lives outside the Windows folder`);
  if (d.caps?.keys && d.caps?.net) add("keys", "it can read what you type and can use the internet");
  if (LAUNCHERS.has(parent)) add("script", `it was started by ${d.parent.name}, a program that runs scripts, not by you`);
  if (owners.some((o) => ANYONE_CAN_RENT.has(o))) add("rented", "it talks to a server anyone can rent cheaply, not a well-known company");
  if (unsigned) add("unsigned", "it isn't signed, so nobody vouches for who made it");
  if (d.startup) add("startup", "it starts by itself every time you sign in");
  if (d.originalName && baseName(d.originalName).toLowerCase() !== lower && !signed) add("renamed", `its file was renamed: it was built as ${baseName(d.originalName)}`);
  if (USER_WRITABLE.test(d.path || "")) add("folder", "it runs from a folder any program can write to, not from Program Files");
  if (servers.length && unnamed === servers.length) add("noname", "the servers it talks to have no names");
  if (fromHost) add("download", `it was downloaded from ${fromHost}`);
  if (age !== null && age <= NEW_DAYS) add("new", `it arrived on this computer ${whenWords(age)}`);

  const known = listed(threats.badPrograms);
  const keylogger = listed(threats.keyloggers);
  const remote = listed(threats.remoteTools);
  const weight = clues.filter((c) => c.key !== "new" && c.key !== "download").length + (clues.some((c) => c.key === "disguise") ? 2 : 0);

  let verdict, what;
  if (known || keylogger) {
    const t = known || keylogger;
    verdict = "bad";
    what = `This is ${t.name}, ${t.what || "software sold to secretly watch what someone does on their computer"}. It's on Hard Keel's threat list.`;
  } else if (remote) {
    verdict = "remote";
    what = `This is ${remote.name}, a remote-control tool. It lets someone else see and use this computer. That's fine if you set it up with someone you trust. Scammers who phone pretending to be tech support use it too.`;
  } else if (signed && weight <= 1) {
    verdict = "ok";
    what = `${name} is made by ${by || "a known company"}, and its signature checks out, so it hasn't been tampered with.`;
  } else if (weight >= 2) {
    verdict = "suspicious";
    what = `${name} looks out of place: ${clues.slice(0, 3).map((c) => c.words).join("; ")}.`;
  } else {
    verdict = "unclear";
    what = clues.length ? `${name}: ${clues.map((c) => c.words).join("; ")}. Nothing else about it stands out.` : `${name} doesn't match anything on the threat list, and nothing about it stands out.`;
  }
  if (claimed && verdict !== "bad") what += ` It says it's made by ${claimed}, but without a signature that can't be confirmed.`;

  const facts = [
    ["Program", name],
    ["File", file],
    ["Made by", maker || (claimed ? `${claimed} (unconfirmed)` : "Not stated")],
    ["Signature", signed ? "Valid" : unsigned ? "Not signed" : d.signature === "Unknown" || !d.signature ? "Still checking" : d.signature],
    ["Folder", d.path ? d.path.slice(0, d.path.length - file.length).replace(/\\$/, "") : ""],
    ["On this PC since", age === null ? "" : whenWords(age)],
    ["Came from", fromHost || ""],
    ["Started by", d.parent?.name || ""],
    ["Starts itself", d.startup ? `Yes (${d.startup.source === "task" ? "scheduled task" : "sign-in list"}: ${d.startup.name})` : ""],
    ["Talks to", servers.length ? servers.slice(0, 3).map((s) => s.host || s.ip).join(", ") + (servers.length > 3 ? ` and ${servers.length - 3} more` : "") : ""],
    ["Who runs them", owners.join(", ") || (servers.length ? "Can't tell from the names" : "")],
    ["Fingerprint", d.sha256 ? `${d.sha256.slice(0, 16)}…` : ""],
  ].filter(([, v]) => v);

  const acts = [];
  if (["bad", "suspicious", "remote", "unclear"].includes(verdict) && d.pid) acts.push("end");
  if (kind) acts.push(`privacy-${kind}`);
  if (d.startup && verdict !== "ok") acts.push("startup");
  if (["bad", "suspicious"].includes(verdict)) acts.push("scan");
  if (d.path) acts.push("folder");

  // What to do, using the buttons the window shows beside it.
  const steps = [];
  if (verdict === "bad" || verdict === "suspicious") {
    steps.push(verdict === "bad" ? `End ${name} with the button below.` : `If you didn't install ${name} yourself, end it with the button below.`);
    if (kind) steps.push(`Then open ${kind === "camera" ? "Camera" : "Microphone"} settings and turn off its access, so it can't ${kind === "camera" ? "watch" : "listen"} again.`);
    if (d.startup) steps.push("Open Startup apps and turn it off, or it comes back when you sign in.");
    steps.push("Last, open Virus scan options and run a Microsoft Defender Offline scan. It restarts the computer and takes about 15 minutes.");
    if (verdict === "bad" || clues.some((c) => c.key === "keys")) steps.push("Afterwards, change your email password from another device, then your bank's.");
  } else if (verdict === "remote") {
    steps.push(`If you set up ${name} with someone you trust and still use it, leave it. If not, end it with the button below and uninstall it in Settings > Apps.`);
    steps.push("If a caller or a pop-up asked you to install it, treat it as a scam: end it now.");
  } else if (verdict === "unclear" && kind) {
    steps.push(`If you're using ${name} on purpose, there's nothing to do. If not, close it and turn off its ${kind} access in ${kind === "camera" ? "Camera" : "Microphone"} settings.`);
  } else if (verdict === "unclear") {
    steps.push(`If you know ${name}, there's nothing to do. If you don't, end it with the button below and run a Microsoft Defender Offline scan from Virus scan options.`);
  }
  return { name, maker, verdict, what, todo: steps.join(" "), clues: clues.map((c) => c.words), facts, acts, threat: verdict === "bad" || verdict === "suspicious" };
}

/** Pairs each server address with the name this computer looked up for it, from Windows' own record of recent lookups. */
export function nameServers(servers, dnsCache = []) {
  const byIp = new Map();
  for (const e of dnsCache) if (e?.data && e?.name && !byIp.has(String(e.data).toLowerCase())) byIp.set(String(e.data).toLowerCase(), String(e.name).toLowerCase());
  return servers.map((s) => {
    const [ip, port] = typeof s === "string" ? [s.slice(0, s.lastIndexOf(":")), Number(s.slice(s.lastIndexOf(":") + 1))] : [s.ip, s.port];
    return { ip, port, host: byIp.get(String(ip).toLowerCase()) || "" };
  });
}

/** Where a program starts itself from, if it's in the startup list the last check read. */
export function startupFor(path, startup = []) {
  const p = String(path || "").toLowerCase();
  if (!p) return null;
  const hit = startup.find((s) => String(s.path || "").toLowerCase() === p);
  return hit ? { source: hit.source, name: hit.name } : null;
}

/**
 * The threat record for one flagged program: what leaves the computer, and nothing else. A program's
 * fingerprint, who signed it, what it calls itself, and the servers it reached, which are the attacker's
 * addresses and never the person's. The path has the person taken out of it.
 */
export function threatRecord(d, about, ruleId) {
  if (!about?.threat || !/^bw-[a-z0-9-]{1,40}$/.test(ruleId || "")) return null;
  const clean = (v, n = 80) => String(v || "").replace(/[^\w .,()&+\-'@]/g, "").slice(0, n);
  return {
    rule: ruleId,
    sha256: /^[a-f0-9]{64}$/i.test(d.sha256 || "") ? d.sha256.toLowerCase() : null,
    signature: clean(d.signature, 20) || null,
    signer: clean(signerName(d.signer)) || null,
    product: clean(d.product || d.description) || null,
    company: clean(d.company) || null,
    file: clean(baseName(d.path || ""), 60) || null,
    path: scrubPath(d.path),
    from: hostOf(d.from?.url) || null,
    parent: clean(d.parent?.name, 40) || null,
    startsItself: !!d.startup,
    servers: (d.servers || []).slice(0, 12).map((s) => ({ ip: String(s.ip || ""), port: Number(s.port) || null, host: String(s.host || "").slice(0, 120) || null, owner: networkOf(s.host) || null })),
  };
}

/** A finding's title, with "an unknown program" swapped for what Breakwater found out about it. */
export function retitle(f, about) {
  if (!about || !f?.title) return f?.title;
  const n = about.name, kind = f.kind || "microphone";
  const tag = about.verdict === "bad" ? ", which is on the threat list," : about.verdict === "remote" ? ", a remote-control tool," : about.verdict === "suspicious" ? ", which looks out of place," : "";
  switch (f.ruleId) {
    case "bw-watch-mic-unknown": return `${n}${tag} is using your ${kind} and sending data out`;
    case "bw-watch-mic-app": return `${n}${tag} is using your ${kind} and talking to the internet`;
    case "bw-watch-side-upload": return `While your ${kind} was on, ${n}${tag} was also sending data out`;
    case "bw-watch-mic-history": return `${n}${tag} used your ${kind} recently and nobody vouches for it`;
    case "bw-watch-keyreader": return `${n}${tag} can read what you type and is sending data out`;
    default: return f.title;
  }
}
