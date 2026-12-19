// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Herd protection, the Breakwater side. When many Breakwater users meet the same harmful program or
// server and their own copies flag it, Hard Keel publishes it in a signed list, and every copy hears about
// it. This file reads that list, checks both signatures, drops what has expired, and decides, for one
// thing on this computer, what the person sees: nothing, a quiet yellow line, a question at the moment
// of risk, or a stop with "Let me through".
//
// Rules this file keeps (from the herd design, Dec 7 2026):
// - The list is compared here. Nothing about what's on this computer is sent to ask about it.
// - A person's own "Allow" always wins, forever, on this computer.
// - At most 3 questions a day, and one per thing ever. Past that it's a yellow line.
// - A stop needs this computer's own check to agree; otherwise it's a question.
// - Addresses alone never go past a yellow line. Flood sources fade within 6 hours.
// - The list's "paused" switch turns everything off at once.
import { createHash, createPublicKey, verify, generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

export const FEED_FORMAT = "hk-herd-1";
export const LANE = "breakwater";
export const LEVELS = ["watch", "caution", "ask", "block"];
const RANK = Object.fromEntries(LEVELS.map((l, i) => [l, i]));
export const ASKS_PER_DAY = 3;
const HOUR = 3_600_000;
// Kinds of entry this side understands. Addresses alone top out at a yellow line.
export const KINDS = new Set(["program", "server-domain", "server-ip", "ddos-ip"]);
const ADDRESS_KINDS = new Set(["server-ip", "ddos-ip"]);
// Half-lives by kind, from the design. The server fades weights; entries carry their own expiry too.
export const HALF_LIFE_HOURS = { program: 720, "server-domain": 72, "server-ip": 12, "ddos-ip": 1 };
const DDOS_MAX_MS = 6 * HOUR;
// Hashes are salted so a list lifted from one product can't be matched against another's.
// The salt's odd middle part is a Hard Keel marker; its pinned value is tested.
const SALT = "hk-herd-v1|0x2f3b|";

/** The fingerprint a list entry carries for one thing: 32 hex characters. */
export function herdHash(kind, value) {
  let v = String(value ?? "").trim().toLowerCase();
  if (kind === "server-domain") v = v.replace(/\.$/, "");
  if (ADDRESS_KINDS.has(kind) && v.startsWith("::ffff:")) v = v.slice(7);
  return createHash("sha256").update(`${SALT}${kind}|${v}`).digest("hex").slice(0, 32);
}

/** The "sure share": the lower end (95%) of the share of people who met a thing and flagged it. */
export function sureShare(flagged, met, z = 1.96) {
  const n = Number(met), k = Number(flagged);
  if (!(n > 0) || !(k >= 0)) return 0;
  const p = Math.min(1, k / n), z2 = z * z;
  const lo = (p + z2 / (2 * n) - z * Math.sqrt((p * (1 - p) + z2 / (4 * n)) / n)) / (1 + z2 / n);
  return Math.max(0, lo);
}

/** How many separate flaggers a level needs while the product is small: 3, plus 1 per tenfold growth past 1,000. */
export function herdFloor(dailyInstalls) {
  const n = Number(dailyInstalls) || 0;
  return n <= 1000 ? 3 : 3 + Math.floor(Math.log10(n / 1000) + 1e-9);
}

/**
 * The level the herd's numbers support, as the server works it out. Kept here so the client and the
 * design agree, and so the tests can check the design's own examples.
 */
export function levelFor({ flagged, met, flaggers = flagged, networks, F = 3 }) {
  const s = sureShare(flagged, met);
  if (s >= 0.6 && flaggers >= 4 * F && networks >= 2 * F - 1) return "block";
  if (s >= 0.35 && flaggers >= 2 * F && networks >= F) return "ask";
  if (s >= 0.15 && flaggers >= F && networks >= F - 1) return "caution";
  return "watch";
}

// ---------- reading the list ----------

const der = (b64) => createPublicKey({ key: Buffer.from(b64, "base64"), format: "der", type: "spki" });

/** Can this runtime check the post-quantum (ML-DSA) signature itself? Node 24 and later can. */
let pq = null;
export function pqSupported() {
  if (pq === null) { try { generateKeyPairSync("ml-dsa-65"); pq = true; } catch { pq = false; } }
  return pq;
}

/**
 * Checks a list against the keys this copy trusts. body is the list's exact bytes; sig is
 * { ed25519, mldsa65, key } in base64. A list must carry both signatures. Where this runtime can't
 * check ML-DSA yet, requirePq decides: release builds refuse, test builds accept on Ed25519 and say so.
 * Returns { ok, why, pqChecked }.
 */
export function verifyFeed(body, sig, keys, { requirePq = true } = {}) {
  if (!sig || typeof sig !== "object") return { ok: false, why: "no signatures" };
  const key = keys.find((k) => k.id === sig.key);
  if (!key) return { ok: false, why: `signed with a key this copy doesn't trust (${String(sig.key || "none").slice(0, 40)})` };
  let edOk = false;
  try { edOk = verify(null, Buffer.from(body), der(key.ed25519), Buffer.from(String(sig.ed25519 || ""), "base64")); } catch {}
  if (!edOk) return { ok: false, why: "the Ed25519 signature doesn't match" };
  if (!sig.mldsa65 && requirePq) return { ok: false, why: "the post-quantum signature is missing" };
  if (key.mldsa65 && sig.mldsa65 && pqSupported()) {
    let pqOk = false;
    try { pqOk = verify(null, Buffer.from(body), der(key.mldsa65), Buffer.from(String(sig.mldsa65), "base64")); } catch {}
    if (!pqOk) return { ok: false, why: "the post-quantum signature doesn't match" };
    return { ok: true, pqChecked: true };
  }
  if (requirePq) return { ok: false, why: "this copy can't check the post-quantum signature yet" };
  return { ok: true, pqChecked: false };
}

/** A list's text as entries, keeping only well-formed ones for this product. Pure. */
export function parseFeed(text) {
  let o;
  try { o = JSON.parse(String(text)); } catch { return null; }
  if (!o || o.format !== FEED_FORMAT || o.lane !== LANE) return null;
  const hex = /^[0-9a-f]{32}$/;
  const entries = (Array.isArray(o.entries) ? o.entries : []).filter((e) => e && KINDS.has(e.kind) && hex.test(e.hash) && RANK[e.level] >= 1 && Date.parse(e.expires) > 0);
  const watch = (Array.isArray(o.watch) ? o.watch : []).filter((e) => e && KINDS.has(e.kind) && hex.test(e.hash));
  return { issued: o.issued || null, paused: o.paused === true, entries, watch };
}

/**
 * What's in force now: nothing while paused, nothing expired or older than four half-lives, addresses capped at a yellow line, flood
 * sources gone 6 hours after they were first seen. Returns a Map of "kind|hash" to entry. Pure.
 */
export function activeEntries(feed, now = Date.now()) {
  const out = new Map();
  if (!feed || feed.paused) return out;
  const issued = Date.parse(feed.issued);
  for (const e of feed.entries) {
    if (!(Date.parse(e.expires) > now)) continue;
    // Each entry lasts at most four half-lives past the list it came in, so an old list can't keep stale warnings.
    if (issued > 0 && now - issued > 4 * HALF_LIFE_HOURS[e.kind] * HOUR) continue;
    if (e.kind === "ddos-ip" && Date.parse(e.firstSeen) > 0 && now - Date.parse(e.firstSeen) > DDOS_MAX_MS) continue;
    const level = ADDRESS_KINDS.has(e.kind) && RANK[e.level] > RANK.caution ? "caution" : e.level;
    out.set(`${e.kind}|${e.hash}`, { ...e, level });
  }
  return out;
}

/** Reads and checks the list saved in dir (feed.json and feed.sig.json). Returns { ok, why, feed, pqChecked }. */
export function loadFeed(dir, keys, { requirePq = true, read = readFileSync } = {}) {
  let body, sig;
  try { body = read(join(dir, "feed.json")); } catch { return { ok: false, why: "none", feed: null }; }
  try { sig = JSON.parse(String(read(join(dir, "feed.sig.json")))); } catch { return { ok: false, why: "no signatures", feed: null }; }
  const v = verifyFeed(body, sig, keys, { requirePq });
  if (!v.ok) return { ...v, feed: null };
  const feed = parseFeed(body);
  if (!feed) return { ok: false, why: "not a Breakwater herd list", feed: null };
  return { ok: true, feed, pqChecked: v.pqChecked };
}

// ---------- deciding what the person sees ----------

/** The local calendar day, for the 3-a-day limit. */
export const dayOf = (t = Date.now()) => { const d = new Date(t); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`; };

/** What the person has said and been asked, kept on this computer: { allowed: {}, asked: {}, days: {} }. */
export function cleanMemory(m) {
  const obj = (x) => (x && typeof x === "object" && !Array.isArray(x) ? x : {});
  return { allowed: obj(m?.allowed), asked: obj(m?.asked), days: obj(m?.days) };
}

/**
 * For one entry that matches something here: "none", "caution", "ask" or "block". Pure.
 * moment: the risky moment is now (the program just started, or just reached the flagged server).
 * localSuspicious: this computer's own check rates the program suspicious.
 */
export function decide(entry, { memory, moment = false, localSuspicious = false, now = Date.now() }) {
  const m = cleanMemory(memory);
  const id = `${entry.kind}|${entry.hash}`;
  if (m.allowed[id]) return "none";
  let level = entry.level;
  if (level === "block" && !localSuspicious) level = "ask"; // a poisoned list can't stop what this computer thinks is fine
  if (level === "block") return moment ? "block" : "caution";
  if (level === "ask") {
    if (!moment || m.asked[id] || (m.days[dayOf(now)] || 0) >= ASKS_PER_DAY) return "caution";
    return "ask";
  }
  return level === "caution" ? "caution" : "none";
}

/** Notes that a question or stop was shown, so it isn't shown again and counts toward today's 3. */
export function noteShown(memory, entry, level, now = Date.now()) {
  const m = cleanMemory(memory);
  const id = `${entry.kind}|${entry.hash}`;
  const day = dayOf(now);
  const days = Object.fromEntries(Object.entries(m.days).filter(([d]) => d >= dayOf(now - 7 * 24 * HOUR)));
  if (level === "ask") days[day] = (days[day] || 0) + 1;
  return { ...m, asked: { ...m.asked, [id]: new Date(now).toISOString() }, days };
}

/** The person's "Allow" or "Let me through": stays allowed on this computer, whatever the list says later. */
export function noteAllowed(memory, entry, now = Date.now()) {
  const m = cleanMemory(memory);
  return { ...m, allowed: { ...m.allowed, [`${entry.kind}|${entry.hash}`]: new Date(now).toISOString() } };
}

// ---------- plain words ----------

const REASONS = {
  keystrokes: "reads what you type",
  mic: "uses the microphone without asking",
  camera: "uses the camera without asking",
  beacon: "calls out to the internet while nobody is using it",
  unsigned: "has no publisher's signature and hides in a user folder",
  spyware: "behaves like spyware",
  server: "talks to servers that harmful programs use",
  flood: "floods other people's connections",
};
export const reasonWords = (r) => REASONS[r] || "was flagged as harmful";

/** "30 of the 40 Breakwater users who had it", or a softer line when the list gives no counts. */
export function sightingsWords(e, what = "had it") {
  const f = Number(e.flagged), n = Number(e.met);
  if (f > 0 && n >= f) return `${f} of the ${n} Breakwater users who ${what} flagged it`;
  return `Several Breakwater users who ${what} flagged it`;
}

// ---------- what this copy shares with the herd server (only when sharing is on; sent by herd-client.mjs) ----------

/** How long this copy has been installed, as a band rather than a date. */
export function ageBand(installedAt, now = Date.now()) {
  const t = now - Date.parse(installedAt);
  if (!(t >= 0)) return "day";
  return t < 24 * HOUR ? "day" : t < 7 * 24 * HOUR ? "week" : "older";
}

/**
 * One herd report: "this copy met a watched thing, and here's its own verdict". Only the list's own
 * fingerprint, the verdict, a score band, an age band and the day. Never a path, a name, an address of
 * this computer, or anything else about the person. Pure.
 */
export function herdReport({ kind, hash, verdict, band = "low", installedAt, now = Date.now() }) {
  if (!KINDS.has(kind) || !/^[0-9a-f]{32}$/.test(String(hash))) return null;
  return { lane: LANE, kind, hash, verdict: verdict === "flagged" ? "flagged" : verdict === "allowed" ? "allowed" : "clean", band: ["low", "mid", "high"].includes(band) ? band : "low", age: ageBand(installedAt, now), day: new Date(now).toISOString().slice(0, 10) };
}

/** Is this an address on the public internet (not this home, not a private or special range)? */
export function isPublicIp(ip) {
  const s = String(ip || "").toLowerCase().replace(/^::ffff:/, "");
  if (!s || s === "::" || s === "::1") return false;
  if (s.includes(":")) return !/^(fe8|fe9|fea|feb|fc|fd|ff)/.test(s);
  const p = s.split(".").map(Number);
  if (p.length !== 4 || p.some((x) => !(x >= 0 && x <= 255))) return false;
  const [a, b] = p;
  return !(a === 10 || a === 127 || a === 0 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127));
}

/**
 * Signs that this computer's connection is being flooded: many half-open connections from many places.
 * syn: [{ remote }]. Returns null, or { sources: n, attackers: [public addresses, at most 50] }. Pure.
 */
export function floodSigns(syn, { minConns = 150, minSources = 30 } = {}) {
  const list = Array.isArray(syn) ? syn : [];
  if (list.length < minConns) return null;
  const sources = [...new Set(list.map((x) => String(x?.remote || "")).filter(Boolean))];
  if (sources.length < minSources) return null;
  return { sources: sources.length, attackers: sources.filter(isPublicIp).slice(0, 50) };
}
