// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Herd protection, the talking side.
// - Sending (on): the outbox of herd reports goes to Hard Keel's herd server a few times a day at most,
//   at a slightly different time each day, under a token that changes every day. If it can't send,
//   it gives up quietly until the next turn. Nothing is retried in a loop. Only while sharing is on.
// - Fetching the signed herd list (off): FEED_URL stays empty until this copy can check the
//   post-quantum (ML-DSA) signature itself. Nothing is downloaded.
//
// What is sent is exactly what herd.mjs's herdReport() makes: lane, kind, fingerprint, verdict, band,
// age band, day. Never a path, a name, an address of this computer or anything else about the person.
// The send secret lives in herd/send.json on this computer and is never sent.

import { createHmac, randomBytes } from "node:crypto";
import { KINDS, LANE } from "./herd.mjs";

export const HERD_SEND_LIVE = true; // the outbox is sent (only while sharing is on)
export const HERD_REPORT_URL = "https://herd.hardkeel.com/v1/report";
export const FEED_URL = ""; // empty: the herd list is not downloaded by this copy
export const PER_BATCH = 23; // the server's limit per batch
export const SENDS_PER_DAY = 3; // the server keeps at most 3 batches per token per day
export const SEND_GAP_HOURS = 6; // at least this long between sends, plus up to 2 hours of jitter
export const SEND_EVERY_MINUTES = 30; // how often main.js looks to see if a send is due
export const FIRST_SEND_MIN_SECONDS = 300; // the first look waits at least 5 minutes after start...
export const FIRST_SEND_SPREAD_SECONDS = 593; // ...plus up to this many seconds, so copies don't all start at once
const HOUR = 3_600_000;
const FIELDS = ["lane", "kind", "hash", "verdict", "band", "age", "day"];

/** How long after start the first send turn runs: 5 to about 15 minutes. */
export const firstSendDelayMs = (rand = Math.random) => (FIRST_SEND_MIN_SECONDS + Math.floor(rand() * FIRST_SEND_SPREAD_SECONDS)) * 1000;

/** A new install secret. It stays on this computer and is never sent. */
export const newSecret = () => randomBytes(32).toString("base64");

/** Today's token for this install: HMAC(secret, day). It can't be tied to yesterday's. */
export function dayToken(secretB64, day) {
  return createHmac("sha256", Buffer.from(String(secretB64), "base64")).update(`hk-day|${day}`).digest().subarray(0, 16).toString("hex");
}

const utcDay = (t) => new Date(t).toISOString().slice(0, 10);

/** Only a report in herdReport's exact shape, for a day the server will still take. */
export function sendable(r, now = Date.now()) {
  if (!r || typeof r !== "object" || Array.isArray(r)) return false;
  const keys = Object.keys(r);
  if (keys.length !== FIELDS.length || !FIELDS.every((f) => keys.includes(f))) return false;
  if (r.lane !== LANE || !KINDS.has(r.kind) || !/^[0-9a-f]{32}$/.test(String(r.hash))) return false;
  if (!["flagged", "clean", "allowed"].includes(r.verdict) || !["low", "mid", "high"].includes(r.band) || !["day", "week", "older"].includes(r.age)) return false;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(r.day))) return false;
  const noon = Date.parse(`${r.day}T12:00:00Z`);
  return Math.abs(noon - now) <= 30 * HOUR; // the server allows 36 hours; this leaves room for a slow clock
}

/** Splits the outbox: one batch to send now (one report per thing), and what stays for later. Stale reports drop. */
export function takeBatch(outbox, now = Date.now()) {
  const list = (Array.isArray(outbox) ? outbox : []).filter((r) => sendable(r, now));
  const batch = [], rest = [], seen = new Set();
  for (const r of list) {
    const id = `${r.kind}|${r.hash}`;
    if (batch.length < PER_BATCH && !seen.has(id)) { seen.add(id); batch.push(FIELDS.reduce((o, f) => ((o[f] = r[f]), o), {})); } else rest.push(r);
  }
  return { batch, rest };
}

/** The send state kept in herd/send.json: { secret, nextAt, days: { "YYYY-MM-DD": sends } }. */
export function cleanSendState(s) {
  const ok = s && typeof s === "object" && typeof s.secret === "string" && Buffer.from(s.secret, "base64").length === 32;
  return { secret: ok ? s.secret : newSecret(), nextAt: Number.isFinite(s?.nextAt) ? s.nextAt : 0, days: s && typeof s.days === "object" && s.days ? s.days : {} };
}

/** Is a send due? At most SENDS_PER_DAY a day, and not before nextAt. */
export function sendDue(state, now = Date.now()) {
  const s = cleanSendState(state);
  return now >= s.nextAt && (s.days[utcDay(now)] || 0) < SENDS_PER_DAY;
}

/** The outbox after a send, keeping anything added while the send was under way. */
export function afterSend(current, sentReports, now = Date.now()) {
  const key = (r) => `${r.kind}|${r.hash}|${r.verdict}|${r.day}`;
  const gone = new Set((sentReports || []).map(key));
  return (Array.isArray(current) ? current : []).filter((r) => sendable(r, now) && !gone.has(key(r)));
}

/** When to try next: SEND_GAP_HOURS on, plus up to 2 hours, so copies don't all send at once. */
export const nextSendAt = (now, rand = Math.random) => now + SEND_GAP_HOURS * HOUR + Math.floor(rand() * 2 * HOUR);

/**
 * One turn of sending. Returns { state, outbox, sent, sentReports }. Never throws. A failure keeps the
 * outbox and waits for the next turn; reports too old for the server simply drop.
 */
export async function sendTurn({ state, outbox, share, live = HERD_SEND_LIVE, url = HERD_REPORT_URL, fetchImpl = fetch, now = Date.now(), rand = Math.random, timeoutMs = 10_000 }) {
  const s = cleanSendState(state);
  if (!live || !url || !share) return { state: s, outbox: Array.isArray(outbox) ? outbox : [], sent: 0, sentReports: [] };
  if (!sendDue(s, now)) return { state: s, outbox, sent: 0, sentReports: [] };
  const { batch, rest } = takeBatch(outbox, now);
  const day = utcDay(now);
  const next = { ...s, nextAt: nextSendAt(now, rand), days: { [day]: (s.days[day] || 0) + (batch.length ? 1 : 0) } };
  if (!batch.length) return { state: next, outbox: rest, sent: 0, sentReports: [] };
  try {
    const body = JSON.stringify({ lane: LANE, token: dayToken(s.secret, day), reports: batch });
    const r = await fetchImpl(url, { method: "POST", headers: { "content-type": "application/json" }, body, signal: AbortSignal.timeout(timeoutMs) });
    if (r && r.status >= 200 && r.status < 300) return { state: next, outbox: rest, sent: batch.length, sentReports: batch };
  } catch {}
  return { state: next, outbox: [...batch, ...rest], sent: 0, sentReports: [] }; // quietly: try again next turn
}
