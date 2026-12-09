// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The tray light: green, yellow or red, and the short list that opens when the icon is clicked.
// The home score never shows here. It stays in reports and the threat data.
import { tierOf, orderFindings } from "./score.mjs";

const DAY = 24 * 60 * 60 * 1000;
/** A check older than this turns the light yellow, so a stalled check never shows green. */
export const STALE_AFTER_DAYS = 7;
/** A threat list older than this turns the light yellow. */
export const THREATS_STALE_DAYS = 61;
/** Housekeeping items: things to do, not dangers. They show yellow whatever tier their rule has. */
export const ADMIN_RULES = new Set([
  "bw-reboot-pending", "bw-updates-stale", "bw-av-stale", "bw-disk-waiting", "bw-disk-suspended",
]);
const LIST_MAX = 5;

const LABEL = {
  green: "Your home looks good",
  yellow: "Something to check",
  red: "Needs your attention",
};

/** Which color a single finding pushes the light toward, or null if it only belongs in the report. */
export function lightFor(f) {
  const t = tierOf(f);
  if (t === "exposed") return "red";
  if (ADMIN_RULES.has(f.ruleId)) return "yellow";
  if (t === "hardening" && (f.severity === "high" || f.severity === "critical")) return "yellow";
  return null;
}

/** The same finding on the same target, across runs. */
export const findingKey = (f) => `${f.ruleId}|${f.target || ""}`;

/**
 * last: the latest run from runBreakwater, or null if none has finished.
 * opts.snoozed: finding keys the person said "I know" to. A red item can't be snoozed:
 *   anything that is open right now stays red until it is fixed.
 * opts.limit: how many items to list (the tray's short list stops at five; the window lists all).
 * opts.live: findings from the listening watch, which runs all the time, not once a day. They count
 *   even before the first daily check has finished.
 * Returns { light, label, items: [{ key, light, title, fix }], more, reasons: [] }.
 */
export function trayStatus(last, { now = Date.now(), snoozed = new Set(), threatsUpdated, limit = LIST_MAX, live = [] } = {}) {
  const reasons = [];
  const items = [];
  for (const f of orderFindings([...(last?.findings || []), ...live])) {
    const light = lightFor(f);
    if (!light) continue;
    const key = findingKey(f);
    if (light === "yellow" && snoozed.has(key)) continue;
    items.push({ key, light, title: f.title, fix: f.fix });
  }

  if (!last) reasons.push("Breakwater hasn't finished a scan yet.");
  else {
    const age = now - Date.parse(last.finishedAt);
    if (!(age <= STALE_AFTER_DAYS * DAY)) reasons.push(`The last scan was more than ${STALE_AFTER_DAYS} days ago.`);
    if ((last.skipped || []).some((s) => s.target === "This computer"))
      reasons.push("The last scan couldn't read this computer's settings.");
  }
  if (last && threatsUpdated && now - Date.parse(threatsUpdated) > THREATS_STALE_DAYS * DAY)
    reasons.push("The list of known threats is out of date.");

  const red = items.some((i) => i.light === "red");
  const light = red ? "red" : items.length || reasons.length ? "yellow" : "green";
  items.sort((a, b) => (a.light === b.light ? 0 : a.light === "red" ? -1 : 1));
  return { light, label: LABEL[light], items: items.slice(0, limit), more: Math.max(0, items.length - limit), reasons };
}
