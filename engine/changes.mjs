// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// What changed since the last check: the part of Breakwater that speaks up.
// A quiet home stays quiet. Only new problems and problems that came back raise an alert. A device that
// joins the network is no alert by itself: it only speaks up when something about it is a risk, through
// its own findings (a factory password that works, a risky open door, signs of someone listening in).
import { findingKey, lightFor } from "./tray.mjs";
import { driftAlerts } from "./drift.mjs";

// Kinds of alert older copies raised that this one no longer does. A changes.json saved by an older
// copy can still hold them, so they're dropped when it's read back, not left on Home until the next check.
export const RETIRED_KINDS = new Set(["new-device"]);

/** A saved "what changed" record with retired alert kinds taken out. */
export function currentChanges(c) {
  if (!c || typeof c !== "object") return c ?? null;
  return { ...c, alerts: (Array.isArray(c.alerts) ? c.alerts : []).filter((a) => a && !RETIRED_KINDS.has(a.kind)) };
}

/**
 * prev, curr: runs from runBreakwater (prev may be null for the first check).
 * history.fixed: keys of findings that were open once and later fixed. A key here that shows up
 *   again is a setting that drifted back, and is called out as such.
 * Returns { alerts: [{ kind, light, title, fix? }], fixed: [titles], history } where history is
 * what to keep for next time.
 */
export function whatChanged(prev, curr, history = { fixed: [] }, threats = null) {
  const fixedBefore = new Set(history.fixed || []);
  const before = new Map((prev?.findings || []).map((f) => [findingKey(f), f]));
  const now = new Map((curr?.findings || []).map((f) => [findingKey(f), f]));
  const alerts = [], fixed = [];

  for (const [key, f] of now) {
    if (before.has(key)) continue;
    const light = lightFor(f);
    if (!light) continue;
    // The first scan of the home network sets its baseline: what it finds is listed, not announced as new.
    if (f.area === "network" && !prev?.homeNet) continue;
    if (fixedBefore.has(key)) alerts.push({ kind: "came-back", light, title: `This came back after it was fixed: ${f.title}`, fix: f.fix });
    else if (prev) alerts.push({ kind: "new", light, title: f.title, fix: f.fix, target: f.target });
  }
  for (const [key, f] of before) if (!now.has(key)) { fixed.push(f.title); fixedBefore.add(key); }
  for (const key of now.keys()) fixedBefore.delete(key);

  // Startup items, tasks, certificates, proxy and DNS. Skip one a new finding already speaks for.
  const spoken = new Set(alerts.map((a) => a.target).filter(Boolean));
  for (const d of driftAlerts(prev?.snapshot, curr?.snapshot, threats)) if (!spoken.has(d.name)) alerts.push(d);
  const rank = { red: 0, yellow: 1 };
  alerts.sort((a, b) => (rank[a.light] ?? 2) - (rank[b.light] ?? 2));
  return { alerts, fixed, history: { fixed: [...fixedBefore].slice(-500) } };
}
