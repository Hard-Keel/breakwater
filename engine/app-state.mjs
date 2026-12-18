// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// What the app keeps between runs: its settings, the last check, what the person said they know about,
// and the change history. One small JSON file per thing, in the app's own data folder. Pure helpers
// here so the tests can pin the behavior the window and tray depend on.
import { readFileSync, writeFileSync, mkdirSync, renameSync } from "node:fs";
import { dirname } from "node:path";

/** How often Breakwater checks on its own. */
export const CHECK_EVERY_HOURS = 24;

export const DEFAULT_SETTINGS = Object.freeze({
  // The window's X hides Breakwater to the tray. Turned on, X quits instead.
  closeOnX: false,
  // Start with Windows, quietly, in the tray.
  startWithWindows: true,
  // Look at the home network too. Only after the person says the network is theirs.
  homeNetwork: false,
  // In a scan the person pressed, try each maker's factory password once on home devices with a sign-in box.
  factoryPasswords: true,
  // Pop-up notices when something changes.
  notify: true,
  // Herd warnings: a yellow line, a question or a stop for programs other Breakwater users flagged.
  herd: true,
  // One tip at a time about everyday habits. Worked out here, never shared.
  habitTips: true,
  // Download and install new versions signed by Hard Keel, while Breakwater sits idle in the tray.
  autoUpdate: true,
});

/** Settings with every unknown or wrong-typed value dropped and the defaults filled in. */
export function cleanSettings(raw) {
  const out = { ...DEFAULT_SETTINGS };
  for (const k of Object.keys(DEFAULT_SETTINGS)) if (typeof raw?.[k] === "boolean") out[k] = raw[k];
  return out;
}

/** What the window's X does: "hide" to the tray, or "quit". Quitting from the tray menu always quits. */
export function closeAction(settings, { quitting = false } = {}) {
  if (quitting) return "quit";
  return cleanSettings(settings).closeOnX ? "quit" : "hide";
}

/** Is a scheduled check due? last: the last run (or null). */
export function checkDue(last, now = Date.now(), everyHours = CHECK_EVERY_HOURS) {
  const t = Date.parse(last?.finishedAt);
  return !Number.isFinite(t) || now - t >= everyHours * 3_600_000;
}

export function readJson(path, fallback) {
  try { return JSON.parse(readFileSync(path, "utf8")); } catch { return fallback; }
}

/** Write through a temp file, so a crash mid-write never leaves half a file behind. */
export function writeJson(path, value) {
  try {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(`${path}.tmp`, JSON.stringify(value, null, 2));
    renameSync(`${path}.tmp`, path);
    return true;
  } catch { return false; }
}
