// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// A plain log of what Breakwater tried and what went wrong, kept in its own folder on this computer
// (%APPDATA%\Breakwater\diagnostics.txt on Windows). It says what ran, how long it took and what failed;
// never what was found. The user's folder name is taken out. Nothing here is ever sent anywhere.
import { appendFileSync, statSync, renameSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";

export const DIAG_MAX_BYTES = 401_407; // then the log starts over, keeping one older copy
let file = null;

/** Where the log goes. Until this is set (in the tests, say), logging does nothing. */
export function setDiagFile(path) { file = path; try { if (path) mkdirSync(dirname(path), { recursive: true }); } catch {} }
export const diagFile = () => file;

/** Takes the person's own folder name out of paths, so the log can be passed on as it is. */
export const scrubUser = (text) => String(text ?? "")
  .replace(/([A-Za-z]:[\\/]+Users[\\/]+)[^\\/"'\r\n:;|]+/gi, "$1<you>")
  .replace(/(\/(?:home|Users)\/)[^/"'\s:;|]+/g, "$1<you>");

/** One line: when, which part, what happened. */
export function diag(area, text) {
  if (!file) return;
  try {
    const st = statSync(file, { throwIfNoEntry: false });
    if (st && st.size > DIAG_MAX_BYTES) renameSync(file, file.replace(/\.txt$/, "-older.txt"));
    const line = scrubUser(text).replace(/\s*\r?\n\s*/g, " | ").slice(0, 2000);
    appendFileSync(file, `${new Date().toISOString()}  ${String(area).padEnd(11)} ${line}\r\n`);
  } catch {}
}
