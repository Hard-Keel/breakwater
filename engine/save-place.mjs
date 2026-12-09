// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Where Save as PDF starts: the last folder the person picked, then Documents\Hard Keel, then
// Downloads\Hard Keel. Windows folder protection (Controlled folder access) can stop the app from
// writing in Documents, so the app checks that Documents\Hard Keel takes a file before offering it.
import { join, sep } from "node:path";
import { promises as fsp } from "node:fs";

const within = (promise, ms) => Promise.race([promise, new Promise((_, no) => setTimeout(() => no(new Error(`no answer from Windows after ${ms / 1000}s`)), ms).unref?.())]);

/** Makes Hard Keel under root one level at a time (a whole path at once can spin when the folder is
 *  protected), then checks that it takes a file. Resolves the folder, or rejects. */
async function writable(root, fs) {
  const dir = join(root, "Hard Keel");
  try { await fs.mkdir(dir); } catch (e) { if (e?.code !== "EEXIST") throw e; }
  const probe = join(dir, `.hk-write-check-${process.pid}`);
  await fs.writeFile(probe, "ok");
  await fs.rm(probe, { force: true });
  return dir;
}

/** The folder the Save box opens in. Never throws: the last answer is the plain Downloads folder. */
export async function startFolder({ remembered, documents, downloads, fs = fsp, wait = 5000 }) {
  if (remembered) {
    try {
      const st = await within(fs.stat(remembered), wait);
      if (st.isDirectory()) return { dir: remembered, documentsBlocked: false };
    } catch {}
  }
  try {
    return { dir: await within(writable(documents, fs), wait), documentsBlocked: false };
  } catch {}
  try {
    return { dir: await within(writable(downloads, fs), wait), documentsBlocked: true };
  } catch {}
  return { dir: downloads, documentsBlocked: true };
}

/** A folder as the person would say it: Documents\Hard Keel rather than C:\Users\Name\Documents\Hard Keel. */
export function shortFolder(dir, home) {
  if (home && (dir === home || dir.startsWith(home + sep))) return dir.slice(home.length + 1) || dir;
  return dir;
}

/** Adds .pdf when the person typed a name without it. */
export const withPdf = (p) => (/\.pdf$/i.test(p) ? p : `${p}.pdf`);
