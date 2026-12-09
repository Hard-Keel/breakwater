// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Turns a page into a PDF in a separate copy of the app, so a stuck print can never freeze the window
// the person is using. The app writes a job folder in the temp folder (page.html and job.json), starts
// a second copy of itself with HK_PDF_JOB pointing at job.json, and waits. This copy loads the page in a
// hidden window, prints it, writes out.pdf beside the job and quits. It writes each step to stage.txt so
// the app can say where a slow or failed print stopped. The app stops this copy if it takes too long.
import { app, BrowserWindow } from "electron";
import { readFileSync, writeFileSync, appendFileSync, realpathSync } from "node:fs";
import { join, dirname, basename } from "node:path";
import { tmpdir } from "node:os";

export const JOB_DIR_RE = /^hk-pdf-[A-Za-z0-9]{6}$/;

/** The job file, only when it sits in one of this app's own job folders in the temp folder. */
export function jobPath(env = process.env) {
  const f = env.HK_PDF_JOB;
  if (!f || basename(f) !== "job.json") return null;
  try {
    const dir = realpathSync.native(dirname(f));
    const tmp = realpathSync.native(tmpdir());
    if (!JOB_DIR_RE.test(basename(dir)) || dirname(dir).toLowerCase() !== tmp.toLowerCase()) return null;
    return join(dir, "job.json");
  } catch {
    return null;
  }
}

export function runPdfJob(file) {
  const dir = dirname(file);
  const stage = (s) => { try { appendFileSync(join(dir, "stage.txt"), `${Date.now()} ${s}\n`); } catch {} };
  // Its own settings folder, so it never touches the main copy's, and no graphics card: printing needs none.
  app.setPath("userData", join(dir, "profile"));
  app.disableHardwareAcceleration();
  stage("started");
  let job;
  try {
    job = JSON.parse(readFileSync(file, "utf8"));
  } catch {
    stage("failed reading the job");
    app.exit(2);
    return;
  }
  app.on("window-all-closed", () => {});
  app.whenReady().then(async () => {
    stage("ready");
    const w = new BrowserWindow({ show: false, webPreferences: { sandbox: true, javascript: false } });
    try {
      await w.loadFile(join(dir, "page.html"));
      stage("loaded");
      const pdf = await w.webContents.printToPDF({ pageSize: "Letter", printBackground: true, preferCSSPageSize: true, displayHeaderFooter: true, headerTemplate: "<span></span>", footerTemplate: String(job.footer || "<span></span>") });
      stage(`printed ${pdf.length} bytes`);
      writeFileSync(join(dir, "out.pdf"), pdf);
      stage("written");
      app.exit(0);
    } catch (e) {
      stage(`failed: ${String(e?.message || e).replace(/\s+/g, " ").slice(0, 200)}`);
      app.exit(1);
    }
  });
}
