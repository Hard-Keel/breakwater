// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Development only: draws the Windows installer's side panel and header from scripts/installer-art.html,
// once per screen scale, so the installer can show art drawn for the exact size it needs.
// Run: for s in 100 125 150 175 200 225 250 300; do HK_ART_SCALE=$s xvfb-run -a npx electron scripts/installer-art.mjs --no-sandbox; done
// then convert with scripts/installer-art.py
import { app, BrowserWindow } from "electron";
import { writeFileSync, mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
const HERE = dirname(fileURLToPath(import.meta.url));
const pct = Number(process.env.HK_ART_SCALE || 100);
app.commandLine.appendSwitch("force-device-scale-factor", String(pct / 100));
app.whenReady().then(async () => {
  const win = new BrowserWindow({ width: 400, height: 420, frame: false, show: true, webPreferences: { sandbox: true } });
  await win.loadFile(join(HERE, "installer-art.html"));
  await new Promise((r) => setTimeout(r, 800));
  const out = join(HERE, "..", "build", "installer");
  mkdirSync(out, { recursive: true });
  for (const [id, file] of [["side", "sidebar"], ["head", "header"]]) {
    const r = await win.webContents.executeJavaScript(`(() => { const b = document.getElementById(${JSON.stringify(id)}).getBoundingClientRect(); return { x: b.x, y: b.y, width: b.width, height: b.height }; })()`);
    writeFileSync(join(out, `${file}-${pct}.png`), (await win.webContents.capturePage(r)).toPNG());
  }
  app.quit();
});
