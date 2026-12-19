// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The first file Breakwater runs. Started by the system update task (installed copies in Program Files
// only), it checks for a signed update, installs it when nobody has Breakwater open, and exits without
// opening anything. Started any other way, it opens the app.
import { app } from "electron";
import { SYSTEM_FLAG } from "./engine/machine-update.mjs";

if (process.argv.includes(SYSTEM_FLAG)) {
  app.disableHardwareAcceleration();
  const { runSystemUpdate } = await import("./engine/machine-update.mjs");
  const { RELEASE_KEYS } = await import("./engine/release-keys.mjs");
  let code = 0;
  try {
    await runSystemUpdate({ product: "breakwater", current: app.getVersion(), keys: RELEASE_KEYS, execPath: process.execPath, exeNames: ["Breakwater.exe"] });
  } catch { code = 1; }
  app.exit(code);
} else {
  await import("./main.js");
}
