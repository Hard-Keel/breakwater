// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Builds the installer for one person (Breakwater-<version>-one-person-win.exe). It only carries older copies
// installed for one person across to Program Files, so it is never offered as a download of its own.
// A script rather than a one-line npm command, so the version in the file name never depends on the shell.
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const cli = createRequire(import.meta.url).resolve("electron-builder/cli.js");
const r = spawnSync(process.execPath, [cli, "--win", "nsis", "--x64", "--publish", "never",
  "-c.nsis.perMachine=false", `-c.nsis.artifactName=Breakwater-${version}-one-person-win.exe`, "-c.nsis.menuCategory=false"], { stdio: "inherit" });
process.exit(r.status ?? 1);
