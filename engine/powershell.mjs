// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// How Breakwater runs its read-only PowerShell scripts. Windows caps a command line at 32,767
// characters, and a script passed on the command line counts against it, so the script goes in on
// standard input instead and only a short starter is on the command line. Look only: nothing is
// written to disk and nothing on the computer is changed.
import { spawn } from "node:child_process";
import { diag } from "./diag.mjs";

export const BOOT = "$bwScript = [Console]::In.ReadToEnd(); . ([scriptblock]::Create($bwScript))";
export const PS_ARGS = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", Buffer.from(BOOT, "utf16le").toString("base64")];

/** The full path when Windows says where it lives, so an odd PATH can't send us to the wrong program. */
export const psPath = () => (process.env.SystemRoot ? `${process.env.SystemRoot}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe` : "powershell.exe");

/** Starts one script. Returns the child process; its problems go to the diagnostics log. */
export function runPs(script, { spawnFn = spawn, what = "powershell", quietExit = false, cmd = psPath() } = {}) {
  const started = Date.now();
  const c = spawnFn(cmd, PS_ARGS, { windowsHide: true });
  let err = "";
  c.stderr?.setEncoding?.("utf8");
  c.stderr?.on?.("data", (d) => { if (err.length < 1500) err += d; });
  c.stdin?.on?.("error", (e) => diag(what, `couldn't hand the script to PowerShell: ${e.code || ""} ${e.message}`));
  c.stdin?.end?.(script, "utf8");
  c.on("error", (e) => diag(what, `PowerShell didn't start: ${e.code || ""} ${e.message}. Something on this computer may be blocking it.`));
  c.on("exit", (code, signal) => {
    const secs = ((Date.now() - started) / 1000).toFixed(1);
    if (code || signal || err.trim()) diag(what, `PowerShell ended after ${secs}s with code ${code ?? "none"}${signal ? ` (${signal})` : ""}${err.trim() ? `. It said: ${err.trim().slice(0, 700)}` : ""}`);
    else if (!quietExit) diag(what, `PowerShell finished in ${secs}s`);
  });
  return c;
}
