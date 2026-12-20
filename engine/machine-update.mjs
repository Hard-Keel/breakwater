// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Updates for copies installed for the whole computer, in C:\Program Files\Hard Keel. Only
// administrators can change files there, so the installer sets up one Windows task,
// "\Hard Keel\<App> update", that runs as the system account and does the work:
//   1. It reads the signed update file and checks both signatures against the release keys inside the
//      installed app, which only administrators can change.
//   2. It downloads the installer into C:\Program Files\Hard Keel\Updates\<app>, which only
//      administrators can change either, checking size and SHA-256 as it goes.
//   3. Once nobody has the app open, it checks the file once more and installs it silently.
// It takes no input from anyone: no arguments and no file that a person without administrator rights
// could write. Signed-in people may start the task but not change it. That is how the app asks for a
// waiting update to go in when it's idle: it starts the task, then closes, and opens again afterwards.
// The same file ships in Benthic.exe and Breakwater.exe. The Microsoft Store copies never use it.
import { execFile, execFileSync, spawn } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, rmdirSync, unlinkSync, writeFileSync, appendFileSync, statSync } from "node:fs";
import nativePath, { win32 as WIN32 } from "node:path";
// Windows paths everywhere; the tests switch to this machine's own paths so they can run anywhere.
let win32 = WIN32;
export function useNativePathsForTests() { win32 = nativePath; }
import { checkManifest, readManifest, downloadInstaller, fileMatches, tidy, installerName, isNewer, manifestUrl } from "./updater.mjs";

export const SYSTEM_FLAG = "--hk-system-update";
export const MACHINE_CHANNEL = "windows-machine";
/** The products this file serves: the name people see, which is also the task's and the folder's. */
export const PRODUCTS = Object.freeze({ breakwater: "Breakwater", benthic: "Benthic" });
const VERSION_RE = /^\d{1,4}\.\d{1,4}\.\d{1,4}$/;
const SYSTEM_SID = "S-1-5-18";
/** The task's own log starts over past this size. */
export const LOG_CAP = 262_139;

export const taskName = (product) => `\\Hard Keel\\${PRODUCTS[product]} update`;

const trimSep = (p) => String(p || "").replace(/[\\/]+$/, "").toLowerCase();
/**
 * The Hard Keel folder in Program Files that this copy runs from, or null when it runs from anywhere
 * else (a copy for one person, a test copy). Only a copy in that folder uses the system task.
 */
export function machineRoot(execPath, env = process.env) {
  if (!execPath) return null;
  const root = win32.dirname(win32.dirname(execPath));
  const bases = [env.ProgramW6432, env.ProgramFiles, env["ProgramFiles(x86)"]].filter(Boolean);
  return bases.some((b) => trimSep(root) === trimSep(win32.join(b, "Hard Keel"))) ? root : null;
}
export const isMachineCopy = (execPath, env) => machineRoot(execPath, env) !== null;

/** Where the system task keeps the checked installer and its notes: Program Files\Hard Keel\Updates\<App>. */
export function updatesDir(product, execPath, env = process.env) {
  const root = machineRoot(execPath, env);
  return root && PRODUCTS[product] ? win32.join(root, "Updates", PRODUCTS[product]) : null;
}

// ---------- the note the task leaves for the app ----------
// status.json: { state: "current" | "waiting" | "ready" | "installing" | "error", version, at }. Anyone may read it;
// only the task can write it. It holds nothing but a state and a version number.
// "waiting": the update is downloaded and checked, and the task is waiting for the app to close.
const STATES = new Set(["current", "waiting", "ready", "installing", "error"]);
export function readStatus(dir) {
  try {
    const j = JSON.parse(readFileSync(win32.join(dir, "status.json"), "utf8"));
    if (!STATES.has(j.state) || (j.version != null && !VERSION_RE.test(j.version))) return null;
    return { state: j.state, version: j.version ?? null, at: typeof j.at === "string" ? j.at : null };
  } catch { return null; }
}
export function writeStatus(dir, state, version = null) {
  const f = win32.join(dir, "status.json");
  try {
    writeFileSync(`${f}.tmp`, JSON.stringify({ state, version, at: new Date().toISOString() }));
    renameSync(`${f}.tmp`, f);
  } catch {}
}

/**
 * Makes the updates folder, refusing to follow a link. Program Files is administrators-only, so a link
 * can't be planted there by anyone without rights; this is a second lock on the same door.
 */
export function prepareDir(dir, fs = { existsSync, lstatSync, mkdirSync, unlinkSync, rmdirSync, rmSync }) {
  const parts = [win32.dirname(win32.dirname(dir)), win32.dirname(dir), dir];
  for (const p of parts) {
    if (fs.existsSync(p)) {
      const st = fs.lstatSync(p);
      // A link or junction is removed itself; what it points at is never touched.
      if (st.isSymbolicLink()) { try { fs.unlinkSync(p); } catch { fs.rmdirSync(p); } }
      else if (!st.isDirectory()) fs.rmSync(p, { force: true });
    }
    if (!fs.existsSync(p)) fs.mkdirSync(p);
  }
  return dir;
}

// ---------- small Windows helpers ----------
const sys = (env = process.env) => win32.join(env.SystemRoot || "C:\\Windows", "System32");
/** Runs a Windows program and resolves with { code, out }. Never rejects. */
export function run(cmd, args, { timeout = 30_000 } = {}) {
  return new Promise((resolve) => {
    execFile(cmd, args, { windowsHide: true, timeout }, (err, stdout) => resolve({ code: err ? (typeof err.code === "number" ? err.code : 1) : 0, out: String(stdout || "") }));
  });
}

const psExe = (env = process.env) => win32.join(sys(env), "WindowsPowerShell", "v1.0", "powershell.exe");
/**
 * The environment for Windows PowerShell: this one, without PSModulePath. Started from PowerShell 7 the
 * variable points Windows PowerShell at PowerShell 7's modules, and then it can't load its own (Get-Item,
 * Start-Process). Windows PowerShell finds its own modules when the variable is absent.
 */
export function psEnv(env = process.env) {
  const out = { ...env };
  for (const k of Object.keys(out)) if (k.toLowerCase() === "psmodulepath") delete out[k];
  return out;
}
/** Runs a PowerShell script, hidden. Resolves with its exit code, or -1 when it couldn't start. */
export function runScript(script, { spawnImpl = spawn, env = process.env } = {}) {
  return new Promise((done) => {
    let c;
    try {
      c = spawnImpl(psExe(env), ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")], { windowsHide: true, stdio: "ignore", env: psEnv(env) });
    } catch { done(-1); return; }
    c.on("error", () => done(-1));
    c.on("exit", (n) => done(n ?? -1));
  });
}
/** The same, after Windows' administrator prompt. 5 means the person said no. */
export function elevatedRun(script, opts) {
  return runScript(elevatedScript(script), opts);
}
/** The script elevatedRun runs: Windows' administrator prompt for the given script, and its exit code. */
export function elevatedScript(script) {
  const enc = Buffer.from(script, "utf16le").toString("base64");
  return [
    "$ps = Join-Path $env:SystemRoot 'System32\\WindowsPowerShell\\v1.0\\powershell.exe'",
    "try {",
    `  $p = Start-Process -FilePath $ps -Verb RunAs -WindowStyle Hidden -PassThru -ArgumentList '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand','${enc}'`,
    "} catch { exit 5 }",
    // Holding the handle before waiting keeps the exit code, even for a script that ends at once; and
    // waiting on this process alone doesn't wait for helpers it leaves running.
    "$null = $p.Handle",
    "$p.WaitForExit()",
    "if ($null -eq $p.ExitCode) { exit 1 }",
    "exit $p.ExitCode",
  ].join("\n");
}

/** Is this process the system account? The system task runs as nothing else. */
export async function isSystemAccount(exec = run, env = process.env) {
  const r = await exec(win32.join(sys(env), "whoami.exe"), ["/user", "/fo", "csv", "/nh"]);
  return r.code === 0 && r.out.split(/[",\s]+/).includes(SYSTEM_SID);
}

/**
 * Is the app open for anyone signed in? Lists the app's programs outside session 0, so the task's own
 * process (always in session 0) never counts.
 */
export async function appOpen(exeNames, exec = run, env = process.env) {
  for (const name of exeNames) {
    if (!/^[A-Za-z0-9 ._-]+\.exe$/.test(name)) continue;
    const r = await exec(win32.join(sys(env), "tasklist.exe"), ["/FI", `IMAGENAME eq ${name}`, "/FI", "SESSION ne 0", "/FO", "CSV", "/NH"]);
    if (r.out.split(/\r?\n/).some((line) => line.toLowerCase().startsWith(`"${name.toLowerCase()}"`))) return true;
  }
  return false;
}

/** The silent install that replaces this copy, keeping its shortcuts. The app reopens itself afterwards. */
export const machineInstallArgs = () => ["/S", "--updated"];

// ---------- the system task ----------
/**
 * What the system task does each time it runs. Returns what happened: "current", "ready",
 * "installing", or a reason it stopped. Every outside effect comes in through options, for the tests.
 */
export async function runSystemUpdate({
  product, current, keys, execPath, exeNames, env = process.env, fetchImpl = fetch, exec = run,
  spawnImpl = spawn, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), now = Date.now,
  waitMs = 45_000, log = () => {}, url = manifestUrl(product, MACHINE_CHANNEL),
}) {
  if (!PRODUCTS[product]) return "product";
  if (!(await isSystemAccount(exec, env))) { log("not run by the system task"); return "not-system"; }
  const dir = updatesDir(product, execPath, env);
  if (!dir) { log("not installed in Program Files"); return "not-machine"; }
  prepareDir(dir);
  const say = (line) => { log(line); try { appendFileSync(win32.join(dir, "update-log.txt"), `${new Date().toISOString()} ${line}\n`); } catch {} };
  try { if (statSync(win32.join(dir, "update-log.txt")).size > LOG_CAP) rmSync(win32.join(dir, "update-log.txt"), { force: true }); } catch {}

  let m;
  try { m = await readManifest(fetchImpl, url); } catch (e) { say(`couldn't read the update file: ${e?.message || e}`); writeStatus(dir, "error", current); return "error"; }
  const c = checkManifest(m, { product, current, keys, channel: MACHINE_CHANNEL });
  if (!c.ok) {
    tidy(dir);
    if (c.why === "not-newer") { writeStatus(dir, "current", current); return "current"; }
    say(`update file refused: ${c.why}`); writeStatus(dir, "error", current); return "error";
  }
  const release = c.release;
  let path;
  try {
    path = await downloadInstaller(fetchImpl, release, dir);
    tidy(dir, installerName(release));
  } catch (e) { say(`download failed: ${e?.message || e}`); writeStatus(dir, "error", current); return "error"; }
  say(`${release.version} downloaded and checked`);

  // Install only once nobody has the app open. The app starts this task when it's idle and then closes,
  // so wait a little for it to go; otherwise leave the update ready for next time.
  const until = now() + waitMs;
  writeStatus(dir, "waiting", release.version);
  while (await appOpen(exeNames, exec, env)) {
    if (now() >= until) { writeStatus(dir, "ready", release.version); say(`${release.version} is ready; the app is open`); return "ready"; }
    await sleep(2_000);
  }
  if (!fileMatches(path, release)) { say("the installer changed after it was checked; not installing"); rmSync(path, { force: true }); writeStatus(dir, "error", current); return "error"; }
  writeStatus(dir, "installing", release.version);
  try {
    const child = spawnImpl(path, machineInstallArgs(), { detached: true, stdio: "ignore", windowsHide: true });
    child.on?.("error", (e) => { say(`couldn't start the installer: ${e?.message || e}`); writeStatus(dir, "error", current); });
    child.unref?.();
  } catch (e) { say(`couldn't start the installer: ${e?.message || e}`); writeStatus(dir, "error", current); return "error"; }
  say(`installing ${release.version}`);
  return "installing";
}

// ---------- the app's side, in a copy installed for the whole computer ----------
/** Is the system task turned on? true, false, or null when it can't be found. */
export function taskEnabled(product, execSync = execFileSync, env = process.env) {
  try {
    const out = String(execSync(win32.join(sys(env), "schtasks.exe"), ["/Query", "/TN", taskName(product), "/FO", "CSV", "/NH"], { windowsHide: true, timeout: 15_000 }));
    return !/"Disabled"/i.test(out);
  } catch { return null; }
}

/**
 * PowerShell lines that start Windows PowerShell with an encoded script as a process of its own, made by
 * Windows' process service rather than as a child of this one. A child can be closed along with the app
 * that started it, and "Start-Process -Wait" waits for children too; this one is neither. If Windows
 * refuses, it falls back to an ordinary hidden start.
 */
function startOutside(encoded) {
  return [
    "$ps = Join-Path $env:SystemRoot 'System32\\WindowsPowerShell\\v1.0\\powershell.exe'",
    `$e = '${encoded}'`,
    "$r = $null",
    "try { $r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = \"\`\"$ps\`\" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand $e\" } -ErrorAction Stop } catch {}",
    "if (-not $r -or $r.ReturnValue -ne 0) { Start-Process -FilePath $ps -WindowStyle Hidden -ArgumentList '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand',$e }",
  ];
}

/**
 * With automatic updates off the task is turned off, and only an administrator can start it. "Update now"
 * then turns it on just long enough for one run, and off again. The turning off waits, in a hidden helper,
 * until that run has finished, and does it again once the installer it started has had time to finish,
 * since the installer refreshes the task. The script itself returns at once, so the app can close.
 */
export function runOnceScript(product) {
  const name = `${PRODUCTS[product]} update`;
  const t = `-TaskPath '\\Hard Keel\\' -TaskName '${name}'`;
  // Kept short: it travels encoded inside the encoded administrator script, and Windows limits how long
  // a command line can be.
  const later = [
    `function S { (Get-ScheduledTask ${t} -EA 0).State }`,
    `function D { Disable-ScheduledTask ${t} -EA 0 | Out-Null }`,
    "for ($i = 0; $i -lt 20 -and (S) -ne 'Running'; $i++) { sleep 1 }",
    "for ($i = 0; $i -lt 600 -and (S) -eq 'Running'; $i++) { sleep 1 }",
    "D",
    // The run starts the installer from the updates folder, and the installer refreshes the task as it
    // finishes. Once that installer is gone, make sure the task is still off, and stop there.
    `$d = "$env:ProgramFiles\\Hard Keel\\Updates\\${PRODUCTS[product]}\\"`,
    "for ($i = 0; $i -lt 300 -and (Get-CimInstance Win32_Process -EA 0 | ? { $_.ExecutablePath -like \"$d*\" }); $i++) { sleep 1 }",
    "sleep 2; if ((S) -ne 'Disabled') { D }",
  ].join("\n");
  const enc = Buffer.from(later, "utf16le").toString("base64");
  return [
    `Enable-ScheduledTask ${t} -ErrorAction Stop | Out-Null`,
    `try { Start-ScheduledTask ${t} -ErrorAction Stop } catch { Disable-ScheduledTask ${t} | Out-Null; exit 1 }`,
    ...startOutside(enc),
    "exit 0",
  ].join("\n");
}

/** A PowerShell line that turns the task on or off. Run it with administrator rights. */
export function setTaskScript(product, on) {
  const name = `${PRODUCTS[product]} update`;
  return `${on ? "Enable" : "Disable"}-ScheduledTask -TaskPath '\\Hard Keel\\' -TaskName '${name}' -ErrorAction Stop | Out-Null; exit 0`;
}

/**
 * The hidden PowerShell that reopens the app after the system task has installed an update: it waits
 * until the app's program reports the new version, or ten minutes at most, then starts it. Values are
 * checked before they go into the script, and the script is passed encoded, never as a typed command.
 */
export function relaunchCommand(exe, version, args = []) {
  if (!VERSION_RE.test(version) || !/\.exe$/i.test(exe) || /['\r\n]/.test(exe)) return null;
  if (!args.every((a) => /^--[a-z-]+$/.test(a))) return null;
  const list = args.length ? ` -ArgumentList ${args.map((a) => `'${a}'`).join(",")}` : "";
  const script = [
    `$exe = '${exe}'; $want = '${version}'`,
    "$deadline = (Get-Date).AddMinutes(10)",
    "Start-Sleep -Seconds 5",
    "while ((Get-Date) -lt $deadline) {",
    "  try { $v = [string](Get-Item -LiteralPath $exe -ErrorAction Stop).VersionInfo.ProductVersion } catch { $v = '' }",
    "  if ($v -eq $want -or $v.StartsWith(\"$want.\")) { break }",
    "  Start-Sleep -Seconds 3",
    "}",
    "Start-Sleep -Seconds 8",
    `if (Test-Path -LiteralPath $exe) { Start-Process -FilePath $exe${list} }`,
  ].join("\n");
  return ["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")];
}

/**
 * The updater for a copy installed for the whole computer. Same shape as createUpdater in updater.mjs,
 * so the app treats both alike. The app never downloads or installs here: it reads the signed file to
 * say what's out, reads the task's note to see what's ready, and starts the task when it's idle.
 */
export function createMachineUpdater({
  product, current, keys, execPath, fetchImpl = fetch, env = process.env, exec = run, execSync = execFileSync,
  spawnImpl = spawn, onChange = () => {}, log = () => {},
}) {
  const dir = updatesDir(product, execPath, env);
  const st = { auto: true, checking: false, available: null, ready: null, error: "" };
  let helper = Promise.resolve(true);
  const view = () => ({ auto: st.auto, checking: st.checking, available: st.available, ready: st.ready, error: st.error, machine: true });
  const changed = () => { try { onChange(view()); } catch {} };
  function readTask() {
    const on = taskEnabled(product, execSync, env);
    if (on !== null) st.auto = on;
    const s = dir ? readStatus(dir) : null;
    st.ready = st.auto && s && s.state === "ready" && s.version && isNewer(s.version, current) ? s.version : null;
    return on;
  }
  async function check() {
    if (st.checking) return view();
    st.checking = true; st.error = ""; changed();
    try {
      readTask();
      const m = await readManifest(fetchImpl, manifestUrl(product, MACHINE_CHANNEL));
      const c = checkManifest(m, { product, current, keys, channel: MACHINE_CHANNEL });
      st.available = c.ok ? c.release.version : null;
      if (!c.ok && c.why !== "not-newer") { st.error = "check"; log(`update file refused: ${c.why}`); }
    } catch (e) {
      st.error = "check"; log(`update check failed: ${e?.message || e}`);
    } finally { st.checking = false; changed(); }
    return view();
  }
  /** Reads the task's note again (cheap; no network). */
  function refresh() { readTask(); changed(); return view(); }
  /**
   * Starts the system task to install the waiting update, and arranges for the app to reopen after it.
   * Returns true only when the task started, so the app closes only then.
   */
  function requestInstall({ relaunch = false, args = [] } = {}) {
    readTask();
    if (!st.auto || !st.ready) return false;
    try {
      execSync(win32.join(sys(env), "schtasks.exe"), ["/Run", "/TN", taskName(product)], { windowsHide: true, timeout: 15_000 });
    } catch (e) { log(`couldn't start the update task: ${e?.message || e}`); return false; }
    helper = relaunch ? startRelaunchHelper(execPath, st.ready, args, { spawnImpl, env }) : Promise.resolve(true);
    log(`asked the update task to install ${st.ready}`);
    return true;
  }
  /** The task's note about a version newer than this one, or null. */
  function progress() {
    const s = dir ? readStatus(dir) : null;
    return s && s.version && isNewer(s.version, current) ? s : null;
  }
  /**
   * "Update now": starts one run of the task, which downloads and checks the update and then waits for
   * the app to close. With automatic updates off that takes administrator approval (runOnceScript).
   * Returns "started", "declined" (said no in Windows' prompt) or "failed".
   */
  async function startNow(runElevated) {
    readTask();
    if (st.auto) {
      try {
        execSync(win32.join(sys(env), "schtasks.exe"), ["/Run", "/TN", taskName(product)], { windowsHide: true, timeout: 15_000 });
        log("update now: started the update task");
        return "started";
      } catch (e) { log(`update now: couldn't start the update task: ${e?.message || e}`); return "failed"; }
    }
    const code = await runElevated(runOnceScript(product));
    log(`update now: one run of the update task ended with ${code}`);
    return code === 0 ? "started" : code === 5 ? "declined" : "failed";
  }
  /** Turning automatic updates on or off turns the task on or off, which needs administrator rights. */
  async function setAuto(on, runElevated) {
    const code = await runElevated(setTaskScript(product, on === true));
    readTask();
    changed();
    return code;
  }
  readTask();
  /** Resolves once the reopen helper from the last requestInstall is running on its own. */
  const whenHelperStarted = () => helper;
  return { check, refresh, requestInstall, whenHelperStarted, setAuto, progress, startNow, state: view, machine: true };
}

// ---------- "Update now" ----------
/**
 * What the app does when someone presses "Update now" in a copy for the whole computer. Starts the task,
 * then watches its note until the update is downloaded, checked and waiting for the app to close.
 * Resolves with { close: version } when the app should close now (the task installs it and a helper
 * reopens the app), or { said } when it can't go ahead. Nothing is installed while the app is open.
 */
export async function updateNow(updater, { runElevated, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), now = Date.now, timeoutMs = 10 * 60_000, name = "the app" }) {
  const v = updater.state();
  if (v.auto && v.ready) return { close: v.ready, ready: true };
  const from = now();
  const started = await updater.startNow(runElevated);
  if (started === "declined") return { said: "You said no in Windows' prompt, so nothing changed." };
  const fresh = (p) => p && p.at && Date.parse(p.at) >= from - 2_000;
  // If Windows' answer was unclear, the task may still have started: look at its note for a few seconds.
  if (started !== "started") {
    let seen = false;
    for (let i = 0; i < 8 && !seen; i++) { await sleep(1_500); seen = fresh(updater.progress()); }
    if (!seen) return { said: `Windows didn't start the update. ${name} will try again later.` };
  }
  while (now() - from < timeoutMs) {
    await sleep(1_500);
    const p = updater.progress();
    // "installing" means the task found the app closed already (or never saw it open): close anyway.
    if (fresh(p) && (p.state === "waiting" || p.state === "ready" || p.state === "installing")) return { close: p.version, ready: p.state === "ready" };
    if (fresh(p) && p.state === "error") return { said: `The update didn't download. ${name} will try again later.` };
  }
  return { said: `The update is taking a while. ${name} will finish it later.` };
}

// ---------- updating on launch ----------
/**
 * On launch, with automatic updates on: a quick look for a signed newer version. Resolves with that
 * version, or null to open as usual (nothing newer, offline, slower than checkMs, or updates off).
 * Works for both kinds of copy. Never asks for administrator approval: with updates off it does nothing.
 */
export async function launchCheck(updater, { checkMs = 4_000 } = {}) {
  if (!updater || !updater.state().auto) return null;
  let timer;
  await Promise.race([updater.check().catch(() => null), new Promise((ok) => { timer = setTimeout(ok, checkMs); })]);
  clearTimeout(timer);
  const s = updater.state();
  return s.auto ? s.ready || s.available || null : null;
}

// ---------- moving a copy for one person to Program Files ----------
/**
 * A copy installed for one person (in the person's own app data folder) can't update itself to one
 * for the whole computer without administrator approval. This finds the newest signed installer for
 * the whole computer, downloads and checks it, and when the person presses the button, starts it with
 * Windows' administrator prompt. The new installer removes this copy and keeps the person's settings.
 */
export function createMover({ product, keys, dir, fetchImpl = fetch, onChange = () => {}, log = () => {} }) {
  const st = { move: null, path: null, release: null, busy: false };
  const view = () => ({ move: st.move });
  const changed = () => { try { onChange(view()); } catch {} };
  async function check() {
    if (st.busy) return view();
    st.busy = true;
    try {
      const m = await readManifest(fetchImpl, manifestUrl(product, MACHINE_CHANNEL));
      // Any signed release for the whole computer will do, the same version as this copy included.
      const c = checkManifest(m, { product, current: "0.0.0", keys, channel: MACHINE_CHANNEL });
      if (!c.ok) { st.move = null; st.path = null; st.release = null; tidy(dir); return view(); }
      st.path = await downloadInstaller(fetchImpl, c.release, dir);
      tidy(dir, installerName(c.release));
      st.release = c.release; st.move = c.release.version;
      log(`installer for the whole computer ${c.release.version} downloaded and checked`);
    } catch (e) {
      log(`move check failed: ${e?.message || e}`);
    } finally { st.busy = false; changed(); }
    return view();
  }
  /** The installer to start, checked once more, or null. */
  function installer() {
    if (!st.path || !st.release) return null;
    if (!fileMatches(st.path, st.release)) { st.move = null; st.path = null; changed(); return null; }
    return st.path;
  }
  return { check, installer, state: view };
}

/** Where the copy for the whole computer lives: Program Files\Hard Keel\<App>\<program>. */
export function machineExePath(product, exeName, env = process.env) {
  const base = env.ProgramW6432 || env.ProgramFiles;
  return base && PRODUCTS[product] && /^[A-Za-z0-9 ._-]+\.exe$/.test(exeName) ? win32.join(base, "Hard Keel", PRODUCTS[product], exeName) : null;
}

/**
 * The PowerShell, run after Windows' administrator prompt, that installs the copy for the whole computer
 * from the checked installer. It removes this copy for one person and keeps its settings. If the first
 * try doesn't leave the program in place, it tries once more.
 */
export function moveScript(installer, exe) {
  const ok = (p) => typeof p === "string" && /\.exe$/i.test(p) && !/['\r\n]/.test(p);
  if (!ok(installer) || !ok(exe)) return null;
  return [
    `$inst = '${installer}'; $exe = '${exe}'`,
    "Start-Process -FilePath $inst -ArgumentList '/S' -Wait | Out-Null",
    "if (-not (Test-Path -LiteralPath $exe)) { Start-Sleep -Seconds 5; Start-Process -FilePath $inst -ArgumentList '/S' -Wait | Out-Null }",
    "if (Test-Path -LiteralPath $exe) { exit 0 } else { exit 3 }",
  ].join("\n");
}

/**
 * Starts the hidden helper that reopens the app once the new version is in place. Resolves true once the
 * helper is running on its own (or after 15 seconds at most), false if it couldn't start. The app waits
 * for this before it closes, since closing first can take the starter down with it.
 */
export function startRelaunchHelper(exe, version, args = [], { spawnImpl = spawn, env = process.env, waitMs = 15_000 } = {}) {
  const inner = relaunchCommand(exe, version, args);
  if (!inner) return Promise.resolve(false);
  // The helper has to outlive the app, which closes for the update, so it starts outside the app's processes.
  const ps = ["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-EncodedCommand",
    Buffer.from([...startOutside(inner.at(-1)), "exit 0"].join("\n"), "utf16le").toString("base64")];
  return new Promise((done) => {
    let c;
    // Not detached: a detached Windows PowerShell has no console and can stop before it runs anything.
    // This starter only hands the helper to Windows and ends, and the app waits for it.
    try { c = spawnImpl(psExe(env), ps, { stdio: "ignore", windowsHide: true, env: psEnv(env) }); } catch { done(false); return; }
    const t = setTimeout(() => done(true), waitMs);
    t.unref?.();
    c.on?.("error", () => { clearTimeout(t); done(false); });
    c.on?.("exit", (code) => { clearTimeout(t); done(code === 0); });
    c.unref?.();
  });
}
