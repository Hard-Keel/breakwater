// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Breakwater: the app's main process. It lives in the system tray, checks once a day, and speaks up only
// when something changes. The window's X hides it to the tray; Quit in the tray menu (or the setting that
// makes X quit) closes it for real. It changes nothing on its own: the only changes are ones the person
// presses a button for, like ending a program, and most buttons just open the right Windows page.
import { app, BrowserWindow, Tray, Menu, nativeImage, ipcMain, Notification, shell, screen, dialog } from "electron";
import { writeFile } from "node:fs/promises";
import { reportHtml } from "./engine/export.mjs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { runBreakwater, APP_VERSION, plainSkipped, overallProgress } from "./engine/checks.mjs";
import { homeRanges } from "./engine/network.mjs";
import { loadThreats } from "./engine/threats.mjs";
import { trayStatus, findingKey, lightFor } from "./engine/tray.mjs";
import { whatChanged, currentChanges } from "./engine/changes.mjs";
import { tierOf } from "./engine/score.mjs";
import { loadSettings as loadSharing, saveSettings as saveSharing, buildReport, sendReport } from "./engine/telemetry.mjs";
import { cleanSettings, closeAction, checkDue, readJson, writeJson, DEFAULT_SETTINGS } from "./engine/app-state.mjs";
import { watchSample, updateSessions } from "./engine/listening.mjs";
import { keystrokeFindings } from "./engine/keystroke.mjs";
import { startWatch, programBook } from "./engine/watch-windows.mjs";
import { describeProgram, nameServers, startupFor, retitle, threatRecord } from "./engine/investigate.mjs";
import { auditSteps, auditSummary, auditNeeded } from "./engine/audit.mjs";
import { compromiseSigns, recoverySteps, recoveryProgress, cleanSiteName } from "./engine/recovery.mjs";
import { habitTips, pickTip, laterUntil } from "./engine/habits.mjs";
import { carryLogins, networkView } from "./engine/home.mjs";
import { reportCard, addToHistory } from "./engine/report-card.mjs";
import { setDiagFile, diag } from "./engine/diag.mjs";
import { release } from "node:os";
import { spawn } from "node:child_process";
import { waysToFix, pageFor, fixScript, elevated, fixSaid, FIX_WAIT_MS } from "./engine/fixes.mjs";
import { runPs } from "./engine/powershell.mjs";
import { loadFeed, activeEntries, cleanMemory, dayOf, noteShown, noteAllowed, herdReport, herdHash } from "./engine/herd.mjs";
import { herdSample, addToOutbox, signedFeed, testEntry } from "./engine/herd-run.mjs";
import { sendTurn, afterSend, firstSendDelayMs, HERD_SEND_LIVE, SEND_EVERY_MINUTES } from "./engine/herd-client.mjs";
import { trustedKeys, requirePq, TEST_BUILD, TEST_KEY } from "./engine/herd-keys.mjs";
import { mkdirSync, writeFileSync, rmSync, readFileSync } from "node:fs";
import { createUpdater, installArgs } from "./engine/updater.mjs";
import { isMachineCopy, createMachineUpdater, createMover, moveScript, machineExePath, startRelaunchHelper, elevatedRun, updateNow, launchCheck } from "./engine/machine-update.mjs";
import { RELEASE_KEYS } from "./engine/release-keys.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
// Check reports go to Hard Keel's herd server (herd.hardkeel.com/v1/report), only while sharing is on.
const REPORTS_LIVE = true;
const SITE = "https://hardkeel.com";
const SITE_PAGES = { home: "/", breakwater: "/breakwater/" };

app.setAppUserModelId("com.hardkeel.breakwater");
app.setName("Breakwater");

const file = (name) => join(app.getPath("userData"), name);
const START_HIDDEN = process.argv.includes("--hidden") || relaunchedHidden();
/** After an update installed from the tray, the new copy starts quietly in the tray too. The note is used once. */
function relaunchedHidden() {
  const f = file(join("updates", "relaunch.json"));
  try {
    const j = JSON.parse(readFileSync(f, "utf8"));
    rmSync(f, { force: true });
    return Array.isArray(j.args) && j.args.includes("--hidden") && Date.now() - j.at < 15 * 60_000;
  } catch { return false; }
}
// A plain log of what ran and what failed, for when something doesn't load. Stays on this computer.
setDiagFile(file("diagnostics.txt"));
diag("start", `Breakwater ${APP_VERSION} on ${process.platform} ${release()} (${process.arch}), Electron ${process.versions.electron}, ${app.isPackaged ? "installed copy" : "from source"}`);
process.on("uncaughtException", (e) => diag("error", `uncaught: ${e?.stack || e}`));
process.on("unhandledRejection", (e) => diag("error", `unhandled: ${e?.stack || e}`));
// Every door from the windows writes its failures to the log, so a page that comes up empty says why.
const handle = ipcMain.handle.bind(ipcMain);
ipcMain.handle = (channel, fn) => handle(channel, async (...a) => {
  try { return await fn(...a); } catch (e) { diag("error", `${channel} failed: ${e?.stack || e}`); throw e; }
});
const threats = loadThreats();
let settings = cleanSettings(readJson(file("settings.json"), {}));
let last = readJson(file("last-check.json"), null);
let history = readJson(file("history.json"), { fixed: [] });
let snoozed = new Set(readJson(file("known.json"), []).filter((k) => typeof k === "string"));
let ui = readJson(file("ui.json"), {});
let grades = readJson(file("grades.json"), []); // the report card over time; stays on this computer
let running = false, testLogins = false, skipNetwork = false, runStartedAt = null, scanAreas = {}, scanWithNetwork = false, lastError = "", lastChanges = currentChanges(readJson(file("changes.json"), null));
let quitting = false;
let win = null, popup = null, tray = null;
let updater = null; // automatic updates, set up below
// The listening watch: runs all the time on Windows. Its log stays on this computer.
const LOG_KEEP = 300;
let watch = { on: false, at: null, live: [], findings: [] };
// Herd protection: the signed list of what other Breakwater users flagged. Compared here; nothing is asked of a server.
let herd = { ok: false, why: "none", issued: null, pqChecked: false, count: 0, active: new Map(), watch: new Set(), findings: [], seenPids: new Set(), seenConns: new Set(), queue: [], showing: null, test: null };
let herdMemory = cleanMemory(readJson(join(app.getPath("userData"), "herd", "memory.json"), {}));
let herdWin = null;
/** Findings that come from watching all the time: the listening watch and the herd list. */
const live = () => [...watch.findings, ...herd.findings];
let listenLog = readJson(file("listening.json"), { open: {}, closed: [] });
let programs = null;
let announced = new Set();
let lastSample = null, lastServers = {}, watchStarted = null;
// Fixes Breakwater made since the last scan: shown as done until the next scan confirms them.
let fixedNow = new Set();
const threatSeen = new Map(); // flagged programs since the last report, by finding key
// The checkup and the recovery walk-through: answers and ticks stay on this computer, never shared.
let journal = readJson(file("journal.json"), {});
if (!journal.installedAt) { journal.installedAt = new Date().toISOString(); writeJson(file("journal.json"), journal); }
journal.audit ||= { step: 0, answers: {}, last: null };
journal.recovery ||= { raised: false, raisedAt: null, done: {}, extra: [], dismissed: [] };
journal.habits ||= { current: null, later: {}, off: [] };
const saveJournal = () => writeJson(file("journal.json"), journal);
let popupHiddenAt = 0; // clicking the icon blurs the open list first; don't reopen it on the same click

const icon = (light) => nativeImage.createFromPath(join(HERE, "assets", "tray", `tray-${light}.png`));

// ---------- status ----------

/** Everything the checkup and the recovery walk-through look at. */
function picture() {
  const all = [...(last?.findings || []).map(explain), ...live()];
  return { all, findings: all.map((f) => ({ key: findingKey(f), ruleId: f.ruleId, title: f.title, light: lightFor(f), about: f.about || null })) };
}

/** Brings the walk-through up by itself when the signs say someone got in, once per set of signs. */
function maybeRaise() {
  const cs = compromiseSigns({ findings: picture().findings, changes: lastChanges });
  if (!cs.suspected || journal.recovery.raised) return;
  if (cs.signs.every((x) => journal.recovery.dismissed.includes(x.key))) return;
  journal.recovery = { ...journal.recovery, raised: true, raisedAt: new Date().toISOString() };
  saveJournal();
  if (Notification.isSupported()) {
    const n = new Notification({ title: "Breakwater: someone may have got into this computer", body: "Open Breakwater. It will walk you through what to do, one step at a time.", icon: join(HERE, "build", "icon.png") });
    n.on("click", () => showMain());
    n.show();
  }
}

/** The report card for a set of findings, with this computer's habits and the person's checkup answers. */
function cardFor(findings) {
  return reportCard({ findings, networkOn: settings.homeNetwork, networkRead: !!last?.homeNet,
    tips: habitTips(last?.habits, { answers: journal.audit.answers }), answers: journal.audit.answers, habitsKnown: !!last?.habits });
}

function status({ limit } = {}) {
  const pic = picture();
  const all = pic.all;
  const byKey = new Map(all.map((f) => [findingKey(f), f]));
  const s = trayStatus(last, { snoozed: quietKeys(), threatsUpdated: threats.updated, limit, live: live() });
  s.items = s.items.map((i) => { const f = byKey.get(i.key); return { ...i, title: f?.title || i.title, about: f?.about || null, kind: f?.kind || null, ways: f ? waysToFix(f) : null, fixed: fixedNow.has(i.key) }; });
  const report = { now: [], soon: [], fyi: [] };
  for (const f of all) {
    const t = tierOf(f);
    report[t === "exposed" ? "now" : t === "hardening" ? "soon" : "fyi"].push({ key: findingKey(f), tier: t, title: f.title, fix: f.fix, about: f.about || null, kind: f.kind || null, light: lightFor(f), known: snoozed.has(findingKey(f)), ways: waysToFix(f), fixed: fixedNow.has(findingKey(f)), net: f.area === "network" || /^net-/.test(f.ruleId || "") });
  }
  return {
    herd: { ok: herd.ok, why: herd.why, issued: herd.issued, paused: !!herd.paused, count: herd.count, testBuild: TEST_BUILD, pqChecked: herd.pqChecked,
      test: herd.test ? { name: herd.test.program?.name || null, signed: herd.test.program?.signature === "Valid", level: herd.test.level || null, address: !!herd.test.address } : null,
      outbox: (readJson(herdFile("outbox.json"), []) || []).length, asksToday: herdMemory.days[dayOf()] || 0 },
    ...s, running, runStartedAt, progress: running ? overallProgress(scanAreas, scanWithNetwork) : null, error: lastError, version: APP_VERSION,
    update: updater ? { ...updater.state(), ...(mover ? mover.state() : {}) } : null,
    finishedAt: last?.finishedAt || null,
    report, good: last?.good || [], skipped: plainSkipped(last?.skipped),
    defender: last?.defender || null,
    changes: lastChanges,
    readProblem: !!last?.skipped?.some((x) => x.target === "This computer" && /didn't answer/.test(x.reason || "")),
    listening: { on: watch.on, at: watch.at, windows: process.platform === "win32", waitingSince: watchStarted, live: watch.live.map(liveLight), log: listenLog.closed.slice(-20).reverse() },
    audit: (() => {
      const steps = auditSteps({ findings: pic.findings, defender: last?.defender || null, changes: lastChanges, log: listenLog.closed });
      return { steps, step: journal.audit.step, answers: journal.audit.answers, last: journal.audit.last, summary: auditSummary(steps, journal.audit.answers),
        needed: last ? auditNeeded({ findings: pic.findings, changes: lastChanges, installedAt: journal.installedAt, lastAudit: journal.audit.last }) : null };
    })(),
    recovery: (() => {
      const parts = recoverySteps(journal.recovery.extra);
      return { ...compromiseSigns({ findings: pic.findings, changes: lastChanges }), raised: journal.recovery.raised, parts, done: journal.recovery.done, progress: recoveryProgress(parts, journal.recovery.done) };
    })(),
    network: (() => {
      const v = settings.homeNetwork && last?.homeNet ? networkView({ ...last, findings: pic.all }, { lightOf: lightFor, keyOf: findingKey }) : { devices: [], general: [] };
      return { on: settings.homeNetwork, read: !!last?.homeNet, ...v, testedAt: last?.homeNet?.loginsTestedAt || null, testing: running && testLogins, skipped: running && skipNetwork };
    })(),
    card: (() => {
      if (!last) return null;
      const c = cardFor(pic.all);
      const tips = habitTips(last?.habits, { answers: journal.audit.answers });
      for (const p of Object.values(c.parts)) for (const x of p.items || []) {
        if (x.kind === "finding") x.key = findingKey(x);
        if (x.kind === "tip") { const t = tips.find((y) => y.id === x.id); x.why = t?.why; x.how = t?.how; x.acts = t?.acts || []; }
      }
      return { ...c, history: grades.slice(-30) };
    })(),
    habits: (() => {
      const tips = habitTips(last?.habits, { answers: journal.audit.answers });
      const tip = pickTip(tips, journal.habits, { installedAt: journal.installedAt, red: pic.findings.some((f) => f.light === "red"), recovery: journal.recovery.raised, on: settings.habitTips });
      if (tip && journal.habits.current !== tip.id) { journal.habits.current = tip.id; saveJournal(); }
      return { tip, off: tips.filter((t) => journal.habits.off.includes(t.id)).map((t) => ({ id: t.id, title: t.title })) };
    })(),
    scanPrefs: journal.scan || {},
    settings, sharing: { share: sharing().share, firstRunSeen: sharing().firstRunSeen, live: REPORTS_LIVE },
  };
}
const sharing = () => loadSharing(file("sharing.json"));

function refresh() {
  maybeRaise();
  const s = trayStatus(last, { snoozed: quietKeys(), threatsUpdated: threats.updated, live: live() });
  const light = running && !last ? "yellow" : s.light;
  if (tray) {
    tray.setImage(icon(light));
    tray.setToolTip(running ? "Breakwater: checking now" : `Breakwater: ${s.label}`);
    tray.setContextMenu(trayMenu());
  }
  for (const w of [win, popup]) if (w && !w.isDestroyed()) w.webContents.send("status:changed");
}

// ---------- the check ----------

async function runCheck() {
  if (running) return;
  running = true; runStartedAt = new Date().toISOString(); lastError = ""; refresh();
  try {
    const sel = { pc: true, browsers: true };
    // Factory passwords are tried only in a scan the person pressed, never in the quiet scans Breakwater runs on its own.
    if (settings.homeNetwork && !skipNetwork) { sel.ownNetwork = true; sel.network = { ranges: homeRanges().map((r) => r.cidr), verifyLogins: testLogins === true }; }
    const started = Date.now();
    diag("check", `starting a check${sel.ownNetwork ? " (with the home network)" : ""}`);
    scanAreas = {}; scanWithNetwork = !!sel.ownNetwork;
    let sentAt = 0;
    const emit = (e) => {
      if (e?.type !== "progress" || !e.area) return;
      scanAreas[e.area] = e;
      if (Date.now() - sentAt < 800 && e.state !== "done") return;
      sentAt = Date.now();
      for (const w of [win, popup]) if (w && !w.isDestroyed()) w.webContents.send("status:changed");
    };
    const result = await runBreakwater(sel, { threats, logPath: file("activity.log"), emit });
    diag("check", `finished in ${((Date.now() - started) / 1000).toFixed(1)}s: ${result.findings.length} findings, ${(result.good || []).length} things fine, ${(result.checked || []).length} checked${result.skipped?.length ? `; skipped: ${result.skipped.map((x) => `${x.target} (${x.reason})`).join("; ")}` : ""}`);
    if (result.diskRead) diag("check", `drive encryption read: ${result.diskRead.raw}${result.diskRead.home ? " (Home edition)" : ""}; VeraCrypt signs: ${result.diskRead.veracrypt || "none"}`);
    if (result.defaultBrowserReads) diag("check", `default browser: ${Object.entries(result.defaultBrowserReads).filter(([, v]) => v).map(([k, v]) => `${k}=${v}`).join(", ") || "no place named one"}`);
    const prev = last;
    if (result.homeNet) {
      const carry = carryLogins(prev, result);
      result.findings.push(...carry.add);
      result.homeNet.loginsTestedAt = carry.testedAt;
    }
    const c = whatChanged(prev, result, history, threats);
    last = result; history = c.history; lastChanges = { at: result.finishedAt, alerts: c.alerts, fixed: c.fixed };
    // Something fixed that the person had marked "I know" is gone for good: forget the mark.
    const open = new Set(result.findings.map(findingKey));
    fixedNow = new Set(); // this scan says for itself what's fixed
    snoozed = new Set([...snoozed].filter((k) => open.has(k)));
    writeJson(file("last-check.json"), last);
    writeJson(file("history.json"), history);
    writeJson(file("changes.json"), lastChanges);
    writeJson(file("known.json"), [...snoozed]);
    grades = addToHistory(grades, cardFor([...result.findings, ...live()]), result.finishedAt);
    writeJson(file("grades.json"), grades);
    if (settings.notify) announce(c.alerts.filter((a) => a.light));
    const share = sharing().share;
    for (const f of result.findings) explain(f);
    if (REPORTS_LIVE && share) {
      const { installId } = sharing();
      sendReport(buildReport(result, { appVersion: APP_VERSION, os: process.platform, programs: [...threatSeen.values()] }), { share, installId, countPath: file("sharing-sends.json") })
        .then((r) => { if (!r.sent && r.reason !== "today's reports are sent") diag("sharing", `the check report wasn't sent: ${r.reason || "the server said no"}`); })
        .catch(() => {});
    }
    threatSeen.clear();
  } catch (e) {
    lastError = "The scan didn't finish. Breakwater will try again later.";
    diag("error", `the check stopped: ${e?.stack || e}`);
  } finally {
    running = false; testLogins = false; skipNetwork = false; refresh();
  }
}

function announce(alerts) {
  if (!alerts.length || !Notification.isSupported()) return;
  const title = alerts.length === 1 ? alerts[0].title : `${alerts.length} things changed on your home`;
  const body = alerts.length === 1 ? "Open Breakwater to see what to do." : alerts.slice(0, 3).map((a) => a.title).join("\n");
  const n = new Notification({ title: `Breakwater: ${title}`.slice(0, 120), body: body.slice(0, 250), icon: join(HERE, "build", "icon.png") });
  n.on("click", () => showMain());
  n.show();
}

// ---------- the listening watch ----------

/** What Breakwater found out about the program behind a finding or a live app, in plain words, or null. */
function lookInto(path, kind) {
  if (!path || !programs) return null;
  const info = programs.info(path) || { path };
  const lower = path.toLowerCase();
  const pid = lastSample?.procs.find((p) => String(p.path || "").toLowerCase() === lower)?.pid;
  const servers = nameServers(lastServers[lower] || [], lastSample?.dns || []);
  const d = { ...info, pid, servers, startup: startupFor(path, last?.snapshot?.startup) };
  return { d, about: describeProgram(d, threats, { kind }) };
}

/** A finding with its program looked into: a plain account, a better title, and a threat record for later. */
function explain(f) {
  const x = lookInto(f.path, f.kind);
  if (!x) return f;
  const rec = threatRecord(x.d, x.about, f.ruleId);
  if (rec) threatSeen.set(findingKey(f), rec);
  return { ...f, about: x.about, pid: x.d.pid, title: retitle(f, x.about) || f.title };
}

/** The light for one app on the mic or camera: what its finding says, or green when it's quiet or expected. */
function liveLight(l) {
  const f = watch.findings.find((x) => x.target === l.label);
  const x = lookInto(l.path, l.kind);
  return { ...l, about: f?.about || x?.about || null, light: f ? lightFor(f) || "yellow" : l.expected || !l.servers.length ? "green" : "yellow" };
}

function onSample(sample) {
  const sigs = programs.signatures(), caps = programs.caps();
  const r = watchSample(sample, { threats, signatures: sigs });
  lastSample = sample; lastServers = r.serversByPath;
  const keys = keystrokeFindings(r.online, { signatures: sigs, caps });
  const findings = [...r.findings, ...keys].map(explain);
  const before = JSON.stringify([watch.findings.map(findingKey), watch.live.map((l) => [l.kind, l.label])]);
  watch = { on: true, at: sample.at, live: r.live, findings };

  const s = updateSessions(listenLog.open, r, sample.at);
  const changedLog = s.closed.length || Object.keys(s.open).length !== Object.keys(listenLog.open).length;
  listenLog = { open: s.open, closed: [...listenLog.closed, ...s.closed].slice(-LOG_KEEP) };
  if (changedLog) writeJson(file("listening.json"), listenLog);

  // Speak up once per thing per run of the app, and only for red or yellow.
  const fresh = findings.filter((f) => lightFor(f) && !announced.has(findingKey(f)) && !snoozed.has(findingKey(f)));
  fresh.forEach((f) => announced.add(findingKey(f)));
  if (settings.notify && fresh.length) announce(fresh.map((f) => ({ title: f.title, light: lightFor(f) })));

  const wanted = [...r.online.map((p) => p.path), ...(last?.findings || []).map((f) => f.path).filter(Boolean), ...sample.consent.filter((c) => c.nonPackaged).map((c) => String(c.app).replace(/#/g, "\\"))];
  programs.want(wanted).then((learned) => { if (learned) writeJson(file("programs.json"), programs.save()); }).catch(() => {});

  const herdBefore = herd.findings.map(findingKey).join();
  try { herdCheck(sample); } catch (e) { diag("herd", `the herd check failed: ${e?.stack || e}`); }
  if (JSON.stringify([findings.map(findingKey), r.live.map((l) => [l.kind, l.label])]) !== before || herd.findings.map(findingKey).join() !== herdBefore) refresh();
}

// ---------- herd protection ----------

const herdFile = (name) => join(app.getPath("userData"), "herd", name);

/** Reads the herd list saved on this computer and keeps what's in force. */
function loadHerd() {
  const r = loadFeed(join(app.getPath("userData"), "herd"), trustedKeys(), { requirePq: requirePq() });
  const active = r.ok ? activeEntries(r.feed) : new Map();
  const watchSet = new Set(r.ok && !r.feed.paused ? r.feed.watch.map((w) => `${w.kind}|${w.hash}`) : []);
  if (r.ok || r.why !== herd.why) diag("herd", r.ok ? `list from ${r.feed.issued || "an unknown time"}: ${active.size} in force${r.feed.paused ? " (paused by Hard Keel)" : ""}${r.pqChecked ? "" : "; post-quantum signature not checked in this test copy"}` : r.why === "none" ? "no herd list yet" : `herd list refused: ${r.why}`);
  herd = { ...herd, ok: r.ok, why: r.why || "", issued: r.feed?.issued || null, paused: !!r.feed?.paused, pqChecked: !!r.pqChecked, count: active.size, active, watch: watchSet };
  if (lastSample) herdCheck(lastSample);
  refresh();
}

/** One watch reading against the list: yellow lines, pop-ups, and what could be reported. */
function herdCheck(sample) {
  const on = settings.herd !== false;
  const active = on ? herd.active : new Map(), watchSet = on ? herd.watch : new Set();
  // Breakwater never judges itself: a bad list must not be able to stop the thing that shows the warnings.
  const self = process.execPath.toLowerCase();
  const procs = (sample.every?.length ? sample.every : sample.procs).filter((p) => String(p.path || "").toLowerCase() !== self);
  const flaggedPaths = new Set([...(last?.findings || []), ...watch.findings].map((f) => String(f.path || "").toLowerCase()).filter(Boolean));
  const r = herdSample({ ...sample, procs }, { active, watch: watchSet, memory: herdMemory, info: (p) => programs?.info(p), seenPids: herd.seenPids, seenConns: herd.seenConns, flaggedPaths, installedAt: journal.installedAt });
  // A program still waiting for its fingerprint hasn't been checked yet, so its start still counts as the moment.
  const waiting = new Set(r.want.map((p) => String(p).toLowerCase()));
  herd.seenPids = new Set(procs.filter((p) => !waiting.has(String(p.path || "").toLowerCase())).map((p) => p.pid));
  herd.seenConns = new Set((sample.conns || []).map((c) => `${c.pid}|${c.remote}`));
  herd.findings = r.findings;
  if (r.want.length && programs) programs.want(r.want).then((learned) => { if (learned) { writeJson(file("programs.json"), programs.save()); if (lastSample) herdCheck(lastSample); } }).catch(() => {});
  if (r.reports.length) keepReports(r.reports);
  for (const p of r.popups) herdPopup(p);
}

function keepReports(reports) {
  if (!sharing().share) return; // sharing off: nothing is kept to send
  // Kept here; herdSend() sends them a few times a day at most.
  writeJson(herdFile("outbox.json"), addToOutbox(readJson(herdFile("outbox.json"), []), reports));
}

/**
 * Sends the herd outbox when a send is due: at most 3 times a day, 6 or more hours apart, only while
 * sharing is on. A failure waits quietly for the next turn. The herd list itself is not downloaded here.
 */
let herdSending = false;
async function herdSend() {
  if (!HERD_SEND_LIVE || herdSending) return;
  herdSending = true;
  try {
    const r = await sendTurn({ state: readJson(herdFile("send.json"), {}), outbox: readJson(herdFile("outbox.json"), []), share: sharing().share });
    writeJson(herdFile("send.json"), r.state);
    if (r.sent) { writeJson(herdFile("outbox.json"), afterSend(readJson(herdFile("outbox.json"), []), r.sentReports)); diag("herd", `sent ${r.sent} herd report${r.sent === 1 ? "" : "s"}`); }
  } catch (e) {
    diag("herd", `herd sending stopped: ${e?.message || e}`);
  } finally { herdSending = false; }
}

const saveHerdMemory = () => writeJson(herdFile("memory.json"), herdMemory);

/** A question or a stop. A stop ends the program first; a question waits for the person. */
function herdPopup(p) {
  herdMemory = noteShown(herdMemory, p.entry, p.level);
  saveHerdMemory();
  let stopped = null;
  if (p.level === "block") {
    try { process.kill(p.pid); stopped = true; diag("herd", `stopped a program the herd list blocks (${p.name})`); }
    catch (e) { stopped = false; diag("herd", `couldn't stop a program the herd list blocks: ${e.code || e.message}`); }
  } else diag("herd", `asking about a program on the herd list (${p.name})`);
  herd.queue.push({ ...p, stopped, id: `${p.entry.kind}|${p.entry.hash}|${Date.now()}` });
  showHerdPopup();
}

function showHerdPopup() {
  if (herd.showing || !herd.queue.length) return;
  herd.showing = herd.queue.shift();
  if (!herdWin || herdWin.isDestroyed()) {
    const { workArea: wa } = screen.getPrimaryDisplay();
    const w = 440, h = 300;
    herdWin = new BrowserWindow({
      width: w, height: h, x: Math.round(wa.x + (wa.width - w) / 2), y: Math.round(wa.y + (wa.height - h) / 3), show: false, frame: false, resizable: false,
      minimizable: false, maximizable: false, fullscreenable: false, skipTaskbar: false, alwaysOnTop: true, backgroundColor: "#0f151b", title: "Breakwater", webPreferences: SECURE,
    });
    guard(herdWin);
    herdWin.on("closed", () => { herdWin = null; if (herd.showing) { herd.showing = null; showHerdPopup(); } });
    herdWin.loadFile(join(HERE, "ui", "herd.html"));
    herdWin.once("ready-to-show", () => { herdWin.show(); herdWin.focus(); });
  } else { herdWin.webContents.send("status:changed"); herdWin.show(); herdWin.focus(); }
}

function startListening() {
  if (process.platform !== "win32") return;
  try {
    programs = programBook(readJson(file("programs.json"), {}));
    watchStarted = new Date().toISOString();
    startWatch(onSample);
  } catch (e) { diag("error", `the listening watch didn't start: ${e?.stack || e}`); }
  try { loadHerd(); setInterval(loadHerd, 15 * 60 * 1000).unref?.(); } catch (e) { diag("herd", `the herd list didn't load: ${e?.stack || e}`); }
  if (HERD_SEND_LIVE) { setTimeout(herdSend, firstSendDelayMs()).unref?.(); setInterval(herdSend, SEND_EVERY_MINUTES * 60_000).unref?.(); }
}

function maybeCheck() {
  if (checkDue(last)) runCheck();
  else refresh(); // the light can turn yellow with age alone
}

// ---------- windows ----------

const SECURE = { preload: join(HERE, "preload.cjs"), sandbox: true, contextIsolation: true, nodeIntegration: false, spellcheck: false };

function guard(w) {
  // The windows show Breakwater's own pages only. Links go to the default browser, and only to hardkeel.com.
  w.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  w.webContents.on("will-navigate", (e) => e.preventDefault());
  // A page's own errors go to the log too.
  w.webContents.on("console-message", (e, level, message, line, source) => {
    const lv = typeof e?.level === "string" ? e.level : level, msg = e?.message ?? message;
    if (lv === "error" || lv === 3 || lv === "warning" || lv === 2) diag("page", `${msg} (${String(e?.sourceId ?? source ?? "").split(/[\\/]/).pop()}:${e?.lineNumber ?? line ?? ""})`);
  });
  w.webContents.on("render-process-gone", (_e, d) => diag("error", `a window stopped: ${d?.reason} (code ${d?.exitCode})`));
  w.webContents.on("preload-error", (_e, path, err) => diag("error", `the window's bridge didn't load: ${err?.stack || err}`));
  w.webContents.on("did-fail-load", (_e, code, desc) => diag("error", `a page didn't load: ${desc} (${code})`));
}

/** Marked "I know", or fixed since the last scan: neither lights the tray. */
const quietKeys = () => new Set([...snoozed, ...fixedNow]);
/** The tray's Scan now opens the window on the scan, so the same questions come first. */
function scanFromTray() {
  showMain();
  const send = () => { if (win && !win.isDestroyed()) win.webContents.send("scan:start"); };
  if (win.webContents.isLoading()) win.webContents.once("did-finish-load", send); else send();
}
/** Opens the window on one of its pages, from the tray's menu. */
function goFromTray(page) {
  showMain();
  const send = () => { if (win && !win.isDestroyed()) win.webContents.send("page:go", page); };
  if (win.webContents.isLoading()) win.webContents.once("did-finish-load", send); else send();
}
function showMain() {
  if (popup && !popup.isDestroyed()) popup.hide();
  if (win && !win.isDestroyed()) { if (win.isMinimized()) win.restore(); win.show(); win.focus(); return; }
  win = new BrowserWindow({
    width: 1040, height: 700, minWidth: 900, minHeight: 600, show: false, title: "Breakwater",
    backgroundColor: "#0a0e12", icon: join(HERE, "build", "icon.png"), autoHideMenuBar: true, webPreferences: SECURE,
    titleBarStyle: "hidden", titleBarOverlay: { color: "#0f151b", symbolColor: "#c9d2d9", height: 38 },
  });
  win.removeMenu();
  guard(win);
  win.loadFile(join(HERE, "ui", "index.html"));
  win.once("ready-to-show", () => { win.show(); win.focus(); });
  win.on("close", (e) => {
    if (closeAction(settings, { quitting }) === "quit") { if (!quitting) app.quit(); return; }
    e.preventDefault();
    win.hide();
    if (!ui.trayHintShown && Notification.isSupported()) {
      new Notification({ title: "Breakwater is still running", body: "It keeps watch from the tray. To quit, right-click the icon and choose Quit Breakwater.", icon: join(HERE, "build", "icon.png") }).show();
      ui.trayHintShown = true; writeJson(file("ui.json"), ui);
    }
  });
}

function popupBounds(h) {
  const w = 360;
  const b = tray.getBounds();
  const { workArea: wa } = screen.getDisplayMatching(b.width ? b : { x: 0, y: 0, width: 1, height: 1 });
  const x = Math.round(Math.min(Math.max((b.x || wa.x + wa.width) + b.width / 2 - w / 2, wa.x + 8), wa.x + wa.width - w - 8));
  const below = b.y < wa.y + wa.height / 2; // taskbar at the top of the screen
  const y = Math.round(below ? wa.y + 8 : wa.y + wa.height - h - 8);
  return { x, y, width: w, height: h };
}

function togglePopup() {
  if (popup && !popup.isDestroyed() && popup.isVisible()) { popup.hide(); return; }
  if (Date.now() - popupHiddenAt < 250) return;
  if (!popup || popup.isDestroyed()) {
    popup = new BrowserWindow({
      width: 360, height: 300, show: false, frame: false, resizable: false, movable: false, minimizable: false, maximizable: false,
      fullscreenable: false, skipTaskbar: true, alwaysOnTop: true, backgroundColor: "#0f151b", title: "Breakwater", webPreferences: SECURE,
    });
    guard(popup);
    popup.on("blur", () => { popup.hide(); popupHiddenAt = Date.now(); });
    popup.loadFile(join(HERE, "ui", "tray.html"));
    popup.once("ready-to-show", () => { popup.setBounds(popupBounds(popup.getBounds().height)); popup.show(); popup.focus(); });
    return;
  }
  popup.setBounds(popupBounds(popup.getBounds().height));
  popup.webContents.send("status:changed");
  popup.show(); popup.focus();
}

function trayMenu() {
  return Menu.buildFromTemplate([
    { label: "Open Breakwater", click: showMain },
    { label: running ? "Scanning now…" : "Scan now", enabled: !running, click: () => scanFromTray() },
    { label: "I think I've been hacked", click: () => goFromTray("recovery") },
    { type: "separator" },
    { label: "Quit Breakwater", click: () => { quitting = true; app.quit(); } },
  ]);
}

function applyLoginItem() {
  // Only an installed copy registers itself; a copy run from source would register the bare runtime.
  if (!app.isPackaged || process.platform === "darwin") return;
  app.setLoginItemSettings({ openAtLogin: settings.startWithWindows, args: ["--hidden"] });
}

// ---------- the doors the windows can use ----------

// The herd pop-up: what it shows, and the person's answer.
ipcMain.handle("herd:current", () => {
  const p = herd.showing;
  if (!p) return null;
  return { level: p.level, name: p.name, server: p.server || null, why: p.why, stopped: p.stopped, test: !!p.entry.test };
});
ipcMain.handle("herd:size", (_e, h) => {
  if (!herdWin || herdWin.isDestroyed() || !Number.isFinite(h)) return;
  herdWin.setContentSize(440, Math.max(160, Math.min(420, Math.round(h))));
});
ipcMain.handle("herd:answer", (_e, choice) => {
  const p = herd.showing;
  if (!p) return false;
  if (choice === "allow") {
    herdMemory = noteAllowed(herdMemory, p.entry); saveHerdMemory();
    keepReports([herdReport({ kind: p.entry.kind, hash: p.entry.hash, verdict: "allowed", installedAt: journal.installedAt })].filter(Boolean));
    diag("herd", `allowed ${p.name}; Breakwater won't warn about it again`);
  } else if (choice === "stop" && p.level === "ask") {
    const same = (lastSample?.every || lastSample?.procs || []).some((x) => x.pid === p.pid && String(x.path || "").toLowerCase() === String(p.path || "").toLowerCase());
    try { if (same || !lastSample) process.kill(p.pid); diag("herd", `stopped ${p.name} on the person's answer`); } catch (e) { diag("herd", `couldn't stop ${p.name}: ${e.code || e.message}`); }
  }
  herd.showing = null;
  if (herd.queue.length) showHerdPopup(); else herdWin?.close();
  if (lastSample) herdCheck(lastSample);
  refresh();
  return true;
});

// The herd test page, in test copies only: a pretend list signed with the test key, kept on this computer.
function writeTestFeed(entries) {
  mkdirSync(join(app.getPath("userData"), "herd"), { recursive: true });
  const f = signedFeed(entries, TEST_KEY);
  writeFileSync(herdFile("feed.json"), f.body);
  writeFileSync(herdFile("feed.sig.json"), JSON.stringify(f.sig));
  loadHerd();
}
ipcMain.handle("herd:test", async (_e, what, level) => {
  if (!TEST_BUILD) return null;
  const t = herd.test || (herd.test = { program: null, entries: [] });
  if (what === "pick") {
    const r = await dialog.showOpenDialog(win, { title: "Choose a program to test with", properties: ["openFile"], filters: [{ name: "Programs", extensions: ["exe"] }] });
    if (r.canceled || !r.filePaths[0]) return status().herd;
    const path = r.filePaths[0];
    if (programs) { await programs.want([path]); writeJson(file("programs.json"), programs.save()); }
    const i = programs?.info(path);
    t.program = { path, name: path.split(/[\\/]/).pop(), sha256: i?.sha256 || "", signature: i?.signature || "Unknown" };
    if (!t.program.sha256) { const { createHash } = await import("node:crypto"); const { readFile } = await import("node:fs/promises"); t.program.sha256 = createHash("sha256").update(await readFile(path)).digest("hex"); }
    return status().herd;
  }
  if (what === "program" && t.program && ["caution", "ask", "block"].includes(level)) {
    const id = `program|${herdHash("program", t.program.sha256)}`;
    delete herdMemory.allowed[id]; delete herdMemory.asked[id]; saveHerdMemory();
    herd.seenPids = new Set(); // a program already running counts as just started for the test
    t.entries = [...t.entries.filter((e) => e.kind !== "program"), testEntry("program", t.program.sha256, level)];
    t.level = level;
    writeTestFeed(t.entries);
  } else if (what === "address") {
    const c = (lastSample?.conns || []).find((x) => /^\d+\.\d+\.\d+\.\d+$/.test(x.remote) && !/^(10|127|192\.168|172\.(1[6-9]|2\d|3[01]))\./.test(x.remote));
    if (!c) return { ...status().herd, note: "No connection to the internet to test with right now. Open a web page, then try again." };
    t.entries = [...t.entries.filter((e) => e.kind !== "server-ip"), testEntry("server-ip", c.remote, "block", { reason: "server" })];
    t.address = true;
    writeTestFeed(t.entries);
  } else if (what === "clear") {
    for (const n of ["feed.json", "feed.sig.json", "memory.json", "outbox.json"]) rmSync(herdFile(n), { force: true });
    herdMemory = cleanMemory({}); herd.test = null; herd.findings = [];
    loadHerd();
  }
  return status().herd;
});

ipcMain.handle("status:get", (e) => status({ limit: e.sender === popup?.webContents ? 5 : Infinity }));
// The one scan. The window asks first whether to include the home network; pressing Scan is the person's
// go-ahead for everything in it, the factory password test included (unless it's off in Settings).
ipcMain.handle("scan:run", (_e, ask) => {
  if (running) return false;
  if (ask?.network === true && !settings.homeNetwork) { settings = cleanSettings({ ...settings, homeNetwork: true }); writeJson(file("settings.json"), settings); }
  skipNetwork = ask?.network === false;
  testLogins = ask?.network !== false && settings.homeNetwork && settings.factoryPasswords;
  runCheck(); return true;
});
ipcMain.handle("item:know", (_e, key, known) => {
  if (typeof key !== "string" || key.length > 300) return false;
  const f = [...(last?.findings || []), ...live()].find((x) => findingKey(x) === key);
  if (!f || lightFor(f) === "red") return false; // something that needs fixing now can't be waved off
  if (known === false) snoozed.delete(key); else snoozed.add(key);
  writeJson(file("known.json"), [...snoozed]); refresh();
  return true;
});
ipcMain.handle("settings:set", (_e, name, value) => {
  if (!Object.hasOwn(DEFAULT_SETTINGS, name) || typeof value !== "boolean") return false;
  settings = cleanSettings({ ...settings, [name]: value });
  writeJson(file("settings.json"), settings);
  if (name === "startWithWindows") applyLoginItem();
  if (name === "autoUpdate" && updater) {
    if (MACHINE) {
      // The system task does the updating, so turning it on or off needs administrator approval.
      updater.setAuto(value, runElevated).then(() => {
        settings = cleanSettings({ ...settings, autoUpdate: updater.state().auto });
        writeJson(file("settings.json"), settings);
        if (settings.autoUpdate) updater.check();
        refresh();
      });
    } else { updater.setAuto(value); if (value) updater.check(); }
  }
  if (name === "herd" && lastSample) { try { herdCheck(lastSample); } catch {} }
  refresh();
  return true;
});
ipcMain.handle("sharing:set", (_e, patch) => {
  const s = sharing();
  if (typeof patch?.share === "boolean") s.share = patch.share;
  if (patch?.firstRunSeen === true) s.firstRunSeen = true;
  saveSharing(file("sharing.json"), s);
  if (s.share === false) rmSync(herdFile("outbox.json"), { force: true }); // sharing off: what was waiting to go is dropped
  refresh();
  return true;
});
ipcMain.handle("window:open", () => { showMain(); return true; });
ipcMain.handle("scan:window", () => { scanFromTray(); return true; });
ipcMain.handle("popup:size", (_e, h) => {
  if (popup && !popup.isDestroyed() && Number.isFinite(h)) popup.setBounds(popupBounds(Math.round(Math.min(Math.max(h, 160), 560))));
  return true;
});
ipcMain.handle("site:open", (_e, page) => { if (Object.hasOwn(SITE_PAGES, page)) shell.openExternal(SITE + SITE_PAGES[page]); return true; });
// Buttons in the window. Most open the right Windows page; "end" stops one program, after the window asked.
const WINDOWS_PAGES = {
  "privacy-microphone": "ms-settings:privacy-microphone",
  "privacy-camera": "ms-settings:privacy-webcam",
  startup: "ms-settings:startupapps",
  scan: "windowsdefender://threat",
  defender: "windowsdefender://threatsettings",
  appbrowser: "windowsdefender://appbrowser",
  updates: "ms-settings:windowsupdate",
  lockscreen: "ms-settings:lockscreen",
  otherusers: "ms-settings:otherusers",
  bitwarden: "https://bitwarden.com/download/",
};
function targetOf(key) {
  const all = [...(last?.findings || []).map(explain), ...live()];
  const f = all.find((x) => findingKey(x) === key);
  if (f) return { path: f.path, about: f.about };
  const m = /^live\|([^|]+)\|(.*)$/.exec(key);
  const l = m && watch.live.find((x) => x.kind === m[1] && x.label === m[2]);
  return l ? { path: l.path, about: lookInto(l.path, l.kind)?.about } : null;
}
function findingOf(key) {
  return [...(last?.findings || []), ...live()].find((x) => findingKey(x) === key) || null;
}
/** Opens the Windows page for one finding. */
async function openPageFor(key) {
  const f = findingOf(key), pg = f && pageFor(f);
  if (!pg) return { said: "Breakwater doesn't know a Windows page for this one." };
  if (pg.uri) { await shell.openExternal(pg.uri); return { said: "Opened in Windows." }; }
  if (pg.veracrypt) {
    const err = await shell.openPath(join(process.env.ProgramFiles || "C:\\Program Files", "VeraCrypt", "VeraCrypt.exe"));
    return { said: err ? "Breakwater couldn't start VeraCrypt. Open it from the Start menu." : "Opened VeraCrypt." };
  }
  const exe = join(process.env.SystemRoot || "C:\\Windows", "System32", pg.exe);
  const c = /\.msc$/i.test(pg.exe) ? spawn(join(process.env.SystemRoot || "C:\\Windows", "System32", "mmc.exe"), [exe], { detached: true, stdio: "ignore" }) : spawn(exe, pg.args || [], { detached: true, stdio: "ignore" });
  c.on("error", (e) => diag("fix", `couldn't open ${pg.exe}: ${e.code || ""} ${e.message}`));
  c.unref();
  return { said: "Opened in Windows." };
}
/** Makes one change the person pressed "Fix it for me" for, after Windows' own prompt where it needs one. */
async function fixFor(key) {
  const f = findingOf(key), ways = f && waysToFix(f), script = f && fixScript(f.ruleId);
  if (!ways?.fix || !script || process.platform !== "win32") return { said: "Breakwater can't make this change itself. Use the other button to open the page in Windows." };
  diag("fix", `fix started for ${f.ruleId}`);
  const code = await new Promise((done) => {
    const c = runPs(ways.fix.admin ? elevated(script) : script, { what: "fix", quietExit: true });
    const t = setTimeout(() => { try { c.kill(); } catch {} done(-1); }, FIX_WAIT_MS);
    c.on("error", () => { clearTimeout(t); done(-1); });
    c.on("exit", (n) => { clearTimeout(t); done(n); });
  });
  diag("fix", `fix for ${f.ruleId} ended with ${code}`);
  if (code === 0) { fixedNow.add(key); refresh(); }
  return { said: fixSaid(code, f), fixed: code === 0 };
}
// A device's own admin page, in the default browser: only a device from the last check, on a home address.
const WEB_PORTS = [443, 80, 8443, 8080, 8000, 8888, 5000];
function adminPageOf(key) {
  const m = String(key).match(/^(?:dev\||[^|]+\|(?:.*?->\s*)?)(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?/);
  const d = m && last?.devices?.[m[1]];
  if (!d || !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(m[1])) return null;
  const open = d.open || [];
  const port = WEB_PORTS.includes(Number(m[2])) && open.includes(Number(m[2])) ? Number(m[2]) : WEB_PORTS.find((p) => open.includes(p));
  if (!port) return null;
  const tls = port === 443 || port === 8443;
  return `${tls ? "https" : "http"}://${m[1]}${port === (tls ? 443 : 80) ? "" : `:${port}`}/`;
}

ipcMain.handle("item:act", async (_e, id, key) => {
  if (id === "open" || id === "fixit") return id === "open" ? openPageFor(key) : fixFor(key);
  if (id === "adminpage") {
    const url = adminPageOf(key);
    if (!url) return { said: "Breakwater couldn't find a web page on that device." };
    await shell.openExternal(url);
    return { said: "Opened its admin page in your browser. If your browser warns about the certificate, that's normal for home devices you reach by address." };
  }
  if (Object.hasOwn(WINDOWS_PAGES, id)) { await shell.openExternal(WINDOWS_PAGES[id]); return { said: id === "bitwarden" ? "Opened Bitwarden's download page in your browser." : "Opened in Windows." }; }
  if (id === "screensaver") {
    // The classic Screen Saver Settings box, where the screen saver, Wait and the lock tick all live.
    const c = spawn(join(process.env.SystemRoot || "C:\\Windows", "System32", "control.exe"), ["desk.cpl,,@screensaver"], { detached: true, stdio: "ignore" });
    c.on("error", (e) => diag("fix", `couldn't open Screen saver settings: ${e.code || ""} ${e.message}`));
    c.unref();
    return { said: "Opened Screen saver settings." };
  }
  if (id === "downloads") { await shell.openPath(app.getPath("downloads")); return { said: "Opened your Downloads folder." }; }
  const t = targetOf(key);
  if (!t?.path) return { said: "Breakwater can't find that program any more." };
  if (id === "folder") { shell.showItemInFolder(t.path); return { said: "Opened its folder." }; }
  if (id === "end") {
    // Only the process that is this exact program right now, never a number that may since belong to another.
    const p = (lastSample?.procs || []).filter((x) => String(x.path || "").toLowerCase() === t.path.toLowerCase());
    if (!p.length) return { said: "It isn't running any more." };
    let ended = 0;
    for (const x of p) { try { process.kill(x.pid); ended++; } catch {} }
    return { said: ended ? `Ended ${t.about?.name || "it"}. If it comes back after a restart, turn it off in Startup apps too.` : "Windows didn't let Breakwater end it. Try Task Manager: right-click it and choose End task." };
  }
  return { said: "" };
});
ipcMain.handle("report:save", async () => {
  const target = win && !win.isDestroyed() ? win : undefined;
  const r = await dialog.showSaveDialog(target, { title: "Save a copy of Breakwater's list", defaultPath: join(app.getPath("documents"), `Breakwater ${new Date().toISOString().slice(0, 10)}.html`), filters: [{ name: "Web page", extensions: ["html"] }] });
  if (r.canceled || !r.filePath) return { said: "" };
  await writeFile(r.filePath, reportHtml(status(), { appVersion: APP_VERSION }));
  return { said: "Saved." };
});
// The checkup and the walk-through write only their own answers and ticks.
ipcMain.handle("journal:set", (_e, name, patch) => {
  const p = patch && typeof patch === "object" ? patch : {};
  if (name === "audit") {
    if (Number.isInteger(p.step) && p.step >= 0 && p.step < 40) journal.audit.step = p.step;
    if (typeof p.id === "string" && /^[a-z]{2,20}$/.test(p.id) && typeof p.answer === "string" && p.answer.length <= 40) journal.audit.answers = { ...journal.audit.answers, [p.id]: p.answer };
    if (p.finished === true) journal.audit.last = new Date().toISOString();
    if (p.restart === true) journal.audit = { step: 0, answers: {}, last: journal.audit.last };
  } else if (name === "recovery") {
    if (typeof p.id === "string" && /^[a-z0-9-]{2,40}$/.test(p.id)) journal.recovery.done = { ...journal.recovery.done, [p.id]: p.done === true };
    const site = cleanSiteName(p.add);
    if (p.add !== undefined && site && journal.recovery.extra.length < 40) journal.recovery.extra.push({ id: `mine-${Date.now().toString(36)}`, name: site });
    if (typeof p.remove === "string") journal.recovery.extra = journal.recovery.extra.filter((x) => x.id !== p.remove);
    if (p.raise === true) journal.recovery.raised = true;
    if (p.settled === true) {
      // "I've dealt with this": stays quiet for these signs, and comes back if new ones appear.
      journal.recovery.dismissed = [...new Set([...journal.recovery.dismissed, ...compromiseSigns({ findings: picture().findings, changes: lastChanges }).signs.map((x) => x.key)])].slice(-200);
      journal.recovery.raised = false;
    }
  } else if (name === "scan") {
    // "Just this computer" before a scan: the question about the home network waits a while before coming back.
    if (p.netNo === true) journal.scan = { ...(journal.scan || {}), netNo: new Date().toISOString() };
  } else if (name === "habits") {
    const ok = (x) => typeof x === "string" && /^[a-z]{2,20}$/.test(x);
    if (ok(p.later)) { journal.habits.later = { ...journal.habits.later, [p.later]: laterUntil() }; if (journal.habits.current === p.later) journal.habits.current = null; }
    if (ok(p.off)) { journal.habits.off = [...new Set([...journal.habits.off, p.off])]; if (journal.habits.current === p.off) journal.habits.current = null; }
    if (ok(p.back)) journal.habits.off = p.back === "all" ? [] : journal.habits.off.filter((x) => x !== p.back);
  } else return false;
  saveJournal();
  refresh();
  return true;
});
ipcMain.handle("log:open", () => { diag("app", "the log was opened from Settings"); shell.showItemInFolder(file("diagnostics.txt")); return true; });
ipcMain.handle("app:quit", () => { quitting = true; app.quit(); return true; });

// ---------- automatic updates ----------
// Installed copies only (engine/updater.mjs, engine/machine-update.mjs). Once a day Breakwater reads one
// small signed file from Hard Keel's downloads on GitHub, and only a release signed by Hard Keel's key
// counts. It installs silently when nobody is using it: no scan running, no window or question open.
// Then it comes back quietly in the tray. Quitting with an update waiting installs it too.
// Turned off, Settings only says that a newer version is out.
// - Installed for the whole computer (Program Files\Hard Keel\Breakwater): the system update task
//   downloads, checks and installs. Breakwater only starts the task when it's idle, then closes.
//   Turning updates off or on turns that task off or on, which asks for administrator approval.
// - Installed for one person (an older copy): it updates itself as before, and offers once to move to
//   Program Files, which needs administrator approval.
const MACHINE = app.isPackaged && process.platform === "win32" && !process.windowsStore && isMachineCopy(process.execPath);
updater = !(app.isPackaged && process.platform === "win32" && !process.windowsStore) ? null
  : MACHINE ? createMachineUpdater({
    product: "breakwater",
    current: APP_VERSION,
    keys: RELEASE_KEYS,
    execPath: process.execPath,
    onChange: () => refresh(),
    log: (line) => diag("update", line),
  }) : createUpdater({
    product: "breakwater",
    current: APP_VERSION,
    keys: RELEASE_KEYS,
    dir: file("updates"),
    fetchImpl: fetch,
    auto: () => settings.autoUpdate,
    onChange: () => refresh(),
    log: (line) => diag("update", line),
  });
const mover = updater && !MACHINE ? createMover({
  product: "breakwater",
  keys: RELEASE_KEYS,
  dir: file(join("updates", "machine")),
  onChange: () => refresh(),
  log: (line) => diag("update", line),
}) : null;
if (MACHINE && updater) settings = cleanSettings({ ...settings, autoUpdate: updater.state().auto });
let installing = false;
function runInstaller({ relaunch }) {
  if (installing || !updater) return false;
  if (MACHINE) {
    if (!updater.requestInstall({ relaunch, args: ["--hidden"] })) return false;
    installing = true;
    diag("update", `the update task is installing ${updater.state().ready}`);
    return true;
  }
  const path = updater.installer();
  if (!path) return false;
  installing = true;
  try {
    if (relaunch) writeFileSync(file(join("updates", "relaunch.json")), JSON.stringify({ args: ["--hidden"], at: Date.now() }));
    const c = spawn(path, installArgs({ relaunch }), { detached: true, stdio: "ignore" });
    c.on("error", (e) => diag("update", `couldn't start the installer: ${e?.message || e}`));
    c.unref();
    diag("update", `installing ${updater.state().ready}`);
    return true;
  } catch (e) {
    installing = false;
    diag("update", `couldn't start the installer: ${e?.message || e}`);
    return false;
  }
}
/** Runs a PowerShell script with Windows' administrator prompt. Resolves with its exit code; 5 is "said no". */
function runElevated(script) {
  return new Promise((done) => {
    const c = runPs(elevated(script), { what: "update", quietExit: true });
    c.on("error", () => done(-1));
    c.on("exit", (n) => done(n));
  });
}
/**
 * "Update now": installs the newer version straight away and reopens Breakwater. In Program Files the
 * system task downloads, checks and installs it (with automatic updates off, starting the task takes
 * administrator approval once). Breakwater closes only once the update is downloaded and checked, so a
 * failed download leaves it running as it was.
 */
let updatingNow = false;
ipcMain.handle("update:now", () => installNow({ reopen: [] }));
/** Update now, from the button or on launch. timeoutMs caps the wait for the download. */
async function installNow({ reopen, timeoutMs = 10 * 60_000 }) {
  if (!updater || installing || updatingNow || running) return running ? { said: "A check is running. Update once it's done." } : null;
  updatingNow = true;
  try {
    if (MACHINE) {
      const r = await updateNow(updater, { runElevated: elevatedRun, name: "Breakwater", timeoutMs });
      diag("update", `update now: ${JSON.stringify(r)}`);
      if (!r.close) return { said: r.said };
      let helper;
      if (r.ready) { if (!updater.requestInstall({ relaunch: true, args: reopen })) return { said: "Windows didn't start the update. Breakwater will try again later." }; helper = updater.whenHelperStarted(); }
      else helper = startRelaunchHelper(process.execPath, r.close, reopen);
      installing = true;
      // Close once the helper that reopens the app is running on its own; closing first can take it down too.
      helper.then(() => { quitting = true; app.quit(); });
      return { said: `Installing ${r.close}. Breakwater closes now and opens again by itself in a minute or two.` };
    }
    let timer;
    const v = await Promise.race([updater.fetchNow(), new Promise((ok) => { timer = setTimeout(() => ok(null), timeoutMs); })]);
    clearTimeout(timer);
    const path = v && updater.installer();
    if (!path) return { said: "The update didn't download. Breakwater will try again later." };
    installing = true;
    try {
      if (reopen.includes("--hidden")) writeFileSync(file(join("updates", "relaunch.json")), JSON.stringify({ args: ["--hidden"], at: Date.now() }));
      const c = spawn(path, installArgs({ relaunch: true }), { detached: true, stdio: "ignore" });
      c.on("error", (e) => diag("update", `couldn't start the installer: ${e?.message || e}`));
      c.unref();
    } catch { installing = false; return { said: "Windows didn't start the update. Breakwater will try again later." }; }
    diag("update", `update now: installing ${v}`);
    setTimeout(() => { quitting = true; app.quit(); }, 800);
    return { said: `Installing ${v}. Breakwater closes now and opens again by itself in a minute or two.`, closing: true };
  } finally { updatingNow = false; }
}
/**
 * With "Keep Breakwater up to date" on (the default), Breakwater looks for a signed newer version as it
 * starts (a few seconds at most) and, if there is one, installs it first: a small window says so when it
 * was opened by hand, nothing shows when it started with Windows. Then it opens again on the new version.
 * Too slow or offline, it starts as usual and the update finishes later. Resolves true when closing for it.
 */
async function updateOnLaunch() {
  if (!updater) return false;
  const v = await launchCheck(updater);
  if (!v) return false;
  // One try per version every few hours, so an update that keeps failing never stops Breakwater starting.
  const tried = file(join("updates", "launch-try.json"));
  try { const t = JSON.parse(readFileSync(tried, "utf8")); if (t.version === v && Date.now() - t.at < 6 * 3_600_000) return false; } catch {}
  try { mkdirSync(file("updates"), { recursive: true }); writeFileSync(tried, JSON.stringify({ version: v, at: Date.now() })); } catch {}
  diag("update", `on launch: updating to ${v}`);
  let note = null;
  if (!START_HIDDEN) {
    note = new BrowserWindow({ width: 340, height: 120, frame: false, resizable: false, maximizable: false, fullscreenable: false, show: false, title: "Breakwater", backgroundColor: "#0a0e12", webPreferences: SECURE });
    note.loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(`<!doctype html><meta charset="utf-8"><body style="margin:0;height:100vh;display:flex;flex-direction:column;justify-content:center;align-items:center;background:#0a0e12;color:#c9d2d9;font:14px 'Segoe UI',system-ui,sans-serif"><div style="font-size:15px;color:#e6edf2">Updating Breakwater to ${v.replace(/[^0-9.]/g, "")}</div><div style="margin-top:6px;color:#8b98a3">It opens again by itself in a moment.</div></body>`)}`);
    guard(note);
    note.once("ready-to-show", () => note?.show());
  }
  const r = await installNow({ reopen: START_HIDDEN ? ["--hidden"] : [], timeoutMs: 45_000 });
  if (r?.closing) return true;
  if (note && !note.isDestroyed()) note.destroy();
  return false;
}
/** Moves an older copy for one person to Program Files: the new installer asks for approval, then replaces this copy. */
ipcMain.handle("update:move", async () => {
  const path = mover?.installer();
  const exe = machineExePath("breakwater", "Breakwater.exe");
  const script = path && exe && moveScript(path, exe);
  if (!script) return { said: "The new installer isn't ready yet. Breakwater will try again later." };
  // The new installer closes this copy as it removes it, so a small helper reopens Breakwater afterwards.
  const helperUp = startRelaunchHelper(exe, mover.state().move, []);
  const code = await elevatedRun(script);
  diag("update", `move to Program Files ended with ${code}`);
  if (code === 5) return { said: "You said no in Windows' prompt, so nothing changed." };
  if (code !== 0) return { said: "Windows didn't finish the move. Try again, or get Breakwater from hardkeel.com." };
  helperUp.then(() => { quitting = true; app.quit(); });
  return { said: "Breakwater is now installed in Program Files. It opens again in a moment." };
});
const showing = (w) => w && !w.isDestroyed() && w.isVisible();
function installIfIdle() {
  if (installing || quitting || running || herd.showing || showing(win) || showing(popup) || showing(herdWin)) return;
  if (runInstaller({ relaunch: true })) { quitting = true; (MACHINE ? updater.whenHelperStarted() : Promise.resolve()).then(() => app.quit()); }
}

// ---------- start ----------

if (!app.requestSingleInstanceLock()) app.quit();
else {
  app.on("second-instance", () => showMain());
  app.on("before-quit", () => { quitting = true; });
  app.on("will-quit", () => { runInstaller({ relaunch: false }); });
  app.on("window-all-closed", () => { /* keep running in the tray */ });
  app.whenReady().then(async () => {
    if (await updateOnLaunch()) return;
    tray = new Tray(icon("yellow"));
    tray.on("click", togglePopup);
    tray.on("double-click", showMain);
    applyLoginItem();
    startListening();
    refresh();
    if (!START_HIDDEN) showMain();
    setTimeout(maybeCheck, START_HIDDEN ? 60_000 : 3_000);
    setInterval(maybeCheck, 30 * 60_000);
    if (updater) {
      setTimeout(() => updater.check(), START_HIDDEN ? 5 * 60_000 : 90_000);
      setInterval(() => updater.check(), 24 * 3_600_000);
      setInterval(() => { if (MACHINE) updater.refresh(); installIfIdle(); }, 10 * 60_000);
      if (mover) { setTimeout(() => mover.check(), START_HIDDEN ? 6 * 60_000 : 2 * 60_000); setInterval(() => mover.check(), 24 * 3_600_000); }
    }
  });
}
