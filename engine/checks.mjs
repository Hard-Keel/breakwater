// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// One Breakwater check, start to finish: this computer, its browsers, and (when the person says it's theirs)
// the home network. Look only. Returns everything the results need in one object.
import { spywareFindings } from "./keylogger.mjs";
import { readFileSync } from "node:fs";
import { ActivityLog } from "@hardkeel/quantum-scan/dist/map-activity.js";
import { gatherWindows, windowsFindings, productState } from "./pc-windows.mjs";
import { defenderCheckup } from "./defender.mjs";
import { snapshot } from "./drift.mjs";
import { habitFacts } from "./habits.mjs";
import { gatherBrowsers, browserFindings } from "./browsers.mjs";
import { runHomeNetwork } from "./network.mjs";
import { homeNetworkWording, layoutFindings, routerAdminFindings } from "./home.mjs";
import { homeScore, orderFindings, waysInSummary } from "./score.mjs";

export const APP_VERSION = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version;

class LiveLog extends ActivityLog {
  constructor(file, emit) { super(file); this.emit = emit; }
  record(area, target, what) { super.record(area, target, what); this.emit({ type: "activity", area, target, what }); }
}

/**
 * How far along a scan is, from its progress events: one number from 0 to 1 and the step under way.
 * The home network takes most of the time when it's included, so it carries most of the weight. Pure.
 */
export function overallProgress(areas, withNetwork) {
  const weight = withNetwork ? { pc: 0.3, browsers: 0.1, network: 0.6 } : { pc: 0.75, browsers: 0.25 };
  let fraction = 0, text = "Getting started";
  for (const [area, w] of Object.entries(weight)) {
    const e = areas?.[area];
    if (!e) continue;
    const f = e.state === "done" ? 1 : Math.max(0, Math.min(0.99, Number(e.fraction) || 0));
    fraction += w * f;
    if (e.state === "running") text = e.text || text;
  }
  return { fraction: Math.min(0.99, Math.round(fraction * 100) / 100), text };
}

/**
 * sel: { pc: true, browsers: true, network?: { ranges[], verifyLogins?, mitm?, certScan? }, ownNetwork: true }.
 * The network is only touched when ownNetwork is exactly true.
 * deps let tests feed in machine facts and a pretend network.
 */
export async function runBreakwater(sel, { threats, logPath, emit = () => {}, platform = process.platform, pcFacts, gather = gatherWindows,
  browserFacts, network: netDeps = {}, now = Date.now() } = {}) {
  const log = new LiveLog(logPath, emit);
  const findings = [], good = [], checked = [], skipped = [];
  let devices = {}, ctx = {}, defender = null, snap = null, pcRead = null, browserRead = null, homeNet = null;
  const take = (r) => { findings.push(...r.findings); good.push(...r.good); checked.push(...r.checked); skipped.push(...r.skipped); };

  if (sel.pc !== false) {
    emit({ type: "progress", area: "pc", state: "running", text: "Reading this computer's settings" });
    if (platform === "win32" || pcFacts !== undefined) {
      log.record("pc", "this computer", "read security and privacy settings (read-only)");
      const facts = pcFacts !== undefined ? pcFacts : await gather();
      pcRead = facts;
      const r = windowsFindings(facts, threats, now, { selfPath: process.execPath });
      ctx = { ...r.context, apps: facts?.apps || [] };
      take(r);
      take(spywareFindings(facts, threats));
      const others = (Array.isArray(facts?.av) ? facts.av : []).filter((x) => x?.name && !/defender/i.test(x.name) && productState(x.state).on).map((x) => x.name);
      defender = defenderCheckup(facts, others);
      findings.push(...defender.findings);
      snap = snapshot(facts);
    } else skipped.push({ target: "This computer", reason: "this version checks Windows computers; Mac checks come next" });
    emit({ type: "progress", area: "pc", state: "done", text: "Done", fraction: 1 });
  }

  if (sel.browsers !== false) {
    emit({ type: "progress", area: "browsers", state: "running", text: "Looking at your browsers" });
    log.record("pc", "browsers", "read installed browsers and their extensions (read-only)");
    const facts = browserFacts !== undefined ? browserFacts : gatherBrowsers({ platform });
    browserRead = facts;
    take(browserFindings(facts, threats, { defaultProgId: ctx.defaultBrowserProgId, apps: ctx.apps }));
    emit({ type: "progress", area: "browsers", state: "done", text: "Done", fraction: 1 });
  }

  if (sel.network && sel.ownNetwork === true) {
    const net = await runHomeNetwork(sel.network, { log, emit, ...netDeps });
    devices = net.devices;
    for (const r of net.results) {
      findings.push(...homeNetworkWording(r.findings));
      for (const s of r.strengths || []) good.push(`${s.title} (${s.target}).`);
      checked.push(...(r.checked || []).map((c) => `Device ${c}`));
      skipped.push(...(r.skipped || []));
    }
    findings.push(...layoutFindings(devices));
    findings.push(...routerAdminFindings(findings, net.gateways));
    homeNet = { gateways: net.gateways || [], loginsTried: sel.network.verifyLogins === true };
  } else if (sel.network) {
    skipped.push({ target: "Home network", reason: "not checked: Breakwater only looks at a network you say is your own" });
  }

  const ordered = orderFindings(findings);
  return {
    // Kept for the diagnostics log: which places named the default browser (ProgIds and a file name only).
    defaultBrowserReads: ctx.defaultBrowserReads || null,
    diskRead: ctx.diskRead || null,
    app: APP_VERSION, threatsVersion: threats.version, finishedAt: new Date(now).toISOString(),
    findings: ordered, good, checked, skipped: plainSkipped(skipped), devices, defender, snapshot: snap, homeNet,
    // For habit tips only. Stays on this computer: never part of the shared threat data.
    habits: pcRead || browserRead ? habitFacts(pcRead, browserRead) : null,
    score: homeScore(ordered), waysIn: waysInSummary(ordered, threats.waysIn),
  };
}

/**
 * Every "couldn't check" item as { target, reason }. Some checks report a line like
 * "DHCP server · needs admin access to check"; an item with nothing to say is dropped.
 */
export function plainSkipped(list) {
  const out = [];
  for (const x of list || []) {
    let target = "", reason = "";
    if (typeof x === "string") [target, reason = ""] = x.split(/\s+·\s+/, 2);
    else if (x && typeof x === "object") { target = x.target; reason = x.reason; }
    target = String(target || "").trim(); reason = String(reason || "").trim();
    if (!target && !reason) continue;
    out.push({ target: target || "Part of the scan", reason: reason || "it didn't give an answer this time" });
  }
  return out;
}
