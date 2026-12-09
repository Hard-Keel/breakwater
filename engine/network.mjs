// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The home network: finds the devices on this computer's own private network, names them, and looks
// for open doors, factory passwords, old encryption and someone sitting in the middle. Read-only.
// Built on Hard Keel Quantum Scan's network map and the identify, login, certificate and middle checks.
import {
  runNetwork, realNetIO, parseRange, isPrivateRange, suggestedRanges,
  hostsOf, ipToInt, MAX_NETWORK_ADDRESSES, PORTS,
} from "@hardkeel/quantum-scan/dist/map-network.js";
import { runDeviceLogins, LOGIN_PORTS, CREDS_SOURCE } from "./device-login.mjs";
import { runMitm, realSys } from "./mitm.mjs";
import { identifyDevices, realIdIO } from "./identify.mjs";
import { calibrateResult, internetPorts } from "./calibrate.mjs";
import { runCertScan, CERT_PORTS } from "./cert-scan.mjs";

/** The networks this computer is on, with how many addresses each holds. Only private ranges. */
export function homeRanges(io = realNetIO) {
  return suggestedRanges(io).map((cidr) => {
    const r = parseRange(cidr);
    return { cidr, addresses: "error" in r ? 0 : hostsOf(r).length };
  }).filter((x) => x.addresses);
}

// Quantum-readiness findings are for businesses planning a migration; a home check leaves them out.
const NOT_FOR_HOME = new Set(["net-cert-quantum"]);

/**
 * network: { ranges[], routed[], verifyLogins?, certScan?, mitm? }. verifyLogins must be true, from the
 * person's yes for this check, before any factory password is tried. Only call this after the person has said
 * this is their own network. Returns { results[], devices, labels, gateways }.
 */
export async function runHomeNetwork(network, { log, emit = () => {}, io = realNetIO, gapMs, mitmSys, certRead, idIO = realIdIO, deviceLimitMs = 15000 } = {}) {
  const results = [];
  {
    const scope = { ranges: network.ranges || [], routed: network.routed || [], exclude: [] };
    const started = Date.now();
    // The network bar: finding devices fills the first 55%, then each later pass gets its own share,
    // so the bar keeps moving and the line under it says exactly what's being looked at.
    const net = (text, fraction, detail = "") => emit({ type: "progress", area: "network", state: "running", text, fraction: Math.min(0.99, fraction), detail });
    const span = (from, to) => (i, n, detail) => ({ fraction: from + (to - from) * (n ? Math.min(1, i / n) : 1), detail });
    // Count what runNetwork will check, the same way it does, for the progress line.
    const total = Math.min(
      MAX_NETWORK_ADDRESSES,
      new Set([...scope.ranges, ...scope.routed].map(parseRange).filter((r) => !("error" in r) && isPrivateRange(r)).flatMap(hostsOf)).size
    );
    const live = new Set();
    const openPorts = new Map(); // ip -> Set of ports that answered, so later passes only knock where something's there
    let swept = 0, portProbes = 0, lastProbe = "";
    const tick = () => {
      const phase2Total = live.size * PORTS.length;
      const fraction = total ? 0.2 * (swept / total) + 0.35 * (phase2Total ? Math.min(1, portProbes / phase2Total) : swept >= total ? 1 : 0) : 0.55;
      const text = swept < total
        ? `Finding devices · ${swept.toLocaleString("en-US")} of ${total.toLocaleString("en-US")} addresses · ${live.size} found`
        : `Reading ${live.size} ${live.size === 1 ? "device" : "devices"} · ${Math.min(portProbes, phase2Total)} of ${phase2Total} port checks`;
      net(text, fraction, lastProbe);
    };
    const LIVE_TIMEOUT = 400, PORT_TIMEOUT = 800;
    const watched = {
      ...io,
      probe: async (ip, port, timeout) => {
        if (timeout === PORT_TIMEOUT) lastProbe = `${ip} port ${port}`;
        const s = await io.probe(ip, port, timeout);
        if (timeout === LIVE_TIMEOUT && (s === "open" || s === "closed")) live.add(ip);
        if (timeout === PORT_TIMEOUT) {
          portProbes++;
          if (s === "open") { if (!openPorts.has(ip)) openPorts.set(ip, new Set()); openPorts.get(ip).add(port); }
          if (portProbes % 4 === 0) tick();
        }
        return s;
      },
    };
    net(`Finding devices · 0 of ${total.toLocaleString("en-US")} addresses`, 0);
    const netLog = Object.create(log);
    netLog.record = (area, target, what) => {
      log.record(area, target, what);
      if (what === "checked whether anything answers") swept++;
      tick();
    };
    const res = await runNetwork(scope, netLog, { io: watched, liveTimeoutMs: LIVE_TIMEOUT, portTimeoutMs: PORT_TIMEOUT, gapMs });
    const liveList = [...live].sort((a, b) => ipToInt(a) - ipToInt(b));
    const isOpen = (ip, port) => openPorts.get(ip)?.has(port) ?? false;
    const PROBED = new Set(PORTS.map((p) => p.port));
    // One pass with a time limit per device, so one slow device can't hold the rest.
    const TIMED_OUT = Symbol("timed out");
    const limited = (p) => { let t; return Promise.race([p, new Promise((r) => { t = setTimeout(() => r(TIMED_OUT), deviceLimitMs); })]).finally(() => clearTimeout(t)); };
    const skippedSlow = (ip, what) => {
      log.record("network", ip, `${what}: no answer within ${Math.round(deviceLimitMs / 1000)}s, skipped`);
      res.skipped.push({ target: ip, reason: `${what} timed out` });
    };

    // 1. Admin pages: title, server name and certificate, only on web ports that answered.
    const pagesOf = new Map();
    for (const [i, ip] of liveList.entries()) {
      const ports = LOGIN_PORTS.filter((p) => isOpen(ip, p.port));
      if (!ports.length) continue;
      const p = span(0.55, 0.65)(i, liveList.length, `${ip} · ${ports.map((x) => x.port).join(", ")}`);
      net(`Reading admin pages · device ${i + 1} of ${liveList.length}`, p.fraction, p.detail);
      const got = await limited((async () => {
        const pages = [];
        for (const { port, tls } of ports) {
          const page = await io.http(ip, port, tls);
          if (!page) continue;
          const cert = tls ? await io.cert(ip, port) : undefined;
          pages.push({ port, tls, text: `${page.server || ""} ${page.title || ""} ${cert?.subject || ""}` });
        }
        return pages;
      })());
      if (got === TIMED_OUT) skippedSlow(ip, "reading its admin page");
      else if (got.length) pagesOf.set(ip, got);
    }

    // 2. Names: maker, network name, greeting and ports, so findings say which device, not just "Device".
    const scannerLabels = new Map(res.checked.map((c) => { const m = c.match(/^([\d.]+)(?: \(([^)]+)\))?/); return m ? [m[1], m[2] || ""] : [c, ""]; }));
    let arp = [], gateways = [];
    try { arp = await (mitmSys ?? realSys).arpTable(); } catch {}
    try { gateways = await (mitmSys ?? realSys).gateways(); } catch {}
    const seen = new Map(liveList.map((ip) => [ip, { open: [...(openPorts.get(ip) || [])], pages: pagesOf.get(ip) || [], scannerLabel: scannerLabels.get(ip) || "" }]));
    const named = await identifyDevices(seen, {
      io: idIO, arp, gateways, log,
      perDeviceMs: Math.min(deviceLimitMs, 4000),
      progress: (i, n, ip) => { const p = span(0.65, 0.72)(i, n, ip); net(`Naming devices · ${Math.min(i + 1, n)} of ${n}`, p.fraction, p.detail); },
    });
    const labels = new Map(liveList.map((ip) => [ip, named.get(ip)?.label || scannerLabels.get(ip) || "Unknown device"]));
    res.devices = Object.fromEntries([...named].map(([ip, d]) => [ip, { label: d.label, kind: d.kind, maker: d.maker, model: d.model, hostname: d.hostname, confidence: d.confidence, basis: d.basis, open: [...(openPorts.get(ip) || [])].sort((a, b) => a - b) }]));
    res.labels = Object.fromEntries(labels);

    // A closer, read-only look where the open port alone can't say how much it matters:
    // Remote Desktop (is Network Level Authentication required?), VNC and camera streams (do they ask for a password?).
    const rdp = new Map(), vnc = new Map(), rtsp = new Map();
    const rdpIps = res.findings.filter((f) => f.ruleId === "net-rdp").map((f) => String(f.target).split(":")[0]);
    const vncHits = res.findings.filter((f) => f.ruleId === "net-vnc").map((f) => String(f.target).match(/^([\d.]+):(\d+)/)).filter(Boolean);
    for (const ip of rdpIps) {
      if (!idIO.rdp) break;
      net("Checking Remote Desktop sign-in protection", 0.72, `${labels.get(ip) || ip} · ${ip}:3389`);
      const r = await limited(idIO.rdp(ip).catch(() => ({ nla: null })));
      rdp.set(ip, r === TIMED_OUT ? { nla: null } : r);
      log.record("network", `${ip}:3389`, `asked which sign-in Remote Desktop requires: ${rdp.get(ip).nla === true ? "Network Level Authentication" : rdp.get(ip).nla === false ? "not Network Level Authentication" : "no clear answer"}`);
    }
    for (const [, ip, port] of vncHits) {
      if (!idIO.vnc) break;
      net("Checking VNC sign-in", 0.72, `${labels.get(ip) || ip} · ${ip}:${port}`);
      const v = await limited(idIO.vnc(ip, Number(port)).catch(() => ({ noAuth: null })));
      vnc.set(ip, v === TIMED_OUT ? { noAuth: null } : v);
      log.record("network", `${ip}:${port}`, `read VNC's sign-in types: ${vnc.get(ip).noAuth === true ? "no password" : vnc.get(ip).noAuth === false ? "password required" : "no clear answer"}`);
    }
    const rtspHits = res.findings.filter((f) => f.ruleId === "net-camera-stream").map((f) => String(f.target).match(/^([\d.]+):(\d+)/)).filter(Boolean);
    for (const [, ip, port] of rtspHits) {
      if (!idIO.rtsp) break;
      net("Checking whether camera streams ask for a password", 0.72, `${labels.get(ip) || ip} · ${ip}:${port}`);
      const v = await limited(idIO.rtsp(ip, Number(port)).catch(() => ({ open: null })));
      rtsp.set(`${ip}:${port}`, v === TIMED_OUT ? { open: null } : v);
      log.record("network", `${ip}:${port}`, `asked the video stream to describe itself, without a password: ${rtsp.get(`${ip}:${port}`).open === true ? "it answered, so it plays without a password" : rtsp.get(`${ip}:${port}`).open === false ? "it asked for a password" : "no clear answer"}`);
    }
    const ctx = { devices: res.devices, labels: res.labels, internet: internetPorts(res.findings), rdp, vnc, rtsp, gateways };
    calibrateResult(res, ctx);
    for (const f of res.findings) {
      const ip = String(f.target).split(":")[0];
      emit({ type: "finding", area: "network", target: f.target, label: labels.get(ip) || "Unknown device", title: f.title, algorithm: f.algorithm, risk: f.risk });
    }
    results.push(res);
    res.gateways = gateways;

    // 3. Default-login check: only when the person said yes to it, for this check, on their own network.
    // Reads each device's admin page, tries only that model's factory default once or twice, logs out.
    if (network.verifyLogins === true && pagesOf.size) {
      const devices = [...pagesOf].map(([ip, pages]) => ({ ip, pages }));
      log.record("network", "default-login check", `default-password list: ${CREDS_SOURCE}`);
      const lg = await runDeviceLogins(devices, {
        get: io.get, log, gapMs: gapMs ?? 300, perDeviceMs: Math.max(deviceLimitMs, 20000), names: labels,
        progress: (i, n, detail) => { const p = span(0.72, 0.82)(i, n, detail); net(`Checking default logins · device ${Math.min(i + 1, n)} of ${n}`, p.fraction, p.detail); },
      });
      calibrateResult(lg, ctx);
      for (const f of lg.findings) emit({ type: "finding", area: "network", target: f.target, label: labels.get(String(f.target).split(":")[0]) || "Unknown device", title: f.title, algorithm: f.algorithm, risk: f.risk });
      results.push(lg);
    }

    // 4. Certificate check: which secure devices use encryption quantum computers will break (the 2030 box).
    // Reads each secure device's certificate, the same handshake a browser makes. Changes nothing.
    if (network.certScan !== false && liveList.length) {
      const endpoints = [];
      for (const [i, ip] of liveList.entries()) {
        const p = span(0.82, 0.86)(i, liveList.length, ip);
        net(`Looking for certificates · device ${i + 1} of ${liveList.length}`, p.fraction, p.detail);
        const got = await limited((async () => {
          for (const port of CERT_PORTS) {
            // Ports the device scan already tried count only if they answered; the rest get one quick knock first.
            const there = PROBED.has(port) ? isOpen(ip, port) : (await io.probe(ip, port, PORT_TIMEOUT)) === "open";
            if (there && (await io.cert(ip, port))) return { ip, port };
          }
          return null;
        })());
        if (got === TIMED_OUT) skippedSlow(ip, "looking for a certificate");
        else if (got) endpoints.push(got);
      }
      if (endpoints.length) {
        const cs = await runCertScan(endpoints, {
          read: certRead, log, gapMs: gapMs ?? 150,
          emit: (e) => { if (e.type !== "finding") emit(e); }, // findings go out below, once rated
          progress: (i, n, detail) => { const p = span(0.86, 0.92)(i, n, labels.get(detail.split(":")[0]) ? `${labels.get(detail.split(":")[0])} · ${detail}` : detail); net(`Reading certificates · ${Math.min(i + 1, n)} of ${n}`, p.fraction, p.detail); },
        });
        calibrateResult(cs, ctx);
        for (const f of cs.findings) emit({ type: "finding", area: "network", target: f.target, label: labels.get(String(f.target).split(":")[0]) || "Unknown device", title: f.title, algorithm: f.algorithm, risk: f.risk });
        results.push(cs);
      }
    }

    // 5. Man-in-the-middle checks: read-only looks for someone sitting between this computer and the network.
    // ARP, DHCP, DNS, certificates on known sites, and a best-effort listening-mode check. Changes nothing.
    if (network.mitm !== false) {
      net("Checking for man-in-the-middle signs", 0.93, "ARP, DHCP, DNS and known sites' certificates");
      log.record("network", "man-in-the-middle checks", "read-only: ARP, DHCP, DNS, certificates, listening mode");
      let t;
      const mm = await Promise.race([runMitm({ sys: mitmSys, log, emit, quiet: true }), new Promise((r) => { t = setTimeout(() => r(null), 90000); })]).finally(() => clearTimeout(t));
      if (mm) {
        calibrateResult(mm, ctx);
        for (const f of mm.findings) emit({ type: "finding", area: "network", target: f.target, label: labels.get(String(f.target).split(/[: ]/)[0]) || "Network", title: f.title, algorithm: f.algorithm, risk: f.risk });
        results.push(mm);
      }
      else log.record("network", "man-in-the-middle checks", "didn't finish within 90s, skipped");
    }
    const secs = Math.round((Date.now() - started) / 1000);
    emit({ type: "progress", area: "network", state: "done", text: `Done · ${res.checked.length} ${res.checked.length === 1 ? "device" : "devices"} · ${secs >= 60 ? `${Math.floor(secs / 60)}m ${secs % 60}s` : `${secs}s`}`, fraction: 1, detail: "" });
  }
  for (const r of results) r.findings = r.findings.filter((f) => !NOT_FOR_HOME.has(f.ruleId));
  const net = results[0] || {};
  return { results, devices: net.devices || {}, labels: net.labels || {}, gateways: net.gateways || [] };
}
