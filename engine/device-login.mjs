// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Checks whether a device on your own network still signs in with its factory-default password.
// It reads what the device says it is, tries only that model's known default once or twice over HTTP
// Basic auth, and logs straight back out. It changes nothing, and it never shows or stores the password.
//
// Guardrails:
//  - Runs only when the person has confirmed this is their own network (the same yes the network scan needs).
//  - At most two tries per device, one at a time, so nothing locks out. No wordlists, no guessing.
//  - Only devices that actually present an HTTP Basic login are tried. Form logins aren't touched yet.
//  - The finding says "signs in with the factory default, change it" and how. The password is never in it.
import { readFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";

const DATA = JSON.parse(readFileSync(new URL("./default-creds.json", import.meta.url), "utf8"));
export const CREDS_SOURCE = DATA._source;
// Web admin ports worth a look for a login.
export const LOGIN_PORTS = [
  { port: 80, tls: false }, { port: 443, tls: true }, { port: 8080, tls: false },
  { port: 8443, tls: true }, { port: 8000, tls: false }, { port: 8888, tls: false },
];
const UA = "HardKeelQuantumScan/1 (login check, your own network only; https://hardkeel.com/quantum-scan/)";

/** Match a device's own words (server header, page title, certificate, login realm) to a known profile. */
export function identify(text) {
  const hay = String(text || "").toLowerCase();
  for (const d of DATA.devices) {
    if (d.match.some((m) => hay.includes(m))) return d;
  }
  return null;
}

// One HTTP request. Injected in tests. Resolves { status, headers } or null.
function realGet(url, { headers = {}, timeoutMs = 4000 } = {}) {
  return new Promise((resolve) => {
    let u;
    try { u = new URL(url); } catch { return resolve(null); }
    const mod = u.protocol === "https:" ? httpsRequest : httpRequest;
    const req = mod(u, { method: "GET", headers: { "user-agent": UA, ...headers }, timeout: timeoutMs, rejectUnauthorized: false },
      (res) => { res.resume(); resolve({ status: res.statusCode ?? 0, headers: res.headers }); });
    req.on("timeout", () => { req.destroy(); resolve(null); });
    req.on("error", () => resolve(null));
    req.end();
  });
}

const basic = (u, p) => "Basic " + Buffer.from(`${u}:${p}`).toString("base64");
const realmText = (h) => String(h?.["www-authenticate"] || "");
// A login is presented when the page asks for HTTP Basic auth.
const asksBasic = (r) => r && r.status === 401 && /basic/i.test(realmText(r.headers));

/**
 * Try a device's known default once (or twice). Returns:
 *  "accepted"  the default signed in (a finding),
 *  "rejected"  it asked for a login and the default was refused (good: a strength),
 *  "no-login"  it never asked for a Basic login, so there was nothing to test,
 *  "unknown"   we couldn't tell.
 * Never keeps the session: Basic auth is stateless, so dropping the header is the log-out.
 */
export async function verifyDefault(base, profile, { get = realGet, gap = () => Promise.resolve(), onTry = () => {} } = {}) {
  let sawLogin = false, triedAny = false;
  for (const path of profile.paths) {
    const url = base + path;
    const first = await get(url, {});
    if (!asksBasic(first)) continue;
    sawLogin = true;
    // A loose match (any "router" or "camera") might be a device that lets anything in. For those, the first
    // of the two tries is a made-up login. If that gets in too, the device isn't really checking, so there's
    // no honest verdict, and only one real default is tried. Still two tries at most.
    let creds = profile.creds.slice(0, 2);
    if (profile.control) {
      await gap();
      onTry("a made-up login, to make sure it really checks", 1, 2);
      const fake = await get(url, { headers: { authorization: basic(`hk-${Math.random().toString(36).slice(2, 10)}`, Math.random().toString(36).slice(2)) } });
      triedAny = true;
      if (!fake) return "unknown";
      if (fake.status !== 401 && fake.status < 500 && fake.status !== 403) return "unknown";
      creds = profile.creds.slice(0, 1);
    }
    for (const [i, [user, pass]] of creds.entries()) {
      triedAny = true;
      await gap();
      onTry(`user ${user || "(blank)"}`, profile.control ? 2 : i + 1, profile.control ? 2 : creds.length);
      const r = await get(url, { headers: { authorization: basic(user, pass) } });
      if (!r) return sawLogin ? "unknown" : "no-login";
      // Signed in: no longer challenged, and not an error.
      if (r.status !== 401 && r.status < 500 && r.status !== 403) return "accepted";
    }
    if (triedAny) return "rejected";
  }
  return sawLogin ? "rejected" : "no-login";
}

const PROFILE_HINT = "Reads the device's own server name, page title, certificate and login prompt.";

/**
 * Walk the live devices, identify each, and test its default login.
 * devices: [{ ip, pages: [{ port, tls, text }] }] — text is the server header + title + cert + realm.
 * Returns a result the planner understands: { area:"network-login", findings, checked, strengths }.
 */
export async function runDeviceLogins(devices, { get = realGet, log = { record() {} }, gapMs = 300, progress = () => {}, perDeviceMs = 20000, names = new Map() } = {}) {
  const findings = [], checked = [], cleared = [], skipped = [];
  const gap = () => new Promise((r) => setTimeout(r, gapMs));
  const todo = [];
  for (const dev of devices) {
    for (const pg of dev.pages) {
      const p = identify(pg.text);
      if (p) { todo.push({ dev, profile: p, port: pg }); break; }
    }
  }
  for (const [i, { dev, profile, port }] of todo.entries()) {
    const base = `${port.tls ? "https" : "http"}://${dev.ip}:${port.port}`;
    const who = names.get(dev.ip) || profile.vendor;
    log.record("network", `${dev.ip}:${port.port}`, `checked whether ${profile.vendor} still has its default login`);
    progress(i, todo.length, `${who} at ${dev.ip}`);
    let timer;
    const verdict = await Promise.race([
      verifyDefault(base, profile, { get, gap, onTry: (what, k, m) => progress(i, todo.length, `${who} at ${dev.ip} · trying ${what} (${k} of ${m})`) }),
      new Promise((r) => { timer = setTimeout(() => r("timeout"), perDeviceMs); }),
    ]).finally(() => clearTimeout(timer));
    const label = `${profile.vendor} at ${dev.ip}`;
    if (verdict === "timeout") {
      log.record("network", `${dev.ip}:${port.port}`, `login check timed out after ${Math.round(perDeviceMs / 1000)}s, skipped`);
      skipped.push({ target: `${dev.ip}:${port.port}`, reason: "the login check timed out" });
    } else if (verdict === "accepted") {
      findings.push({
        area: "network",
        target: `${dev.ip}:${port.port} (${profile.vendor})`,
        ruleId: "net-default-login",
        title: "Signs in with its factory-default password",
        algorithm: "Default password in use",
        primitive: "setting",
        risk: "exposed",
        severity: "critical",
        internetFacing: false,
        fix: `Open ${base} in a browser, sign in, and set a new password only you know. Anyone on the network can open this device until you do.`,
      });
      checked.push(`${dev.ip} (${profile.vendor})`);
    } else if (verdict === "rejected") {
      cleared.push(`${dev.ip} (${profile.vendor})`);
      checked.push(label);
    } else if (verdict === "no-login") {
      checked.push(label);
    } else {
      log.record("network", `${dev.ip}:${port.port}`, "couldn't tell: it let a made-up login in too, or stopped answering");
    }
    progress(i + 1, todo.length, `${who} at ${dev.ip}`);
  }
  return { area: "network-login", findings, checked, cleared, strengths: [], errors: [], skipped, profileHint: PROFILE_HINT };
}
