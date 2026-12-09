// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Browsers: which are installed, which is the default, whether each has an ad and tracker blocker,
// and how strict Firefox's tracking protection is. Reads the browsers' own profile files; changes nothing.
// Reading is in gatherBrowsers(), judging in browserFindings(), which is pure.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";

const CHROMIUM = [
  { key: "chrome", name: "Google Chrome", win: ["Google", "Chrome", "User Data"], mac: ["Google", "Chrome"] },
  { key: "edge", name: "Microsoft Edge", win: ["Microsoft", "Edge", "User Data"], mac: ["Microsoft Edge"] },
  { key: "brave", name: "Brave", win: ["BraveSoftware", "Brave-Browser", "User Data"], mac: ["BraveSoftware", "Brave-Browser"] },
  { key: "vivaldi", name: "Vivaldi", win: ["Vivaldi", "User Data"], mac: ["Vivaldi"] },
  { key: "opera", name: "Opera", win: ["..", "Roaming", "Opera Software", "Opera Stable"], mac: ["com.operasoftware.Opera"], single: true },
];

const safeDirs = (dir) => { try { return readdirSync(dir).filter((n) => statSync(join(dir, n)).isDirectory()); } catch { return []; } };
const safeRead = (file) => { try { return readFileSync(file, "utf8"); } catch { return null; } };

/** Reads every browser profile it can find. Returns { browsers: [{ key, name, profiles: [{ name, extensions[], prefs }] }] }. */
export function gatherBrowsers({ platform = process.platform, env = process.env, home = homedir() } = {}) {
  const browsers = [];
  const local = platform === "win32" ? env.LOCALAPPDATA || join(home, "AppData", "Local") : join(home, "Library", "Application Support");
  for (const b of CHROMIUM) {
    const root = join(local, ...(platform === "win32" ? b.win : b.mac));
    if (!existsSync(root)) continue;
    const names = b.single ? ["."] : safeDirs(root).filter((n) => n === "Default" || /^Profile \d+$/.test(n));
    const profiles = names.map((n) => ({ name: n === "." ? "Default" : n, extensions: safeDirs(join(root, n, "Extensions")).filter((id) => /^[a-p]{32}$/.test(id)),
      savesPasswords: chromiumSavesPasswords(safeRead(join(root, n, "Preferences"))) }));
    if (profiles.length) browsers.push({ key: b.key, name: b.name, profiles });
  }
  // Firefox from the Microsoft Store keeps its profiles inside its app package instead.
  const ffRoots = platform === "win32"
    ? [join(env.APPDATA || join(home, "AppData", "Roaming"), "Mozilla", "Firefox", "Profiles"), join(local, "Packages", "Mozilla.Firefox_n80bbvh6b1yt2", "LocalCache", "Roaming", "Mozilla", "Firefox", "Profiles")]
    : [join(local, "Firefox", "Profiles")];
  const ffRoot = ffRoots.find((r) => existsSync(r)) || ffRoots[0];
  const ffProfiles = safeDirs(ffRoot).map((n) => {
    const ext = safeRead(join(ffRoot, n, "extensions.json"));
    let addons = [];
    try { addons = (JSON.parse(ext)?.addons || []).filter((a) => a.active && a.type === "extension" && !/^app-(builtin|system)/.test(a.location || "")).map((a) => a.id); } catch {}
    const prefs = firefoxPrefs(safeRead(join(ffRoot, n, "prefs.js")) || "");
    return { name: n.replace(/^[a-z0-9]{8}\./, ""), extensions: addons, prefs, savesPasswords: prefs.used && prefs.savesPasswords };
  }).filter((p) => p.prefs.used || p.extensions.length);
  if (ffProfiles.length) browsers.push({ key: "firefox", name: "Firefox", profiles: ffProfiles });
  return { browsers };
}

/** The few Firefox settings that matter here, from prefs.js. */
export function firefoxPrefs(text) {
  const pref = (name) => text.match(new RegExp(`user_pref\\("${name.replace(/\./g, "\\.")}",\\s*("?)([^")]*)\\1\\);`))?.[2];
  return {
    used: /user_pref\(/.test(text),
    etp: pref("browser.contentblocking.category") || "standard",
    doh: Number(pref("network.trr.mode") ?? 0),
    savesPasswords: pref("signon.rememberSignons") !== "false",
  };
}

/**
 * Whether a Chromium browser is set to offer to keep passwords, from its Preferences file. Only the
 * setting: the password store itself is never opened.
 */
export function chromiumSavesPasswords(text) {
  if (!text) return false;
  try {
    const p = JSON.parse(text);
    return p?.credentials_enable_service !== false && p?.profile?.password_manager_enabled !== false;
  } catch { return false; }
}

/** The default browser, from Windows' https ProgId, the program file Windows starts, or a Mac bundle id. */
export function defaultBrowserKey(progId) {
  const p = String(progId || "").toLowerCase();
  const exe = { "firefox.exe": "firefox", "msedge.exe": "edge", "chrome.exe": "chrome", "brave.exe": "brave", "librewolf.exe": "librewolf",
    "mullvadbrowser.exe": "mullvad", "vivaldi.exe": "vivaldi", "opera.exe": "opera" }[p];
  if (exe) return exe;
  if (/^chromehtml|google\.chrome|com\.google\.chrome/.test(p)) return "chrome";
  if (/^msedgehtm|com\.microsoft\.edgemac/.test(p)) return "edge";
  if (/^firefoxurl|firefoxhtml|org\.mozilla\.firefox/.test(p)) return "firefox";
  if (/^bravehtml|com\.brave\.browser/.test(p)) return "brave";
  if (/mullvad/.test(p)) return "mullvad";
  if (/^librewolf|librewolf/.test(p)) return "librewolf";
  if (/^vivaldihtm|com\.vivaldi/.test(p)) return "vivaldi";
  if (/^opera|com\.operasoftware/.test(p)) return "opera";
  return p ? "other" : "";
}

// Browsers that block ads and trackers on their own, with nothing to install.
const BUILT_IN = { brave: "Brave Shields", mullvad: "Mullvad Browser", librewolf: "LibreWolf" };

const R = {
  chrome: { ruleId: "bw-browser-chrome", algorithm: "Browser", risk: "hardening", severity: "low", waysIn: ["tracking"], title: "Chrome is your main browser",
    fix: "Chrome is made by the world's largest ad company and no longer allows the full uBlock Origin. Firefox with uBlock Origin blocks far more tracking: install Firefox, add uBlock Origin from addons.mozilla.org, and make Firefox your default in Settings > Apps > Default apps. If you stay on Chrome, add uBlock Origin Lite from the Chrome Web Store." },
  edge: { ruleId: "bw-browser-edge", algorithm: "Browser", risk: "check", severity: "low", waysIn: ["tracking"], title: "Edge is your main browser",
    fix: "Edge sends Microsoft a lot about your browsing. Firefox with uBlock Origin is the more private choice. If you stay on Edge, add uBlock Origin Lite and set Settings > Privacy, search, and services > Tracking prevention to Strict." },
  none: { ruleId: "bw-no-blocker", algorithm: "Ad and tracker blocker", risk: "hardening", severity: "medium", waysIn: ["tracking", "phishing"] },
  mv2: { ruleId: "bw-blocker-retired", algorithm: "Ad and tracker blocker", risk: "hardening", severity: "medium", waysIn: ["tracking", "phishing"] },
  etp: { ruleId: "bw-firefox-etp", algorithm: "Tracking protection", risk: "check", severity: "low", waysIn: ["tracking"] },
};

/**
 * facts: { browsers[] } from gatherBrowsers. ctx: { defaultProgId, apps[] } from the this-PC read.
 * Returns { findings, good, checked, skipped }.
 */
export function browserFindings(facts, threats, ctx = {}) {
  const findings = [], good = [], checked = [], skipped = [];
  const add = (rule, extra) => findings.push({ area: "pc", primitive: "setting", internetFacing: false, ...rule, ...extra });
  const blockers = threats.blockers || [];
  const apps = (ctx.apps || []).map(String);
  const browsers = [...(facts?.browsers || [])];
  if (apps.some((a) => /^mullvad browser/i.test(a))) browsers.push({ key: "mullvad", name: "Mullvad Browser", profiles: [] });
  if (!browsers.length) return { findings, good, checked, skipped: [{ target: "Browsers", reason: "no browser profiles were found" }] };
  checked.push("Browsers");

  const def = defaultBrowserKey(ctx.defaultProgId);
  if (def === "chrome") add(R.chrome, { target: "Google Chrome" });
  else if (def === "edge") add(R.edge, { target: "Microsoft Edge" });
  else if (def === "firefox" || BUILT_IN[def]) good.push(`Your main browser is ${def === "firefox" ? "Firefox" : BUILT_IN[def]}, a privacy-minded choice.`);

  for (const b of browsers) {
    if (BUILT_IN[b.key]) { good.push(`${b.name} blocks ads and trackers on its own.`); continue; }
    for (const p of b.profiles) {
      const where = b.profiles.length > 1 ? `${b.name} (${p.name})` : b.name;
      const found = blockers.filter((x) => p.extensions.includes(x.id) && (x.browser === b.key || (x.browser === "chromium" && b.key !== "firefox") || (x.browser === "edge" && b.key === "edge")));
      // Chrome and Edge have switched off the original uBlock Origin; only the Lite version still runs there.
      const working = found.filter((x) => !(x.mv2 && (b.key === "chrome" || b.key === "edge")));
      if (working.length) good.push(`${where} has ${working[0].name}.`);
      else if (found.length) add(R.mv2, { target: where, title: `${where} still lists uBlock Origin, which no longer runs there`, fix: `${b.name} has switched off the original uBlock Origin. Add uBlock Origin Lite from the ${b.key === "edge" ? "Edge Add-ons store" : "Chrome Web Store"}, or move to Firefox, where the full uBlock Origin still works.` });
      else add(R.none, { target: where, title: `${where} has no ad and tracker blocker`, fix: b.key === "firefox"
        ? "Add uBlock Origin from addons.mozilla.org. It blocks ads, trackers and many scam pages, and it's free."
        : `Add uBlock Origin Lite from the ${b.key === "edge" ? "Edge Add-ons store" : "Chrome Web Store"}. It blocks most ads, trackers and many scam pages, and it's free.` });
      if (b.key === "firefox" && p.prefs && p.prefs.etp !== "strict") add(R.etp, { target: where, title: `${where}'s tracking protection is on Standard`, fix: "Open Firefox Settings > Privacy & Security and choose Strict under Enhanced Tracking Protection. If a site misbehaves, you can turn it off for just that site with the shield icon." });
    }
  }
  return { findings, good, checked, skipped };
}
