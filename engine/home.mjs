// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Home rules on top of the network results: which "way in" each finding closes, home wording where the
// shared network rules speak to businesses, and the layout rule: smart devices sharing a network with computers.

/** Which way in each network finding is about. */
export const NET_WAYS_IN = {
  "net-telnet": ["break-in"], "net-ftp": ["break-in"], "net-rdp": ["break-in"], "net-vnc": ["break-in", "spyware"],
  "net-remote-tool": ["break-in", "phishing"], "net-camera-stream": ["break-in", "metadata"], "net-camera-dvr": ["break-in", "metadata"],
  "net-printer-raw": ["break-in"], "net-printer-lpd": ["break-in"], "net-mqtt": ["break-in"], "net-docker-api": ["break-in"],
  "net-docker-port": ["break-in"], "net-database-open": ["break-in"], "net-upnp-on": ["break-in"], "net-upnp-forward": ["break-in"],
  "net-setup-page": ["break-in"], "net-admin-http": ["network", "break-in"], "net-vendor-cert": ["network"], "net-default-login": ["break-in"],
  "bw-router-admin-internet": ["break-in", "network"], "net-tls-old": ["network"], "net-tls-untrusted": ["network"], "net-cert-weak-rsa": ["network"],
  "net-arp-duplicate": ["network"], "net-rogue-dhcp": ["network"], "net-dns-mismatch": ["network", "provider-orders"], "net-promisc": ["network", "spyware"],
};

// Where a shared rule's advice is written for an office, the home version.
const HOME_FIX = {
  "net-vendor-cert": "Normal for home routers, printers and cameras. Always reach the admin page by typing its address yourself, never from a link in an email or message.",
};

/** Adds waysIn and home wording to network findings, in place. */
export function homeNetworkWording(findings) {
  for (const f of findings) {
    f.waysIn ||= NET_WAYS_IN[f.ruleId] || ["break-in"];
    if (HOME_FIX[f.ruleId]) f.fix = HOME_FIX[f.ruleId];
  }
  return findings;
}

// Devices that only talk to their maker's cloud app: safe to move to a guest network, and the most often hacked.
const CLOUD_ONLY = /camera|doorbell|plug|bulb|\blight|thermostat|vacuum|appliance|sensor|smart home|iot/i;
// Devices people use from their phones and computers on the same network: casting, AirPlay, printing,
// game streaming, a smart-home bridge. A guest network cuts them off, so the advice never moves them.
const LOCAL_USE = /tv\b|television|roku|chromecast|fire tv|apple tv|airplay|speaker|echo|sonos|homepod|printer|console|playstation|xbox|nintendo|hub|bridge|nas|media/i;
const CAMERA = /camera|doorbell/i;
const COMPUTER = /computer|pc|laptop|mac\b|windows|linux|nas|storage|server|raspberry/i;
// A device's everyday name for a list: "HP printer (LaserJet Pro M404dn), NPI1A2B3C" reads as "HP printer".
const baseName = (d) => String(d.label || "").split(" (")[0].split(", ")[0].trim() || d.label;
const pluralOf = (name) => (/(s|x|ch|sh)$/i.test(name) ? `${name}es` : /[^aeiou]y$/i.test(name) ? `${name.slice(0, -1)}ies` : `${name}s`);
/** "the 2 Reolink cameras and the Wyze camera": repeats grouped, each with "the". */
const nameList = (list, max = 5) => {
  const groups = [];
  for (const d of list) {
    const name = baseName(d);
    const g = groups.find((x) => x.name.toLowerCase() === name.toLowerCase());
    if (g) g.n++; else groups.push({ name, n: 1 });
  }
  const names = groups.slice(0, max).map((g) => (g.n > 1 ? `the ${g.n} ${pluralOf(g.name)}` : `the ${g.name}`));
  if (groups.length > max) return `${names.join(", ")} and ${groups.length - max} more`;
  return names.length < 2 ? names.join("") : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
};
// What each kind of device that stays needs the main network for.
const NEEDS = [[/printer/i, "printing"], [/tv\b|television|roku|chromecast|fire tv|media/i, "casting"], [/apple tv|airplay|speaker|echo|sonos|homepod/i, "AirPlay"], [/console|playstation|xbox|nintendo/i, "game streaming"], [/hub|bridge/i, "the smart-home bridge"], [/nas/i, "file sharing"]];
const needsOf = (list) => {
  const why = [...new Set(list.flatMap((d) => NEEDS.filter(([re]) => re.test(`${d.kind} ${d.label}`)).map(([, w]) => w)))];
  return why.length < 2 ? why.join("") : `${why.slice(0, -1).join(", ")} and ${why.at(-1)}`;
};

/**
 * The layout rule. devices: { ip: { label, kind } } from the network pass.
 * Cameras, plugs and the like only talk to their cloud app, are the most often hacked things in a home,
 * and on the same network they can reach your computers, so they're worth a guest network. TVs, speakers,
 * printers and consoles stay: casting, AirPlay and printing need the main network.
 */
export function layoutFindings(devices) {
  const all = Object.entries(devices || {}).map(([ip, d]) => ({ ip, label: d?.label || ip, kind: String(d?.kind || "") }));
  const text = (d) => `${d.kind} ${d.label}`;
  const move = all.filter((d) => CAMERA.test(text(d)) || (!LOCAL_USE.test(text(d)) && CLOUD_ONLY.test(text(d))));
  const stay = all.filter((d) => !move.includes(d) && LOCAL_USE.test(text(d)) && !COMPUTER.test(d.kind));
  const computers = all.filter((d) => !move.includes(d) && !stay.includes(d) && (COMPUTER.test(d.kind) || COMPUTER.test(d.label)));
  if (!move.length) return [];
  const cameras = move.filter((d) => CAMERA.test(text(d)));
  const n = move.length;
  const what = cameras.length === n ? (n === 1 ? "A camera" : `${n} cameras`) : n === 1 ? "A smart device" : `${n} smart devices`;
  const it = n === 1 ? "it" : "them";
  return [{
    area: "network", ruleId: "bw-home-guest-network", algorithm: "Home network layout", primitive: "setting", internetFacing: false,
    risk: "hardening", severity: cameras.length ? "medium" : "low", waysIn: ["break-in", "spyware"],
    target: `${n} ${cameras.length === n ? (n === 1 ? "camera" : "cameras") : n === 1 ? "smart device" : "smart devices"}`,
    title: `${what} ${n === 1 ? "shares" : "share"} your network with ${computers.length ? "your computers" : "this computer"}`,
    fix: `${n === 1 ? "It only needs" : "They only need"} the internet to reach ${n === 1 ? "its" : "their"} app, and ${cameras.length === n ? "cameras" : "devices like these"} are the most often hacked things in a home. Move ${nameList(move)} to your router's guest network: turn the guest network on in the router's settings, then join each one to it from its own app.${cameras.length ? " If you watch a camera from a recorder or a computer at home, leave that one where it is." : ""} ${stay.length ? `Keep ${nameList(stay, 4)} on the main network${needsOf(stay) ? `, since ${needsOf(stay)} ${needsOf(stay).includes(" and ") ? "need" : "needs"} it` : ""}.` : "Keep computers, phones, TVs and printers on the main network."}`,
  }];
}

const ADMIN_PORTS = new Set([80, 443, 8080, 8443, 8000, 8888, 7547, 22, 23]);

/**
 * The router's own admin page reachable from the internet: a forward from outside that lands on the
 * router itself, on a port its admin page or remote management uses. gateways: this computer's routers.
 */
export function routerAdminFindings(findings, gateways = []) {
  const gw = new Set(gateways.map(String));
  const out = [];
  for (const f of findings) {
    const m = f.ruleId === "net-upnp-forward" && String(f.target).match(/internet port (\d+)\/\w+\s*->\s*([\d.]+):(\d+)/);
    if (!m || !gw.has(m[2]) || !ADMIN_PORTS.has(Number(m[3]))) continue;
    out.push({
      area: "network", ruleId: "bw-router-admin-internet", algorithm: "Router admin from the internet", primitive: "setting", internetFacing: true,
      risk: "exposed", severity: "high", waysIn: ["break-in", "network"], target: `${m[2]}:${m[3]}`,
      title: "Your router's admin page can be reached from the internet",
      fix: `Anyone online can find your router's sign-in page on port ${m[1]} and try passwords against it. Sign in to the router from inside your home, turn off Remote management (it may be called Remote access or Web access from WAN), and turn off UPnP. Then change the router's admin password if it's still the one on the sticker.`,
    });
  }
  return out;
}

const ipOf = (target) => (String(target || "").match(/^(\d{1,3}(?:\.\d{1,3}){3})(?=[:\s(]|$)/) || [])[1] || null;
const isNetwork = (f) => f.area === "network" || /^net-/.test(f.ruleId || "");

/**
 * Factory-password results only come from a scan the person pressed. A later quiet scan that didn't
 * try them keeps the last answer for devices still on the network, so a weak password isn't reported
 * as fixed just because nobody looked again. Returns the findings to add and when the test last ran.
 */
export function carryLogins(prev, result) {
  if (result?.homeNet?.loginsTried) return { add: [], testedAt: result.finishedAt || null };
  const testedAt = prev?.homeNet?.loginsTestedAt || (prev?.homeNet?.loginsTried ? prev.finishedAt : null) || null;
  const here = new Set(Object.keys(result?.devices || {}));
  const add = (prev?.findings || []).filter((f) => f.ruleId === "net-default-login" && here.has(ipOf(f.target)))
    .map((f) => ({ ...f, carried: true }));
  return { add, testedAt };
}

/**
 * The home network as the person sees it: each device with what Breakwater found on it, and the things
 * about the network as a whole. lightOf and keyOf are the app's own light and key for a finding.
 */
export function networkView(result, { lightOf = () => null, keyOf = (f) => `${f.ruleId}|${f.target}`, gateways = [] } = {}) {
  const devs = result?.devices || {};
  const gw = new Set((gateways.length ? gateways : result?.homeNet?.gateways || []).map(String));
  const rank = { red: 0, yellow: 1, note: 2, green: 3 };
  const byIp = new Map(Object.keys(devs).map((ip) => [ip, []]));
  const general = [];
  for (const f of (result?.findings || []).filter(isNetwork)) {
    // A door the router opened to the internet belongs to the device it leads to.
    const ip = ipOf(f.target) || (String(f.target || "").match(/->\s*(\d{1,3}(?:\.\d{1,3}){3}):/) || [])[1] || null;
    const item = { key: keyOf(f), ruleId: f.ruleId, risk: f.risk || null, title: f.title, fix: f.fix, light: lightOf(f) || "note", carried: !!f.carried, about: f.about || null };
    if (ip && byIp.has(ip)) byIp.get(ip).push(item); else general.push(item);
  }
  const worst = (items) => items.map((i) => i.light).sort((a, b) => rank[a] - rank[b])[0] || "green";
  const devices = Object.entries(devs).map(([ip, d]) => {
    const items = byIp.get(ip).sort((a, b) => rank[a.light] - rank[b.light]);
    return { ip, label: d.label || "Unknown device", kind: d.kind || null, maker: d.maker || null, model: d.model || null, hostname: d.hostname || null,
      confidence: d.confidence || null, basis: d.basis || [], open: d.open || [], router: gw.has(ip), findings: items, light: worst(items) === "note" ? "green" : worst(items) };
  }).sort((a, b) => (rank[a.light] - rank[b.light]) || (b.router - a.router) || a.ip.split(".").map(Number).reduce((n, x) => n * 256 + x, 0) - b.ip.split(".").map(Number).reduce((n, x) => n * 256 + x, 0));
  general.sort((a, b) => rank[a.light] - rank[b.light]);
  return { devices, general };
}
