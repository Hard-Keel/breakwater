// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Builds engine/oui.json, a small MAC-prefix to maker table, from the oui-data package
// (the IEEE registry, BSD-2-Clause). Run after updating oui-data: node scripts/build-oui.mjs
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const src = JSON.parse(readFileSync(require.resolve("oui-data"), "utf8"));
const pkg = JSON.parse(readFileSync(require.resolve("oui-data").replace(/index\.json$/, "package.json"), "utf8"));

// Makers people know by a shorter name.
const KNOWN = [
  [/^apple\b/i, "Apple"], [/^samsung/i, "Samsung"], [/^google\b/i, "Google"], [/^amazon/i, "Amazon"],
  [/^tp-?link/i, "TP-Link"], [/^netgear/i, "Netgear"], [/^asustek|^asus\b/i, "ASUS"], [/^ubiquiti/i, "Ubiquiti"],
  [/^cisco/i, "Cisco"], [/^hewlett|^hp inc|^hp\b/i, "HP"], [/^seiko epson|^epson/i, "Epson"], [/^brother/i, "Brother"],
  [/^canon/i, "Canon"], [/^xerox/i, "Xerox"], [/^lexmark/i, "Lexmark"], [/^dell\b/i, "Dell"], [/^lenovo/i, "Lenovo"],
  [/^intel\b|^intel corporate/i, "Intel"], [/^realtek/i, "Realtek"], [/^microsoft/i, "Microsoft"], [/^sonos/i, "Sonos"],
  [/^roku/i, "Roku"], [/^raspberry pi/i, "Raspberry Pi"], [/^espressif/i, "Espressif"], [/^tuya/i, "Tuya"],
  [/^hangzhou hikvision|^hikvision/i, "Hikvision"], [/^zhejiang dahua|^dahua/i, "Dahua"], [/^synology/i, "Synology"],
  [/^qnap/i, "QNAP"], [/^eero/i, "eero"], [/^arris/i, "Arris"], [/^commscope/i, "CommScope"], [/^d-link/i, "D-Link"],
  [/^linksys|^belkin/i, (s) => (/linksys/i.test(s) ? "Linksys" : "Belkin")], [/^nintendo/i, "Nintendo"], [/^sony/i, "Sony"],
  [/^lg electronics/i, "LG"], [/^vizio/i, "Vizio"], [/^ring\b/i, "Ring"], [/^ecobee/i, "ecobee"], [/^nest labs/i, "Nest"],
  [/^philips|^signify/i, "Philips"], [/^wyze/i, "Wyze"], [/^xiaomi|^beijing xiaomi/i, "Xiaomi"], [/^huawei/i, "Huawei"],
  [/^motorola/i, "Motorola"], [/^vmware/i, "VMware"], [/^super micro/i, "Supermicro"], [/^fortinet/i, "Fortinet"],
  [/^sagemcom/i, "Sagemcom"], [/^technicolor/i, "Technicolor"], [/^nokia/i, "Nokia"], [/^zyxel/i, "Zyxel"],
  [/^mikrotik|^routerboard/i, "MikroTik"], [/^aruba/i, "Aruba"], [/^juniper/i, "Juniper"], [/^ruckus/i, "Ruckus"],
];
const SUFFIX = /[,.]?\s+(inc|incorporated|corp|corporation|co|company|ltd|limited|llc|gmbh|ag|pty|s\.?a|b\.?v|technologies|technology|electronics|international|holdings?|group|systems)\.?$/i;

function shortName(raw) {
  const first = String(raw).split("\n")[0].trim();
  for (const [re, name] of KNOWN) if (re.test(first)) return typeof name === "function" ? name(first) : name;
  let s = first.replace(/\s*\(.*?\)\s*/g, " ").replace(/\s+/g, " ").trim();
  for (let i = 0; i < 4; i++) s = s.replace(/,?\s*(co\.?,?\s*ltd\.?|co\.?\s*,?\s*limited)\.?$/i, "").replace(SUFFIX, "").replace(/[,.]+$/, "").trim();
  // Title-case names written in capitals.
  if (s.length <= 4 && /^[a-z]+$/i.test(s)) s = s.toUpperCase();
  else if (s === s.toUpperCase() || s === s.toLowerCase()) s = s.toLowerCase().replace(/\b[a-z]/g, (c) => c.toUpperCase());
  return s.slice(0, 40);
}

const names = [], index = new Map(), map = {};
for (const [prefix, raw] of Object.entries(src)) {
  if (!/^[0-9A-F]{6,9}$/i.test(prefix)) continue;
  const n = shortName(raw);
  if (!n || /^private$/i.test(n)) continue;
  if (!index.has(n)) { index.set(n, names.length); names.push(n); }
  map[prefix.toUpperCase()] = index.get(n);
}
const out = { _source: `IEEE registry via oui-data ${pkg.version} (BSD-2-Clause)`, names, prefixes: map };
writeFileSync(new URL("../engine/oui.json", import.meta.url), JSON.stringify(out));
console.log(`${Object.keys(map).length} prefixes, ${names.length} makers`);
