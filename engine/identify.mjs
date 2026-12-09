// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Names each device on your own network as specifically as it can, from what the device already
// says about itself without signing in: the maker in its network address (MAC), its name on the
// network (reverse DNS, NetBIOS, mDNS), its admin page's title and server, its certificate, its SSH
// greeting and which common ports answer. Read-only: one short question per source, nothing changed.
import { readFileSync } from "node:fs";
import { createSocket } from "node:dgram";
import { Socket } from "node:net";
import { promises as dnsp } from "node:dns";
import { request as httpRequest } from "node:http";

const OUI = JSON.parse(readFileSync(new URL("./oui.json", import.meta.url), "utf8"));
export const OUI_SOURCE = OUI._source;

/** Maker from a MAC address, or a note that the device hides its real address. */
export function makerOf(mac) {
  const hex = String(mac || "").replace(/[^0-9a-f]/gi, "").toUpperCase();
  if (hex.length !== 12) return null;
  // The "locally administered" bit: phones and laptops set it when they use a private Wi-Fi address.
  if (parseInt(hex[1], 16) & 2) return { randomized: true };
  for (const n of [9, 7, 6]) {
    const i = OUI.prefixes[hex.slice(0, n)];
    if (i !== undefined) return { maker: OUI.names[i] };
  }
  return null;
}

// What a device's own words say it is. First match wins, so the specific ones come first.
const WORDS = [
  [/laserjet|officejet|deskjet|envy|hp (color|smart)|hp ews|embedded web server/i, "printer", "HP"],
  [/epson|epsonnet/i, "printer", "Epson"], [/brother/i, "printer", "Brother"], [/canon/i, "printer", "Canon"],
  [/xerox/i, "printer", "Xerox"], [/lexmark/i, "printer", "Lexmark"], [/kyocera/i, "printer", "Kyocera"], [/\bprinter\b|\bipp\b|\bcups\b/i, "printer"],
  [/hikvision/i, "camera", "Hikvision"], [/dahua/i, "camera", "Dahua"], [/reolink/i, "camera", "Reolink"], [/amcrest/i, "camera", "Amcrest"], [/naviquay/i, "camera", "Naviquay"],
  [/\baxis\b/i, "camera", "Axis"], [/ipcam|ip camera|webcam|\bnvr\b|\bdvr\b/i, "camera"],
  [/synology|diskstation/i, "NAS", "Synology"], [/qnap/i, "NAS", "QNAP"], [/truenas|freenas/i, "NAS", "TrueNAS"], [/\bnas\b/i, "NAS"],
  [/unifi|ubiquiti|edgeos|airos/i, "network device", "Ubiquiti"], [/mikrotik|routeros/i, "router", "MikroTik"],
  [/pfsense/i, "firewall", "pfSense"], [/opnsense/i, "firewall", "OPNsense"], [/fortigate|fortinet/i, "firewall", "Fortinet"],
  [/sonicwall/i, "firewall", "SonicWall"], [/watchguard/i, "firewall", "WatchGuard"],
  [/archer|tp-?link|\bdeco\b/i, "router", "TP-Link"], [/netgear|nighthawk|\borbi\b/i, "router", "Netgear"], [/asus|rt-ax|rt-ac/i, "router", "ASUS"],
  [/linksys/i, "router", "Linksys"], [/d-link|dlink/i, "router", "D-Link"], [/eero/i, "router", "eero"], [/arris|surfboard/i, "modem", "Arris"],
  [/motorola/i, "modem", "Motorola"], [/sagemcom/i, "router", "Sagemcom"], [/technicolor/i, "router", "Technicolor"], [/zyxel/i, "router", "Zyxel"],
  [/\bpace\b|2wire|bgw\d|nvg\d|at&t|\batt\b/i, "gateway", "AT&T"], [/xfinity|comcast/i, "gateway", "Xfinity"],
  [/\brouter\b|\bgateway\b|\bmodem\b/i, "router"],
  [/idrac/i, "server controller", "Dell iDRAC"], [/\bilo\b|integrated lights-out/i, "server controller", "HPE iLO"], [/supermicro|ipmi/i, "server controller", "Supermicro"],
  [/proxmox/i, "server", "Proxmox"], [/esxi|vmware/i, "server", "VMware ESXi"], [/home assistant/i, "smart home hub", "Home Assistant"],
  [/pi-hole/i, "DNS filter", "Pi-hole"], [/\bplex\b/i, "media server", "Plex"], [/sonos/i, "speaker", "Sonos"], [/roku/i, "streaming device", "Roku"],
  [/philips hue|hue bridge/i, "smart home hub", "Philips Hue"], [/octoprint/i, "3D printer", "OctoPrint"],
];

// What a maker's network chip alone suggests. Only a hint, never stated as fact.
const MAKER_KIND = {
  Apple: "Apple device", "Raspberry Pi": "Raspberry Pi", Espressif: "smart home device", Tuya: "smart home device",
  Sonos: "speaker", Roku: "streaming device", Amazon: "Amazon device", Google: "Google device", Nest: "Nest device",
  Ring: "camera", Wyze: "camera", Hikvision: "camera", Dahua: "camera", Synology: "NAS", QNAP: "NAS",
  Epson: "printer", Brother: "printer", Canon: "printer", Xerox: "printer", Lexmark: "printer",
  Nintendo: "game console", Sony: "Sony device", Ubiquiti: "network device", eero: "router", Netgear: "network device",
  "TP-Link": "network device", Arris: "modem", Philips: "smart light", ecobee: "thermostat", VMware: "virtual machine",
};

// Makers of routers, Wi-Fi gear and modems. Their routers often share a printer (Netgear's ReadySHARE,
// for one) and answer printer questions, so a device from one of these makers is never called a printer.
const NET_MAKERS = new Set(["TP-Link", "Netgear", "ASUS", "Linksys", "D-Link", "eero", "Ubiquiti", "MikroTik", "Arris", "Motorola", "Sagemcom", "Technicolor", "Zyxel", "AT&T", "Xfinity"]);
const WIFI_MAKERS = new Set(["TP-Link", "Netgear", "ASUS", "Linksys", "D-Link", "eero", "Ubiquiti"]);

// Which ports answer, read as a kind of device.
function kindFromPorts(open) {
  const has = (p) => open.includes(p);
  if (has(9100) || has(515) || has(631)) return "printer";
  if (has(554) || has(34567) || has(37777)) return "camera";
  if (has(3389) || (has(445) && has(139))) return "Windows PC";
  if (has(548)) return "Mac";
  if (has(1883)) return "smart home hub";
  if (has(2375)) return "Docker host";
  if (has(22) && open.length <= 3) return "Linux or Unix computer";
  return null;
}

// A model name when the device's page title or certificate gives one (e.g. "Archer AX55", "RT-AX86U").
function modelFrom(text) {
  const m = String(text).match(/\b(archer\s+[a-z]{1,3}\d{2,5}[a-z]?|rt-[a-z]{2}\d{2,5}[a-z]*|deco\s+[a-z]?\d{1,3}|nighthawk\s+[a-z]{0,3}\d{3,5}|orbi\s+[a-z]{2,3}\d{2,4}|r\d{4}[a-z]?|bgw\d{3}|nvg\d{3}|ds\d{3,4}\+?|ts-\d{3,4}[a-z]*|(?:color\s+)?laserjet[\w\s-]{0,24}?(?:pro\s)?(?:mfp\s)?[a-z]?\d{3,4}\w*|(?:officejet|deskjet|envy|smart\s+tank)(?:\s+pro)?\s+\d{3,5}\w*|pixma\s+[a-z]{1,3}\d{2,4}\w*|imageclass\s+[a-z]{1,3}\d{2,4}\w*|et-\d{4}|xp-\d{3,4}|wf-\d{4}|mfc-[a-z0-9]{4,8}|hl-[a-z0-9]{4,8}|ds-\d[\w-]{4,16}|nq-\d{3}[a-z]?)\b/i);
  return m ? m[1].replace(/\s+/g, " ").trim() : null;
}

const cleanHost = (h) => {
  const s = String(h || "").trim().replace(/\.$/, "");
  if (!s || /^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return null;
  // Drop the home network's own suffix: "DESKTOP-ABC.attlocal.net" reads as "DESKTOP-ABC".
  const first = s.split(".")[0];
  return first && first.length >= 2 ? first.slice(0, 40) : null;
};

// A name the device gave itself that only repeats what it is ("Apple-TV-2" on an Apple TV) or a maker's
// factory pattern ("NPI1A2B3C" on an HP printer) adds nothing to the label. The device page still shows it.
const squash = (t) => String(t).toLowerCase().replace(/[^a-z]/g, "");
const defaultName = (host, kind) => /^NPI[0-9A-F]{6}$/i.test(host) || (squash(kind).length > 2 && squash(host).startsWith(squash(kind)) && /^[a-z-]*-?\d*$/i.test(host));

/**
 * Turn what was seen about one device into a name people recognize.
 * seen: { ip, open[], pages: [{ text }], mac, banner, names: { dns, netbios, mdns }, scannerLabel, isGateway }
 * Returns { label, kind, maker, model, hostname, confidence: "high" | "medium" | "low", basis[] }.
 */
export function describeDevice(seen) {
  const basis = [];
  const text = [seen.scannerLabel, ...(seen.pages || []).map((p) => p.text), seen.banner].filter(Boolean).join(" ");
  let kind = null, maker = null, confidence = "low";
  // A maker's name on the page beats a loose word like "printer": a Netgear router's page offers to share a printer.
  const hit = WORDS.find(([re, , mk]) => mk && re.test(text)) || WORDS.find(([re, , mk]) => !mk && re.test(text));
  if (hit) { kind = hit[1]; maker = hit[2] || null; confidence = "high"; basis.push("its own admin page or greeting"); }
  const mac = makerOf(seen.mac);
  const netMaker = () => NET_MAKERS.has(maker) || NET_MAKERS.has(mac?.maker);
  if (mac?.maker) {
    basis.push("the maker in its network address");
    if (!maker) maker = mac.maker;
    if (!kind && MAKER_KIND[mac.maker]) { kind = MAKER_KIND[mac.maker]; confidence = confidence === "high" ? "high" : "medium"; }
  }
  if (/printer/.test(kind || "") && netMaker() && !PRINTERISH.has(maker)) kind = null;
  if (!kind && /openssh.*(ubuntu|debian|raspbian|fedora|centos|el\d)/i.test(seen.banner || "")) {
    const distro = (seen.banner.match(/ubuntu|debian|raspbian|fedora|centos/i) || ["Linux"])[0];
    kind = `${distro[0].toUpperCase()}${distro.slice(1).toLowerCase()} computer`; confidence = "high"; basis.push("its SSH greeting");
  }
  const byPorts = netMaker() ? null : kindFromPorts(seen.open || []);
  if (!kind && byPorts) { kind = byPorts; confidence = mac?.maker ? "medium" : "low"; basis.push("which ports answer"); }
  if (kind === "Apple device" && (seen.open || []).includes(548)) kind = "Mac";
  const hostname = cleanHost(seen.names?.netbios) || cleanHost(seen.names?.mdns) || cleanHost(seen.names?.dns);
  if (hostname) { basis.push("its name on the network"); if (kind && confidence === "low") confidence = "medium"; }
  if (hostname && !kind && /^desktop-|^laptop-|^win-/i.test(hostname)) { kind = "Windows PC"; confidence = "high"; }
  // HP printers name themselves NPI and six letters and numbers from their network address.
  if (hostname && (!kind || /printer|network device/.test(kind)) && (!maker || maker === "HP") && /^NPI[0-9A-F]{6}$/i.test(hostname)) { kind = "printer"; maker = "HP"; confidence = "high"; basis.push("the name HP printers give themselves"); }
  if (hostname && (!kind || kind === "Apple device") && /iphone|ipad|macbook|imac|mac-?mini|apple-?tv/i.test(hostname)) {
    kind = /iphone/i.test(hostname) ? "iPhone" : /ipad/i.test(hostname) ? "iPad" : /tv/i.test(hostname) ? "Apple TV" : "Mac"; maker = "Apple"; confidence = "high";
  }
  let model = modelFrom(text);
  // A printer's own answer to "what model are you?" (IPP or SNMP) beats every guess.
  const pm = netMaker() ? null : printerModel(seen.printer);
  if (pm) {
    kind = /printer/.test(kind || "") ? kind : "printer"; confidence = "high"; basis.push("the printer's own report of its model");
    if (pm.maker) maker = pm.maker;
    if (pm.model) model = pm.model;
  }

  // The way out to the internet is the router, whatever else its page mentions. Another router-like box on
  // the same network is a mesh point or extender passing Wi-Fi along, not a second router.
  const adminPage = (seen.open || []).some((p) => p === 80 || p === 443);
  if (seen.isGateway) {
    if (!/modem|gateway|firewall/.test(kind || "")) kind = "router";
    model = /printer/.test(String(pm?.model)) ? null : model;
    confidence = "high"; basis.push("this computer's default gateway");
  } else if (seen.gatewayKnown && (kind === "router" || ((!kind || kind === "network device") && WIFI_MAKERS.has(maker) && adminPage && !(seen.open || []).includes(9999)))) {
    kind = "Wi-Fi point"; if (confidence === "low") confidence = "medium"; basis.push("not the way out to the internet, so most likely a mesh point or extender");
  }

  let label;
  if (!kind && !maker && !hostname) label = mac?.randomized ? "Phone or laptop (private Wi-Fi address)" : "Unknown device";
  else {
    const k = kind || "device";
    const head = maker && !k.toLowerCase().startsWith(maker.toLowerCase()) && !/^(Mac|iPhone|iPad|Apple TV|Windows PC)$/.test(k) ? `${maker} ${k}` : k;
    label = confidence === "low" && kind && !hostname ? `Probably ${/^[aeiou]/i.test(head) ? "an" : "a"} ${head}` : head;
    if (model) label += ` (${model})`;
    if (hostname && !defaultName(hostname, k)) label += `, ${hostname}`;
  }
  if (mac?.randomized && !hostname) basis.push("a private Wi-Fi address, so its maker is hidden");
  return { label: label.charAt(0).toUpperCase() + label.slice(1), kind, maker, model, hostname, confidence, basis: [...new Set(basis)] };
}

// "HP LaserJet Pro M404-M405", "EPSON ET-4850 Series", "Brother MFC-L2750DW series" -> maker and model.
const PRINTER_MAKERS = [[/^hp\b|^hewlett[- ]?packard/i, "HP"], [/^epson/i, "Epson"], [/^brother/i, "Brother"], [/^canon/i, "Canon"], [/^xerox/i, "Xerox"], [/^lexmark/i, "Lexmark"], [/^kyocera/i, "Kyocera"], [/^ricoh/i, "Ricoh"], [/^samsung/i, "Samsung"], [/^tallisk/i, "Tallisk"]];
export function printerModel(raw) {
  const s = String(raw || "").replace(/[\x00-\x1f]/g, " ").replace(/\s+/g, " ").trim();
  if (!s || s.length < 3 || /^(unknown|printer|ipp everywhere)$/i.test(s)) return null;
  // SNMP sysDescr on HP is "HP ETHERNET MULTI-ENVIRONMENT,..." with no model in it: keep only the maker.
  if (/ethernet multi-environment|jetdirect/i.test(s) && !modelFrom(s)) return { maker: "HP", model: null };
  const mk = PRINTER_MAKERS.find(([re]) => re.test(s));
  const model = (mk ? s.replace(mk[0], "") : s).replace(/^[\s,:-]+/, "").replace(/\s+series$/i, "").replace(/,.*$/, "").trim().slice(0, 40);
  return { maker: mk?.[1] ?? null, model: model || null };
}

// ---------- the real lookups, each short and read-only ----------

function withTimeout(p, ms, fallback = null) {
  let t;
  return Promise.race([p.catch(() => fallback), new Promise((r) => { t = setTimeout(() => r(fallback), ms); })]).finally(() => clearTimeout(t));
}

// NetBIOS name: one "node status" question to UDP 137, which Windows PCs and many NAS boxes answer.
function netbiosName(ip, ms = 1200) {
  return new Promise((resolve) => {
    const sock = createSocket("udp4");
    const done = (v) => { try { sock.close(); } catch {} resolve(v); };
    const timer = setTimeout(() => done(null), ms);
    sock.on("error", () => { clearTimeout(timer); done(null); });
    sock.on("message", (msg) => {
      clearTimeout(timer);
      try {
        // Header 12 bytes, echoed name (34), type/class/ttl/len (10), then the name count and 18-byte rows.
        let off = 12 + 34 + 10;
        const count = msg[off]; off += 1;
        for (let i = 0; i < count; i++, off += 18) {
          const name = msg.slice(off, off + 15).toString("latin1").trim();
          const suffix = msg[off + 15], group = msg[off + 16] & 0x80;
          if (suffix === 0x00 && !group && name) return done(name);
        }
      } catch {}
      done(null);
    });
    // A wildcard "*" node status request.
    const q = Buffer.alloc(50);
    q.writeUInt16BE(0x4b1d, 0); q.writeUInt16BE(0, 2); q.writeUInt16BE(1, 4);
    q[12] = 0x20; q[13] = 0x43; q[14] = 0x4b; // "*" encoded: 'C''K' then 30 x 'A'
    for (let i = 15; i < 45; i++) q[i] = 0x41;
    q[45] = 0; q.writeUInt16BE(0x21, 46); q.writeUInt16BE(1, 48);
    sock.send(q, 137, ip, (err) => { if (err) { clearTimeout(timer); done(null); } });
  });
}

// mDNS name: ask the device itself (unicast to port 5353) for the name behind its address.
function mdnsName(ip, ms = 1200) {
  return new Promise((resolve) => {
    const sock = createSocket("udp4");
    const done = (v) => { try { sock.close(); } catch {} resolve(v); };
    const timer = setTimeout(() => done(null), ms);
    sock.on("error", () => { clearTimeout(timer); done(null); });
    sock.on("message", (msg) => {
      clearTimeout(timer);
      try {
        const ans = msg.readUInt16BE(6);
        let off = 12;
        const skipName = () => { while (off < msg.length) { const l = msg[off]; if (l === 0) { off++; return; } if ((l & 0xc0) === 0xc0) { off += 2; return; } off += l + 1; } };
        const readName = (o) => { const parts = []; let jumps = 0; while (o < msg.length && jumps < 8) { const l = msg[o]; if (l === 0) break; if ((l & 0xc0) === 0xc0) { o = ((l & 0x3f) << 8) | msg[o + 1]; jumps++; continue; } parts.push(msg.slice(o + 1, o + 1 + l).toString("utf8")); o += l + 1; } return parts.join("."); };
        const qd = msg.readUInt16BE(4);
        for (let i = 0; i < qd; i++) { skipName(); off += 4; }
        for (let i = 0; i < ans; i++) {
          skipName();
          const type = msg.readUInt16BE(off); const len = msg.readUInt16BE(off + 8); off += 10;
          if (type === 12) return done(readName(off));
          off += len;
        }
      } catch {}
      done(null);
    });
    const rev = ip.split(".").reverse().join(".") + ".in-addr.arpa";
    const labels = rev.split(".").map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)]));
    const q = Buffer.concat([Buffer.from([0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]), ...labels, Buffer.from([0, 0, 12, 0x80, 1])]);
    sock.send(q, 5353, ip, (err) => { if (err) { clearTimeout(timer); done(null); } });
  });
}

// The first line an SSH server sends, like "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13". Nothing is sent back.
function sshBanner(ip, ms = 1500) {
  return new Promise((resolve) => {
    const s = new Socket();
    let buf = "";
    const done = (v) => { s.destroy(); resolve(v); };
    s.setTimeout(ms, () => done(null));
    s.on("error", () => done(null));
    s.on("data", (d) => { buf += d.toString("latin1"); const line = buf.split(/\r?\n/)[0]; if (buf.includes("\n") || buf.length > 200) done(/^SSH-/.test(line) ? line.slice(0, 120) : null); });
    s.connect(22, ip);
  });
}

// IPP Get-Printer-Attributes asking only for printer-make-and-model: the question a computer asks
// when it adds a printer. Nothing is printed or changed.
function ippModel(ip, ms = 2000) {
  const str = (tag, name, value) => { const n = Buffer.from(name), v = Buffer.from(value); const b = Buffer.alloc(5 + n.length + v.length); b[0] = tag; b.writeUInt16BE(n.length, 1); n.copy(b, 3); b.writeUInt16BE(v.length, 3 + n.length); v.copy(b, 5 + n.length); return b; };
  const body = Buffer.concat([
    Buffer.from([1, 1, 0, 0x0b, 0, 0, 0, 1, 0x01]),
    str(0x47, "attributes-charset", "utf-8"), str(0x48, "attributes-natural-language", "en"),
    str(0x45, "printer-uri", `ipp://${ip}:631/ipp/print`), str(0x44, "requested-attributes", "printer-make-and-model"),
    Buffer.from([0x03]),
  ]);
  return new Promise((resolve) => {
    const done = (v) => resolve(v);
    const req = httpRequest({ host: ip, port: 631, path: "/ipp/print", method: "POST", headers: { "Content-Type": "application/ipp", "Content-Length": body.length }, timeout: ms }, (res) => {
      const chunks = []; let size = 0;
      res.on("data", (c) => { size += c.length; if (size < 65536) chunks.push(c); else res.destroy(); });
      res.on("end", () => {
        const buf = Buffer.concat(chunks), key = Buffer.from("printer-make-and-model");
        const at = buf.indexOf(key);
        if (at < 3) return done(null);
        const len = buf.readUInt16BE(at + key.length);
        done(buf.slice(at + key.length + 2, at + key.length + 2 + Math.min(len, 120)).toString("utf8") || null);
      });
      res.on("error", () => done(null));
    });
    req.on("timeout", () => { req.destroy(); done(null); });
    req.on("error", () => done(null));
    req.end(body);
  });
}

// SNMP read of the device's own description (sysDescr) and first device description (hrDeviceDescr),
// with the read-only "public" community. One GET, nothing written.
function snmpDescr(ip, ms = 1500) {
  const tlv = (tag, ...parts) => { const v = Buffer.concat(parts); const len = v.length < 128 ? Buffer.from([v.length]) : Buffer.from([0x81, v.length]); return Buffer.concat([Buffer.from([tag]), len, v]); };
  const oid = (dotted) => { const n = dotted.split(".").map(Number); const out = [40 * n[0] + n[1]]; for (const x of n.slice(2)) { const b = []; let y = x; do { b.unshift(y & 0x7f); y >>= 7; } while (y); out.push(...b.map((v, i) => (i < b.length - 1 ? v | 0x80 : v))); } return tlv(0x06, Buffer.from(out)); };
  const OIDS = ["1.3.6.1.2.1.25.3.2.1.3.1", "1.3.6.1.2.1.1.1.0"];
  const msg = tlv(0x30, tlv(0x02, Buffer.from([1])), tlv(0x04, Buffer.from("public")),
    tlv(0xa0, tlv(0x02, Buffer.from([0x13, 0x37])), tlv(0x02, Buffer.from([0])), tlv(0x02, Buffer.from([0])),
      tlv(0x30, ...OIDS.map((o) => tlv(0x30, oid(o), Buffer.from([0x05, 0]))))));
  return new Promise((resolve) => {
    const sock = createSocket("udp4");
    const done = (v) => { try { sock.close(); } catch {} resolve(v); };
    const timer = setTimeout(() => done(null), ms);
    sock.on("error", () => { clearTimeout(timer); done(null); });
    sock.on("message", (buf) => {
      clearTimeout(timer);
      // Pull every OCTET STRING after the community string; the first readable one is the best answer.
      const found = [];
      for (let i = 0; i < buf.length - 2; i++) {
        if (buf[i] !== 0x04) continue;
        let len = buf[i + 1], off = i + 2;
        if (len === 0x81) { len = buf[i + 2]; off = i + 3; }
        if (len < 3 || off + len > buf.length) continue;
        const t = buf.slice(off, off + len).toString("latin1");
        if (t !== "public" && /^[\x20-\x7e]+$/.test(t)) found.push(t);
        i = off + len - 1;
      }
      done(found[0] || null);
    });
    sock.send(msg, 161, ip, (err) => { if (err) { clearTimeout(timer); done(null); } });
  });
}

// Remote Desktop: the first message any Remote Desktop client sends, asking for TLS. The answer says whether
// the computer insists on Network Level Authentication (sign in before the login screen). No sign-in is tried.
export function parseRdpNeg(buf) {
  if (!buf || buf.length < 19 || buf[0] !== 3 || (buf[5] & 0xf0) !== 0xd0) return { nla: null };
  const type = buf[11], value = buf.readUInt32LE(15);
  if (type === 3) return { nla: value === 5 ? true : value === 2 ? false : null, failure: value }; // 5 HYBRID_REQUIRED, 2 SSL_NOT_ALLOWED
  if (type === 2) return { nla: value === 2 || value === 8 ? true : false, selected: value }; // picked TLS alone: no NLA
  return { nla: null };
}
function rdpNla(ip, ms = 2500) {
  return new Promise((resolve) => {
    const s = new Socket();
    let buf = Buffer.alloc(0);
    const done = (v) => { s.destroy(); resolve(v); };
    s.setTimeout(ms, () => done({ nla: null }));
    s.on("error", () => done({ nla: null }));
    s.on("data", (d) => { buf = Buffer.concat([buf, d]); if (buf.length >= 19) done(parseRdpNeg(buf)); });
    s.on("close", () => done(parseRdpNeg(buf)));
    s.connect(3389, ip, () => s.write(Buffer.from([0x03, 0, 0, 0x13, 0x0e, 0xe0, 0, 0, 0, 0, 0, 0x01, 0, 0x08, 0, 0x01, 0, 0, 0])));
  });
}

// VNC: read the server's list of sign-in types, the way a viewer starts. Type 1 means no password at all.
// Nothing is chosen and no sign-in is tried; the connection is closed after the list.
function vncAuth(ip, port = 5900, ms = 2500) {
  return new Promise((resolve) => {
    const s = new Socket();
    let buf = Buffer.alloc(0), sentVersion = false, ver = "";
    const done = (v) => { s.destroy(); resolve(v); };
    s.setTimeout(ms, () => done({ noAuth: null }));
    s.on("error", () => done({ noAuth: null }));
    s.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      if (!sentVersion) {
        if (buf.length < 12) return;
        ver = buf.slice(0, 12).toString("latin1");
        if (!/^RFB \d{3}\.\d{3}\n$/.test(ver)) return done({ noAuth: null });
        sentVersion = true;
        buf = buf.slice(12);
        s.write(Buffer.from(/003\.00[3-6]/.test(ver) ? "RFB 003.003\n" : "RFB 003.008\n"));
        if (!buf.length) return;
      }
      if (/003\.00[3-6]/.test(ver)) { if (buf.length >= 4) done({ noAuth: buf.readUInt32BE(0) === 1 }); return; }
      if (buf.length >= 1 && buf.length >= 1 + buf[0]) done({ noAuth: buf[0] === 0 ? null : [...buf.slice(1, 1 + buf[0])].includes(1) });
    });
    s.connect(port, ip);
  });
}

/** One RTSP DESCRIBE with no credentials, read-only: 401 means the stream asks for a password,
 *  200 means it plays for anyone. Anything else (404 on the root path, no answer) is no clear answer. */
export function parseRtspStatus(text) {
  const code = Number(String(text).match(/^RTSP\/1\.\d (\d{3})/)?.[1]);
  return code === 401 ? { open: false } : code === 200 ? { open: true } : { open: null };
}
function rtspAuth(ip, port = 554, ms = 2500) {
  return new Promise((resolve) => {
    const s = new Socket();
    let buf = "";
    const done = (v) => { s.destroy(); resolve(v); };
    s.setTimeout(ms, () => done({ open: null }));
    s.on("error", () => done({ open: null }));
    s.on("data", (d) => { buf += d.toString("latin1"); if (/\r?\n/.test(buf)) done(parseRtspStatus(buf)); });
    s.connect(port, ip, () => s.write(`DESCRIBE rtsp://${ip}:${port}/ RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\nUser-Agent: Hard Keel Security Risk Scanner\r\n\r\n`));
  });
}

export const realIdIO = {
  reverse: (ip) => withTimeout(dnsp.reverse(ip).then((n) => n[0] || null), 1500),
  netbios: (ip) => netbiosName(ip),
  mdns: (ip) => mdnsName(ip),
  sshBanner: (ip) => sshBanner(ip),
  rdp: (ip) => rdpNla(ip),
  vnc: (ip, port) => vncAuth(ip, port),
  rtsp: (ip, port) => rtspAuth(ip, port),
  printer: async (ip, open) => (open.includes(631) ? await ippModel(ip) : null) || (await snmpDescr(ip)),
};

const PRINTERISH = new Set(["HP", "Epson", "Brother", "Canon", "Xerox", "Lexmark", "Kyocera", "Ricoh"]);
const looksLikePrinter = (open, mac, pages) =>
  open.includes(631) || open.includes(9100) || open.includes(515) ||
  /laserjet|officejet|deskjet|epson|brother|canon|printer|ipp/i.test(pages.map((p) => p.text).join(" ")) ||
  (PRINTERISH.has(makerOf(mac)?.maker) && !open.includes(3389) && !open.includes(445));

/**
 * Identify each live device. seen: Map ip -> { open[], pages[], scannerLabel }. arp: [{ ip, mac }].
 * Runs a few devices at a time, with a time limit each, and reports progress.
 */
export async function identifyDevices(seen, { io = realIdIO, arp = [], gateways = [], log, progress = () => {}, perDeviceMs = 4000, poolSize = 6 } = {}) {
  const macs = new Map(arp.map((r) => [r.ip, r.mac]));
  const ips = [...seen.keys()];
  const out = new Map();
  let doneCount = 0;
  const one = async (ip) => {
    const s = seen.get(ip);
    const open = s.open || [];
    const [dns, netbios, mdns, banner, printer] = await Promise.all([
      io.reverse(ip).catch(() => null),
      io.netbios(ip).catch(() => null), // one small UDP question; Windows PCs and NAS boxes answer with their name
      io.mdns(ip).catch(() => null),
      open.includes(22) ? io.sshBanner(ip).catch(() => null) : null,
      io.printer && looksLikePrinter(open, macs.get(ip), s.pages || []) ? io.printer(ip, open).catch(() => null) : null,
    ]);
    return { dns, netbios, mdns, banner, printer };
  };
  const queue = [...ips];
  await Promise.all(Array.from({ length: Math.min(poolSize, queue.length) }, async () => {
    while (queue.length) {
      const ip = queue.shift();
      progress(doneCount, ips.length, ip);
      const got = await withTimeout(one(ip), perDeviceMs, { dns: null, netbios: null, mdns: null, banner: null, printer: null });
      const s = seen.get(ip);
      const d = describeDevice({ ip, open: s.open, pages: s.pages, scannerLabel: s.scannerLabel, mac: macs.get(ip), banner: got.banner, printer: got.printer, names: got, isGateway: gateways.includes(ip), gatewayKnown: gateways.length > 0 });
      out.set(ip, d);
      log?.record?.("network", ip, `named it from ${d.basis.length ? d.basis.join(", ") : "nothing it shared"}: ${d.label}`);
      doneCount++;
      progress(doneCount, ips.length, ip);
    }
  }));
  return out;
}
