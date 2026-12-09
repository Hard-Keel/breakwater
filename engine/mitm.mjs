// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Looks for signs that someone is sitting between this computer and the rest of the network:
// a "man in the middle." It only reads what the operating system already knows and makes a few
// ordinary lookups to trusted places for comparison. It changes nothing, sends no attack traffic,
// and needs no admin rights. Where a check can't run without admin, it says so and moves on.
//
// What it looks at:
//  - ARP table: two addresses sharing one hardware ID, the classic sign of ARP spoofing.
//  - DHCP: a second machine handing out network settings that isn't your router.
//  - DNS: your network answering a name lookup differently from a trusted resolver.
//  - TLS: a well-known website presenting a certificate your computer doesn't trust.
//  - Promiscuous mode: a network card quietly reading traffic that isn't addressed to it (best effort,
//    and often a false alarm, so it's labelled as unreliable).
//
// Every finding is written to be calm and plain: what it means and the one thing to do about it.
import { execFile } from "node:child_process";
import { readFile, readdir } from "node:fs/promises";
import dns from "node:dns/promises";
import { getServers } from "node:dns";
import tls from "node:tls";
import os from "node:os";
import https from "node:https";

const run = (cmd, args, timeoutMs = 4000) =>
  new Promise((resolve) => {
    execFile(cmd, args, { timeout: timeoutMs, windowsHide: true }, (err, stdout) => {
      resolve(err && !stdout ? "" : String(stdout || ""));
    });
  });

// A MAC that is clearly not a real neighbour: all-zero, broadcast, or "incomplete" rows.
const DEAD_MAC = new Set(["00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"]);
const normMac = (m) => String(m || "").trim().toLowerCase().replace(/-/g, ":");
const isMac = (m) => /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(m);

/** Real reads from this computer. Each one degrades to null/[] rather than throwing. */
export const realSys = {
  // [{ ip, mac }] from the OS address table. `arp -a` works on Windows, macOS and Linux.
  async arpTable() {
    const out = await run("arp", ["-a"]);
    const rows = [];
    for (const line of out.split(/\r?\n/)) {
      const ip = (line.match(/(\d{1,3}(?:\.\d{1,3}){3})/) || [])[1];
      const macRaw = (line.match(/([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}/) || [])[0];
      if (!ip || !macRaw) continue;
      const mac = normMac(macRaw);
      if (!isMac(mac) || DEAD_MAC.has(mac)) continue;
      rows.push({ ip, mac });
    }
    return rows;
  },

  // The default gateway IP(s), best effort per platform.
  async gateways() {
    const found = new Set();
    const plat = process.platform;
    let out = "";
    if (plat === "linux") out = await run("ip", ["route", "show", "default"]);
    else if (plat === "darwin") out = await run("route", ["-n", "get", "default"]);
    else if (plat === "win32") out = await run("route", ["print", "0.0.0.0"]);
    for (const m of out.matchAll(/(\d{1,3}(?:\.\d{1,3}){3})/g)) {
      const ip = m[1];
      if (ip !== "0.0.0.0" && ip !== "255.255.255.255" && !ip.startsWith("127.")) found.add(ip);
    }
    // On Windows the route table lists the gateway as the third column; keep private-looking ones.
    return [...found].filter((ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(ip) || plat !== "win32");
  },

  // The resolvers this computer is configured to use.
  resolvers() {
    try { return getServers(); } catch { return []; }
  },

  // The DHCP server(s) that gave this computer its settings, best effort per platform. null = couldn't tell.
  async dhcpServers() {
    const plat = process.platform;
    const ids = new Set();
    try {
      if (plat === "win32") {
        const out = await run("ipconfig", ["/all"], 5000);
        for (const m of out.matchAll(/DHCP Server[ .]*:\s*(\d{1,3}(?:\.\d{1,3}){3})/gi)) ids.add(m[1]);
        return ids.size ? [...ids] : null;
      }
      if (plat === "darwin") {
        for (const iface of ["en0", "en1"]) {
          const out = await run("ipconfig", ["getpacket", iface], 4000);
          const m = out.match(/server_identifier[^\d]*(\d{1,3}(?:\.\d{1,3}){3})/i);
          if (m) ids.add(m[1]);
        }
        return ids.size ? [...ids] : null;
      }
      if (plat === "linux") {
        const paths = [
          "/var/lib/dhcp/dhclient.leases",
          "/var/lib/dhcpcd/dhcpcd.leases",
          "/run/systemd/netif/leases",
        ];
        for (const p of paths) {
          const text = await readFile(p, "utf8").catch(() => "");
          for (const m of text.matchAll(/dhcp-server-identifier\s+(\d{1,3}(?:\.\d{1,3}){3})/gi)) ids.add(m[1]);
          for (const m of text.matchAll(/^SERVER_ADDRESS=(\d{1,3}(?:\.\d{1,3}){3})/gim)) ids.add(m[1]);
        }
        return ids.size ? [...ids] : null;
      }
    } catch { /* fall through */ }
    return null;
  },

  // Resolve a name the ordinary way (through the configured resolver).
  async sysLookup(name) {
    try { return (await dns.resolve4(name)).sort(); } catch { return null; }
  },

  // Resolve a name through a trusted resolver over HTTPS, for comparison. null = couldn't reach it.
  dohLookup(name) {
    return new Promise((resolve) => {
      const req = https.request(
        `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=A`,
        { headers: { accept: "application/dns-json" }, timeout: 5000 },
        (res) => {
          let body = "";
          res.on("data", (d) => (body += d));
          res.on("end", () => {
            try {
              const j = JSON.parse(body);
              const a = (j.Answer || []).filter((x) => x.type === 1).map((x) => x.data).sort();
              resolve(a.length ? a : null);
            } catch { resolve(null); }
          });
        },
      );
      req.on("timeout", () => { req.destroy(); resolve(null); });
      req.on("error", () => resolve(null));
      req.end();
    });
  },

  // Connect TLS to a known host and report whether the certificate is trusted. { ok, authorized, issuer, reason }
  tlsCheck(host) {
    return new Promise((resolve) => {
      const socket = tls.connect(
        { host, port: 443, servername: host, timeout: 6000, rejectUnauthorized: true },
        () => {
          const cert = socket.getPeerCertificate();
          const issuer = cert?.issuer?.O || cert?.issuer?.CN || "";
          socket.end();
          resolve({ ok: true, authorized: socket.authorized, issuer, reason: "" });
        },
      );
      socket.on("error", (e) => {
        // A certificate error (untrusted chain, wrong name) is the interesting case; a plain network
        // failure is not. authorizationError tells them apart.
        const certErr = socket.authorizationError || (/cert|self.signed|unable to verify/i.test(e.message) ? e.message : "");
        resolve({ ok: false, authorized: false, issuer: "", reason: certErr ? `cert:${certErr}` : `net:${e.code || e.message}` });
      });
      socket.on("timeout", () => { socket.destroy(); resolve({ ok: false, authorized: false, issuer: "", reason: "net:timeout" }); });
    });
  },

  // Best effort: is any interface in promiscuous mode? Linux reads the flags bit; elsewhere null (can't tell).
  async promisc() {
    if (process.platform !== "linux") return null;
    try {
      const names = await readdir("/sys/class/net");
      const on = [];
      for (const n of names) {
        const flags = await readFile(`/sys/class/net/${n}/flags`, "utf8").catch(() => "");
        const v = parseInt(flags.trim(), 16);
        if (Number.isFinite(v) && (v & 0x100)) on.push(n); // IFF_PROMISC
      }
      return { supported: true, interfaces: on };
    } catch { return null; }
  },
};

// Names whose trusted answer is stable and well known, so a different local answer is a real signal.
const DNS_ANCHORS = [
  { name: "one.one.one.one", known: ["1.0.0.1", "1.1.1.1"] },
  { name: "dns.google", known: ["8.8.4.4", "8.8.8.8"] },
];
const TLS_HOSTS = ["cloudflare.com", "www.google.com"];

const sameSet = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/**
 * Run the man-in-the-middle checks. Everything is read-only.
 * Returns a result in the planner's shape, area "network-mitm".
 */
export async function runMitm({ sys = realSys, log, emit = () => {}, quiet = false } = {}) {
  const res = {
    area: "network-mitm",
    findings: [],
    checked: [],
    strengths: [],
    errors: [],
    skipped: [],
  };
  const note = (area, target, what) => log?.record?.(area, target, what);
  const add = (f) => { res.findings.push(f); if (!quiet) emit({ type: "finding", area: "network", target: f.target, label: "Network", title: f.title, algorithm: f.algorithm, risk: f.risk }); };

  let gateways = [];
  try { gateways = await sys.gateways(); } catch { gateways = []; }
  const gw = gateways[0] || "your router";

  // 1) ARP: one hardware ID claiming more than one address.
  try {
    note("network", "address table", "read the ARP table (read-only)");
    const rows = await sys.arpTable();
    if (!rows || !rows.length) {
      res.skipped.push("Address table (ARP) · nothing to read");
    } else {
      res.checked.push("Address table (ARP)");
      const byMac = new Map();
      for (const { ip, mac } of rows) {
        if (!byMac.has(mac)) byMac.set(mac, new Set());
        byMac.get(mac).add(ip);
      }
      let flagged = false;
      for (const [mac, ips] of byMac) {
        if (ips.size >= 2) {
          flagged = true;
          const list = [...ips].sort();
          const hitsGw = gateways.some((g) => ips.has(g));
          add({
            area: "network",
            target: `${hitsGw ? gw : list[0]} (ARP)`,
            ruleId: "net-arp-duplicate",
            ips: hitsGw ? [...gateways.filter((g) => ips.has(g)), ...list.filter((x) => !gateways.includes(x))] : list,
            mac,
            title: "Two addresses on your network share one device",
            algorithm: "Possible ARP spoofing",
            primitive: "setting",
            risk: "exposed",
            severity: hitsGw ? "critical" : "high",
            internetFacing: false,
            fix: `The addresses ${list.join(" and ")} answer with the same hardware ID, which can mean one device is quietly posing as another${hitsGw ? ", including your router" : ""}. It can also be harmless (some setups share a card). If you didn't expect it, disconnect from this network, reconnect, and run the check again from a wired connection if you can. If it keeps showing, ask whoever runs the network to look.`,
          });
        }
      }
    }
  } catch (e) { res.errors.push({ area: "network", target: "ARP", kind: "read", message: String(e?.message || e) }); }

  // 2) DHCP: a settings-giver that isn't the router, or more than one.
  try {
    const servers = await sys.dhcpServers();
    if (servers == null) {
      res.skipped.push("DHCP server · needs admin access to check");
    } else {
      note("network", "DHCP", "read which server gave this computer its settings");
      res.checked.push("DHCP server");
      const unexpected = servers.filter((s) => gateways.length && !gateways.includes(s));
      if (servers.length > 1 || unexpected.length) {
        add({
          area: "network",
          target: `${(unexpected[0] || servers[0])} (DHCP)`,
          ruleId: "net-rogue-dhcp",
          title: "A machine other than your router is handing out network settings",
          algorithm: "Possible rogue DHCP server",
          primitive: "setting",
          risk: "exposed",
          severity: "high",
          internetFacing: false,
          fix: `Your computer was given its settings by ${servers.join(" and ")}, and your router is ${gw}. A second machine giving out settings can route your traffic through itself. If you don't recognise it, disconnect, and ask whoever runs the network which device that is before reconnecting.`,
        });
      }
    }
  } catch (e) { res.errors.push({ area: "network", target: "DHCP", kind: "read", message: String(e?.message || e) }); }

  // 3) DNS: the network answering a name lookup differently from a trusted resolver.
  try {
    note("network", "name lookups", "compared a few lookups against a trusted resolver");
    let checkedAny = false, flagged = false;
    for (const { name, known } of DNS_ANCHORS) {
      const local = await sys.sysLookup(name);
      if (!local) continue;
      checkedAny = true;
      const trusted = (await sys.dohLookup(name)) || known;
      if (!sameSet(local, trusted)) {
        flagged = true;
        add({
          area: "network",
          target: `${name} (DNS)`,
          ruleId: "net-dns-mismatch",
          title: "A name lookup points somewhere unexpected",
          algorithm: "Possible DNS redirection",
          primitive: "setting",
          risk: "exposed",
          severity: "high",
          internetFacing: false,
          fix: `Looking up ${name} on this network gave ${local.join(", ")}, where a trusted resolver gives ${trusted.join(", ")}. That can mean your network is sending name lookups somewhere they shouldn't go. Some guest and office networks do this on purpose. If it's your own network, set your resolver to a trusted one (for example 1.1.1.1) and run the check again.`,
        });
      }
    }
    if (checkedAny) res.checked.push("Name lookups (DNS)");
    else res.skipped.push("Name lookups (DNS) · couldn't reach a resolver to compare");
  } catch (e) { res.errors.push({ area: "network", target: "DNS", kind: "read", message: String(e?.message || e) }); }

  // 4) TLS: a known website presenting a certificate this computer doesn't trust.
  try {
    note("network", "certificates", "checked certificates on a couple of well-known sites");
    let checkedAny = false, flagged = false;
    for (const host of TLS_HOSTS) {
      const r = await sys.tlsCheck(host);
      if (!r.ok && r.reason.startsWith("net:")) continue; // couldn't connect; not a cert problem
      checkedAny = true;
      if (!r.authorized) {
        flagged = true;
        add({
          area: "network",
          target: `${host} (TLS)`,
          ruleId: "net-tls-untrusted",
          title: "A known website presented a certificate your computer doesn't trust",
          algorithm: "Possible TLS interception",
          primitive: "setting",
          risk: "exposed",
          severity: "high",
          internetFacing: false,
          fix: `When this computer connected to ${host}, the certificate didn't check out (${r.reason.replace(/^cert:/, "") || "untrusted"}). A workplace proxy does this on purpose and installs its own trusted certificate; if that's not where you are, something may be reading your encrypted traffic. On a network you don't control, avoid signing in to anything and check with whoever runs it.`,
        });
      }
    }
    if (checkedAny) res.checked.push("Certificates on known sites (TLS)");
    else res.skipped.push("Certificates on known sites (TLS) · couldn't reach them to check");
  } catch (e) { res.errors.push({ area: "network", target: "TLS", kind: "read", message: String(e?.message || e) }); }

  // 5) Promiscuous mode: best effort, labelled unreliable.
  try {
    const p = await sys.promisc();
    if (p == null || !p.supported) {
      res.skipped.push("Listening mode (promiscuous) · can't be checked reliably on this computer");
    } else {
      res.checked.push("Listening mode (promiscuous)");
      if (p.interfaces.length) {
        add({
          area: "network",
          target: `${p.interfaces[0]} (interface)`,
          ruleId: "net-promisc",
          title: "A network card is set to read all traffic (this check is unreliable)",
          algorithm: "Possible packet capture",
          primitive: "setting",
          risk: "exposed",
          severity: "medium",
          internetFacing: false,
          fix: `The network card ${p.interfaces.join(", ")} is in a mode that reads traffic not meant for it. This is often harmless, for example a virtual machine, a container, or capture software you run yourself, so treat it as a prompt to check rather than an alarm. If you don't run anything like that, restart the computer and run the check again.`,
        });
      }
    }
  } catch (e) { res.errors.push({ area: "network", target: "promiscuous", kind: "read", message: String(e?.message || e) }); }

  return res;
}
