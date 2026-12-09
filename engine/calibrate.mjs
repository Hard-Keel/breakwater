// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Rates each finding for where it really is. The scanners flag what they see; this decides how much it
// matters: what the device is, whether the internet can reach it, and whether it may be harmless.
//
// Three tiers:
//   "exposed"   Fix now: open to attack today (a default password, a setup page, a port forwarded from
//               the internet, Remote Desktop without its sign-in protection).
//   "hardening" A real weakness, but on your own private network the risk is low.
//   "check"     Often harmless or expected; confirm it's yours.
//   Both show as "Worth a look" and don't lower the grade.
// Quantum findings ("quantum-vulnerable") and leaked secrets are left exactly as the scanner rated them.

const IOT = /printer|camera|smart|hub|tv|speaker|thermostat|doorbell|plug|light|vacuum|nas|recorder|dvr|nvr/i;
const TOOL_NAMES = { 5938: "TeamViewer", 7070: "AnyDesk", 8040: "a remote support tool" };

const ipOf = (target) => String(target).split(/[: ]/)[0];
const portOf = (target) => Number(String(target).match(/^[\d.]+:(\d+)/)?.[1]) || null;

/** What a person would call this device, from what the naming pass found. */
function nameOf(ip, ctx) {
  const d = ctx.devices?.[ip];
  // Titles use the short name ("HP printer (LaserJet Pro M404dn)"); the network name stays in the address line.
  const label = String(d?.label || ctx.labels?.[ip] || "").split(", ")[0];
  return label && label !== "Unknown device" ? (/^Probably an? /.test(label) ? label.replace(/^Probably an? /, "what looks like a ") : `the ${label}`) : `the device at ${ip}`;
}
const kindOf = (ip, ctx) => ctx.devices?.[ip]?.kind || "";
const article = (s) => (/^the |^your /i.test(s) ? s : /^[aeiou]/i.test(s) ? `an ${s}` : `a ${s}`);

/** Steps for a device that can't protect itself well: put it where only what needs it can reach it. */
function isolate(name, what = "it") {
  return [
    `Put ${name} on its own network. Most home routers have a guest or smart-device network for this; on business equipment, give it a separate VLAN.`,
    `Allow only the computers that use ${what} to reach it, with one firewall rule from your main network.`,
  ];
}

const tier = (f, risk, severity, extra = {}) => ({ ...f, risk, severity, ...extra });

/**
 * ctx: { devices: {ip: {label, kind, maker}}, labels: {ip: label}, internet: Set("ip:port"),
 *        rdp: Map(ip -> {nla: true|false|null, tls}), vnc: Map(ip -> {noAuth: true|false|null}),
 *        rtsp: Map("ip:port" -> {open: true|false|null}),
 *        gateways: [ip] }
 * Returns the finding re-rated, or null when the closer look shows there's nothing to report.
 */
export function calibrate(f, ctx = {}) {
  const ip = ipOf(f.target);
  const port = portOf(f.target);
  const name = nameOf(ip, ctx);
  const kind = kindOf(ip, ctx);
  const at = port ? `${ip}:${port}` : ip;
  const where = (suffix = "") => `${at} (${ctx.devices?.[ip]?.label || ctx.labels?.[ip] || "Unknown device"}${suffix})`;
  const fromInternet = port && ctx.internet?.has(`${ip}:${port}`);
  const Name = name.charAt(0).toUpperCase() + name.slice(1);

  switch (f.ruleId) {
    // ---------- network: device ports and pages ----------
    case "net-telnet":
      if (fromInternet) return f;
      return tier(f, "hardening", "medium", { target: where(), title: `Telnet is on: signing in to ${name} crosses your network unencrypted`, why: "Anyone already on your network could read the password. Nobody outside it can reach Telnet.", steps: ["Turn Telnet off in the device's settings and use its web page or SSH instead."] });
    case "net-ftp":
      if (fromInternet) return f;
      return tier(f, "hardening", "low", { target: where(), title: `Plain FTP is on at ${name}`, why: "Files and the FTP password cross your network unencrypted, but only to someone already on it.", steps: ["Turn FTP off if nothing uses it, or switch to SFTP."] });
    case "net-rdp": {
      const r = ctx.rdp?.get(ip);
      if (fromInternet)
        return tier(f, "exposed", "high", { target: where(), title: `Remote Desktop on ${name} is reachable from the internet`, why: "Anyone on the internet can try to sign in, and Remote Desktop is one of the most attacked services there is.", steps: ["Remove the port forward on your router.", "Reach the computer through a VPN instead, and keep Network Level Authentication on."] });
      if (r?.nla === true) return null; // NLA on, on a private network: a pass, recorded as a strength by the caller.
      if (r?.nla === false)
        return tier(f, "exposed", "high", { target: where(), title: `Remote Desktop on ${name} doesn't require Network Level Authentication`, why: "Without it, anyone on your network reaches the Windows sign-in screen before proving who they are, which is how the worst Remote Desktop attacks get in.", steps: ["On that computer, open Settings, System, Remote Desktop, and turn on \"Require devices to use Network Level Authentication to connect\".", "Run the check again to confirm."] });
      return tier(f, "check", "low", { target: where(), title: `Remote Desktop is on for ${name}`, why: "That's fine on a private network when Network Level Authentication is on. We couldn't confirm it this time.", steps: ["On that computer, open Settings, System, Remote Desktop, and make sure \"Require devices to use Network Level Authentication to connect\" is on.", "If you don't use Remote Desktop on it, turn it off."] });
    }
    case "net-vnc": {
      const v = ctx.vnc?.get(ip);
      if (v?.noAuth === true || fromInternet)
        return tier(f, "exposed", "critical", { target: where(), title: fromInternet ? `VNC screen sharing on ${name} is reachable from the internet` : `VNC on ${name} lets anyone see and control the screen without a password`, why: "Whoever connects gets the screen, keyboard and mouse.", steps: ["Set a VNC password now, or turn VNC off.", "If you need remote access, use a VPN or a tool with its own sign-in."] });
      return tier(f, "hardening", "medium", { target: where(), title: `VNC screen sharing is on at ${name}`, why: "It asks for a password, but VNC's own encryption is weak, so someone on your network could watch a session.", steps: ["Turn VNC off if you don't use it, or reach it only through SSH or a VPN."] });
    }
    case "net-remote-tool": {
      const tool = TOOL_NAMES[port] || "A remote support tool";
      if (fromInternet) return f;
      return tier(f, "check", "low", { target: where(), title: `${tool} is installed on ${name}`, why: "That's expected if you or your IT person put it there. It's worth knowing, because whoever holds its account can reach this computer.", steps: [`If you didn't install ${tool === "A remote support tool" ? "it" : tool}, remove it.`, "If you did, turn on multi-factor sign-in for its account."] });
    }
    case "net-setup-page":
      return tier(f, "exposed", "critical", { target: where(), title: `${Name} is still on its first-time setup page`, why: "Until setup is finished, anyone on your network can take it over." });
    case "net-admin-http": {
      if (fromInternet) return f;
      if (/router|gateway|firewall|modem|access point|mesh/i.test(kind))
        return tier(f, "hardening", "medium", { target: where(), title: `Your router's admin page signs in over plain HTTP`, why: "The admin password crosses your network unencrypted, including over Wi-Fi, so someone already on your network could catch it.", steps: ["Open the admin page with https:// if the router offers it, and turn off HTTP admin access.", "Change the admin password from a wired computer, and keep remote (internet) admin off."] });
      const iot = IOT.test(kind);
      return tier(f, "hardening", "low", {
        target: where(),
        title: `The admin page on ${name} signs in without encryption`,
        why: iot
          ? `Many ${kind ? kind + "s" : "devices like this"} can't do HTTPS. The risk is someone already on your network catching its admin password, so the fix is to keep it away from everything else.`
          : "Someone already on your network could catch its admin password.",
        steps: iot
          ? ["Use the HTTPS admin page if it has one, and turn off HTTP.", ...isolate(name, /printer/i.test(kind) ? "the printer" : "it")]
          : ["Use the HTTPS admin page if it has one, and turn off HTTP.", "If it has none, change its admin password from a wired computer and keep it off guest Wi-Fi."],
      });
    }
    case "net-vendor-cert":
      return tier(f, "check", "low", { target: where(), title: `The admin page on ${name} uses its factory certificate`, why: "Normal for home and small-office devices. It only matters if people sign in to it often, because a fake page would look the same.", steps: ["Nothing to do on a home network. In an office, replace it with a certificate from your own certificate authority."] });
    case "net-printer-raw":
      if (fromInternet) return f;
      return tier(f, "hardening", "low", { target: where(), title: `${Name} takes print jobs from any device on your network`, why: "Standard for printers. Some keep copies of past jobs, so on a shared network anyone could print to it or, on some models, read stored jobs.", steps: ["Turn off stored jobs, or set them to wipe automatically, in the printer's settings.", ...isolate(name, "the printer")] });
    case "net-printer-lpd":
      return tier(f, "hardening", "low", { target: where(), title: `${Name} has old LPD printing turned on`, why: "Nothing uses LPD on a modern network, so it's one more door left open.", steps: ["Turn off LPD in the printer's settings; computers print over IPP instead."] });
    case "net-camera-stream":
      if (fromInternet) return f;
    {
      const open = ctx.rtsp?.get(`${ip}:${port || 554}`)?.open;
      if (open === true) return tier(f, "exposed", "high", { target: where(), title: `The video stream on ${name} plays without a password`, why: "Anyone on your network can watch it, with no sign-in at all.", steps: ["In the camera's settings, turn on authentication for RTSP streams and set a strong password.", ...isolate(name, "the cameras")] });
      // Behind a password is the right setup, so it's a pass, not a fix (calibrateResult files it under Looking good).
      if (open === false) return null;
      return tier(f, "hardening", "medium", { target: where(), title: `${Name} offers a video stream on your network`, why: "We couldn't tell whether the stream asks for a password. Many cameras ship with weak or no stream passwords.", steps: ["Open the camera's settings and make sure its RTSP stream requires a password, and that it isn't the default.", "Turn off streams you don't use.", ...isolate(name, "the cameras")] });
    }
    case "net-camera-dvr":
      if (fromInternet) return tier(f, "exposed", "critical", { target: where() });
      return tier(f, "hardening", "high", { target: where(), title: `${Name} has a recorder service port open`, why: "These ports have a long record of break-ins. On your own network the risk is lower, but these recorders rarely get updates.", steps: ["Update the recorder's firmware.", ...isolate(name, "the recorder")] });
    case "net-mqtt":
      return tier(f, "hardening", "low", { target: where(), title: `Smart-device messages at ${name} travel unencrypted`, why: "Anyone on your network could read or send smart-home commands.", steps: ["Use MQTT over TLS (port 8883) with a password for each device, if the hub supports it.", ...isolate(name, "your smart devices")] });
    case "net-docker-port":
      return tier(f, "check", "medium", { target: where(), title: `Something on ${name} answers on the Docker API port`, why: "If it's Docker, anyone on your network controls that machine. It may be something else using the same port.", steps: ["Check what listens on port 2375 on that machine.", "If it's Docker, bind it to the local socket only, or require TLS with client certificates."] });
    case "net-docker-api":
      return tier(f, "exposed", "critical", { target: where() });
    case "net-database-open":
      if (fromInternet) return f;
      return tier(f, "hardening", "medium", { target: where(), title: `A database on ${name} answers on your network`, why: "Often a test or home-lab setup. If it has no password, anyone on your network can read or change it.", steps: ["Bind it to localhost if only that machine uses it.", "Otherwise require a password and TLS."] });
    case "net-upnp-on":
      return tier(f, "hardening", "low", { title: "Your router lets devices open ports to the internet by themselves (UPnP)", why: "Games and some apps use it. A compromised device can use it too.", steps: ["Turn UPnP off on the router unless something you use needs it."] });
    case "net-upnp-forward":
      return f; // genuinely reachable from the internet
    case "net-default-login":
      return tier(f, "exposed", "critical", { target: where(), title: `${Name} still signs in with its factory-default password`, why: "Anyone on your network can sign in to it and change its settings." });

    // ---------- network: certificates and TLS on devices ----------
    case "net-tls-old":
      return tier(f, "hardening", "medium", { target: where(), title: `${Name} still accepts old TLS 1.0 or 1.1`, why: "Old devices often can't do better. Only someone already on your network could take advantage.", steps: ["Update its firmware, which often adds TLS 1.2.", "If it can't, keep it on its own network."] });
    case "net-cert-weak-rsa":
      return tier(f, "hardening", "medium", { target: where(), title: `${Name} uses a short RSA key on its admin page`, steps: ["Update its firmware or generate a new 2048-bit or larger certificate in its settings."] });
    case "net-cert-quantum":
      return { ...f, target: where() };

    // ---------- network: man-in-the-middle signs ----------
    case "net-arp-duplicate": {
      const ips = f.ips?.length ? f.ips : [ip];
      const gw = ips.find((x) => ctx.gateways?.includes(x));
      const who = ips.map((x) => ctx.devices?.[x]?.label).find((l) => l && l !== "Unknown device");
      const what = who ? article(who) : "one device";
      const others = ips.filter((x) => x !== (gw || ips[0]));
      return tier(f, "check", gw ? "medium" : "low", {
        target: `${gw || ips[0]} (ARP: also ${others.join(", ")})`,
        title: `${ips.join(" and ")} both answer as ${what}`,
        why: `Both addresses use the same network card${who ? ` (${who})` : ""}. Usually that's harmless: a router or mesh point with two addresses, a NAS or virtual-machine host, or a Wi-Fi extender answering for the devices behind it. Rarely, it's a device posing as another to read traffic${gw ? ", here your router" : ""}.`,
        steps: [`Check whether ${ips.join(" and ")} are both ${who ? `your ${who.replace(/^(an?|the) /i, "")}` : "the same device"} (your router's device list shows each address with its name).`, "If one of them isn't something you recognize, disconnect it and run the check again from a wired connection."],
      });
    }
    case "net-rogue-dhcp":
      return tier(f, "check", "medium", { why: "Often a mesh system, a second router or an ad-blocker like Pi-hole. If you don't recognize it, it could be sending your traffic through itself.", steps: [f.fix] });
    case "net-dns-mismatch":
      return tier(f, "check", "low", { why: "Often harmless: some networks and ad-blockers answer lookups themselves. It's worth confirming on your own network.", steps: [f.fix] });
    case "net-promisc":
      return tier(f, "check", "low", { why: "Usually a virtual machine, a container or capture software you run yourself.", steps: [f.fix] });
    case "net-tls-untrusted":
      return f; // a known site's certificate failing is a real warning on a home network

    // ---------- websites ----------
    case "web-tls-static-rsa":
      return f.risk === "exposed" ? tier(f, "hardening", "low", { why: "Current browsers never use it, so only very old clients are affected." }) : f;

    // ---------- this computer ----------
    case "host-schannel-old-tls":
      return tier(f, "hardening", "low", { why: "This setting matters only if this computer runs a website or other server for others.", steps: [f.fix] });
    case "host-schannel-weak-cipher":
      return tier(f, "hardening", "medium", { steps: [f.fix] });
    case "host-openssl-old-tls":
    case "host-openssl-seclevel":
    case "host-crypto-policy-legacy":
      return tier(f, "hardening", "medium", { steps: [f.fix] });
    case "host-cert-expired":
      return tier(f, "check", "low", { why: "An expired certificate in a certificate store can't be used for anything. It's safe to remove once you know it isn't needed.", steps: [f.fix] });
    case "host-cert-weak-signature":
      return tier(f, "check", "low", { why: "Older root certificates are often signed with SHA-1, and that signature is never checked. It matters only for a certificate this computer presents to others.", steps: [f.fix] });
    case "host-cert-small-rsa":
      return tier(f, "hardening", "medium", { steps: [f.fix] });
    default:
      return f;
  }
}

/** Every "ip:port" a router forwards from the internet, from the UPnP findings. */
export function internetPorts(findings) {
  const out = new Set();
  for (const f of findings) {
    const m = f.ruleId === "net-upnp-forward" && String(f.target).match(/->\s*([\d.]+):(\d+)/);
    if (m) out.add(`${m[1]}:${m[2]}`);
  }
  return out;
}

/** Re-rate a result's findings; findings that turn out fine become strengths. */
export function calibrateResult(res, ctx) {
  const findings = [];
  for (const f of res.findings || []) {
    const c = calibrate(f, ctx);
    if (c) findings.push(c);
    else if (f.ruleId === "net-rdp") (res.strengths ||= []).push({ area: "network", target: `${ipOf(f.target)}:3389`, algorithm: "RDP with NLA", title: "Remote Desktop requires Network Level Authentication" });
    else if (f.ruleId === "net-camera-stream") (res.strengths ||= []).push({ area: "network", target: `${ipOf(f.target)}:${String(f.target).split(":")[1] || 554}`, algorithm: "RTSP with a password", title: `The video stream on the ${String(ctx.devices?.[ipOf(f.target)]?.label || ctx.labels?.[ipOf(f.target)] || "camera").split(", ")[0]} asks for a password` });
  }
  res.findings = findings;
  return res;
}
