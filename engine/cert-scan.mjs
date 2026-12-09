// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Reads the certificate each secure device on the network presents, and says whether its encryption
// is one a quantum computer will break. This is what fills the "Fix before 2030" box for a network scan:
// today's certificates use RSA or elliptic-curve keys, which NIST retires by 2030 and disallows by 2035.
// It also flags a device still allowing old TLS (1.0/1.1), which is a weakness today, not a 2030 one.
//
// Read-only: it makes the same TLS handshake a browser makes, reads the certificate and the protocol
// version, and connects no further. It never logs in and changes nothing.
import { connect as tlsConnect } from "node:tls";

// Secure-admin ports worth reading a certificate from. One per device is enough for the count.
export const CERT_PORTS = [443, 8443, 4443, 5001, 7001, 9443, 10443];

// A real TLS read. Injected in tests. Resolves { keyType, bits, curve, tlsVersion, subject } or null.
function realRead(host, port, { timeoutMs = 3500 } = {}) {
  return new Promise((resolve) => {
    const s = tlsConnect({ host, port, servername: host, rejectUnauthorized: false, timeout: timeoutMs });
    const done = (v) => { s.removeAllListeners(); s.destroy(); resolve(v); };
    s.once("secureConnect", () => {
      try {
        const c = s.getPeerX509Certificate();
        const key = c?.publicKey;
        const t = key?.asymmetricKeyType || "";
        const d = key?.asymmetricKeyDetails || {};
        resolve({
          keyType: t,
          bits: d.modulusLength || 0,
          curve: d.namedCurve || "",
          tlsVersion: s.getProtocol() || "",
          subject: (c?.subject || "").replace(/\n/g, ", "),
        });
      } catch { resolve(null); }
      finally { s.removeAllListeners(); s.destroy(); }
    });
    s.once("timeout", () => done(null));
    s.once("error", () => done(null));
  });
}

// Key types a quantum computer breaks (everything in common use today). Anything else (ML-DSA, ML-KEM,
// a hybrid) we leave alone rather than claim as a strength, to keep the score honest.
const QUANTUM_KEYS = new Set(["rsa", "rsa-pss", "ec", "ed25519", "ed448", "x25519", "x448", "dsa"]);
const OLD_TLS = new Set(["TLSv1", "TLSv1.1"]);

/** Describe one device's certificate as findings. Exported for testing. */
export function certFindings(ip, port, info) {
  const out = [];
  if (!info || !info.keyType) return out;
  const kt = info.keyType.toLowerCase();
  const isRsa = kt === "rsa" || kt === "rsa-pss";
  const algo = isRsa ? `RSA-${info.bits || "?"}` : kt === "ec" ? `ECDSA ${info.curve || ""}`.trim() : info.keyType.toUpperCase();

  if (isRsa && info.bits && info.bits < 2048) {
    // A short RSA key is weak today, not a 2030 problem.
    out.push({
      area: "network", target: `${ip}:${port} (certificate)`, ruleId: "net-cert-weak-rsa",
      title: "This device's certificate uses a short RSA key", algorithm: algo,
      primitive: "public-key-encryption", risk: "weak-now", severity: "high", internetFacing: false,
      fix: `The certificate on ${ip}:${port} uses ${algo}, which is already too short to rely on. Reissue it with at least RSA-3072 (or an elliptic-curve key), and plan to move to a post-quantum certificate before 2030.`,
    });
  } else if (QUANTUM_KEYS.has(kt)) {
    out.push({
      area: "network", target: `${ip}:${port} (certificate)`, ruleId: "net-cert-quantum",
      title: "This device's certificate uses encryption quantum computers will break", algorithm: algo,
      primitive: isRsa ? "public-key-encryption" : "signature", risk: "quantum-vulnerable", severity: "medium", internetFacing: false,
      fix: `The certificate on ${ip}:${port} uses ${algo}. It is fine today, but NIST retires this kind of encryption by 2030 and disallows it by 2035. There is nothing to do this minute; plan to move this device to a post-quantum certificate when its maker offers one, and track it so it isn't missed.`,
    });
  }

  if (OLD_TLS.has(info.tlsVersion)) {
    out.push({
      area: "network", target: `${ip}:${port} (TLS)`, ruleId: "net-tls-old",
      title: "This device still allows old TLS", algorithm: info.tlsVersion,
      primitive: "protocol", risk: "weak-now", severity: "high", internetFacing: false,
      fix: `${ip}:${port} accepted ${info.tlsVersion}, which can be broken today. Turn off TLS 1.0 and 1.1 on this device and allow only TLS 1.2 or newer.`,
    });
  }
  return out;
}

/**
 * Read the certificate on each endpoint and report what it found.
 * endpoints: [{ ip, port }] (one per device is plenty). Returns a result in the planner's shape,
 * area "network-certs". Findings carry area "network" so they group under Network.
 */
export async function runCertScan(endpoints, { read = realRead, log, emit = () => {}, gapMs = 150, progress = () => {} } = {}) {
  const res = { area: "network-certs", findings: [], checked: [], strengths: [], errors: [], skipped: [] };
  for (const [i, { ip, port }] of endpoints.entries()) {
    progress(i, endpoints.length, `${ip}:${port}`);
    try {
      const info = await read(ip, port);
      if (!info) { res.skipped.push(`${ip}:${port} · no certificate read`); continue; }
      log?.record?.("network", `${ip}:${port}`, "read the certificate's encryption and TLS version");
      res.checked.push(`${ip}:${port} (certificate)`);
      for (const f of certFindings(ip, port, info)) {
        res.findings.push(f);
        emit({ type: "finding", area: "network", target: f.target, label: "Device", title: f.title, algorithm: f.algorithm, risk: f.risk });
      }
    } catch (e) {
      res.errors.push({ area: "network", target: `${ip}:${port}`, kind: "read", message: String(e?.message || e) });
    }
    if (gapMs) await new Promise((r) => setTimeout(r, gapMs));
  }
  return res;
}
