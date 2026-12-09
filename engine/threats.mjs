// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The threat file: the names, IDs and dates the checks look for. One copy ships in the app; newer copies
// come from breakwater.hardkeel.com, signed by Hard Keel, and are used only when the signature checks out.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { createPublicKey, verify } from "node:crypto";

export const THREATS_URL = "https://breakwater.hardkeel.com/threats/v1/threats.json";
// Hard Keel's signing key (Ed25519, SPKI PEM). Until it's set, the app sticks to the copy it shipped with.
export const PUBLIC_KEY_PEM = null;

const BUNDLED = new URL("../threats/threats.json", import.meta.url);
const REQUIRED = ["version", "windowsSupport", "remoteTools", "vpns", "interceptionRoots", "blockers", "resolvers", "waysIn"];

export function validThreats(t) {
  return Boolean(t && typeof t === "object" && Number.isInteger(t.version) && REQUIRED.every((k) => k in t));
}

/** True when sig (base64) is Hard Keel's Ed25519 signature over the exact bytes of body. */
export function signatureOk(body, sig, pem = PUBLIC_KEY_PEM) {
  if (!pem || !sig) return false;
  try { return verify(null, Buffer.from(body), createPublicKey(pem), Buffer.from(String(sig).trim(), "base64")); } catch { return false; }
}

/** The best threat file on hand: a saved signed update if it's newer than the bundled one, else the bundled one. */
export function loadThreats({ cachePath, pem = PUBLIC_KEY_PEM } = {}) {
  const bundled = JSON.parse(readFileSync(BUNDLED, "utf8"));
  if (!cachePath || !pem) return bundled;
  try {
    const body = readFileSync(cachePath, "utf8");
    const sig = readFileSync(`${cachePath}.sig`, "utf8");
    const t = JSON.parse(body);
    if (signatureOk(body, sig, pem) && validThreats(t) && t.version > bundled.version) return t;
  } catch {}
  return bundled;
}

/**
 * Fetches the latest threat file and keeps it if it's signed, valid and newer. Sends nothing about the computer.
 * Returns { updated: bool, version, reason? }.
 */
export async function updateThreats({ cachePath, current, pem = PUBLIC_KEY_PEM, fetchImpl = fetch, url = THREATS_URL } = {}) {
  if (!pem) return { updated: false, version: current?.version, reason: "updates aren't switched on in this version" };
  try {
    const [b, s] = await Promise.all([fetchImpl(url), fetchImpl(`${url}.sig`)]);
    if (!b.ok || !s.ok) return { updated: false, version: current?.version, reason: "couldn't reach the update server" };
    const body = await b.text();
    const sig = await s.text();
    if (!signatureOk(body, sig, pem)) return { updated: false, version: current?.version, reason: "the update's signature didn't check out" };
    const t = JSON.parse(body);
    if (!validThreats(t)) return { updated: false, version: current?.version, reason: "the update was incomplete" };
    if (current && t.version <= current.version) return { updated: false, version: current.version };
    mkdirSync(dirname(cachePath), { recursive: true });
    writeFileSync(cachePath, body);
    writeFileSync(`${cachePath}.sig`, sig);
    return { updated: true, version: t.version };
  } catch {
    return { updated: false, version: current?.version, reason: "couldn't reach the update server" };
  }
}
