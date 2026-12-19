// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Automatic updates for Hard Keel's Windows apps. Once a day the app reads one small signed file that
// says which version is newest and where its installer is. The file counts only when two signatures on it
// check out against the release keys built into the app: Ed25519 and ML-DSA-65, so a forged file needs
// both keys, today and after quantum computers. The installer counts only when its size and SHA-256
// match what the signed file says, checked as it downloads and again just before it runs. Only a newer
// version is ever accepted, and only from Hard Keel's own downloads on GitHub.
// The same file ships in Benthic.exe and Breakwater.exe. The Microsoft Store copies never use it.
import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
import { createWriteStream, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

export const FORMAT = "hk-release-1";
// The signed fields, in the order they're signed. Anything else in the file is ignored.
export const FIELDS = ["format", "product", "channel", "version", "url", "size", "sha256", "released"];
/** Where every signed file lives: one fixed pre-release in the public downloads repo, never "latest". */
// "windows" is a copy installed for one person; "windows-machine" one installed for the whole computer.
export const manifestUrl = (product, channel = "windows") => `https://github.com/Hard-Keel/downloads/releases/download/updates/${product}-${channel}.json`;
export const CHANNELS = Object.freeze(["windows", "windows-machine"]);
const INSTALLER_PATH = "/Hard-Keel/downloads/releases/download/";
const MAX_INSTALLER = 400 * 1024 * 1024;
const MAX_MANIFEST = 65_291;
const VERSION_RE = /^(\d{1,4})\.(\d{1,4})\.(\d{1,4})$/;

/** The exact bytes a release is signed over. */
export function signedBytes(m) {
  return new TextEncoder().encode(`${FORMAT}\n${JSON.stringify(FIELDS.map((k) => m[k]))}`);
}

const b64 = (s) => (typeof s === "string" && /^[A-Za-z0-9+/]+={0,2}$/.test(s) ? Buffer.from(s, "base64") : null);

/** A release key's short id: the first 16 hex of SHA-256 over both public keys. */
export function keyIdOf(key) {
  const ed = b64(key?.ed25519), pq = b64(key?.mldsa65);
  if (ed?.length !== 32 || pq?.length !== 1952) return null;
  return createHash("sha256").update(ed).update(pq).digest("hex").slice(0, 16);
}

export function isNewer(a, b) {
  const x = VERSION_RE.exec(a), y = VERSION_RE.exec(b);
  if (!x || !y) return false;
  for (let i = 1; i <= 3; i++) if (Number(x[i]) !== Number(y[i])) return Number(x[i]) > Number(y[i]);
  return false;
}

/** May the installer (or a redirect on the way to it) come from here? */
export function allowedInstallerUrl(raw) {
  let u;
  try { u = new URL(raw); } catch { return false; }
  return u.protocol === "https:" && u.hostname === "github.com" && !u.port && !u.username && !u.password
    && !u.search && !u.hash && u.pathname.startsWith(INSTALLER_PATH) && !u.pathname.includes("..")
    && /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+\.exe$/.test(u.pathname.slice(INSTALLER_PATH.length));
}
/** GitHub answers a release download with a redirect to its own file servers. Those, and nothing else. */
export function allowedHop(raw) {
  let u;
  try { u = new URL(raw); } catch { return false; }
  if (u.protocol !== "https:" || u.port || u.username || u.password) return false;
  return u.hostname === "github.com" || u.hostname.endsWith(".githubusercontent.com");
}

/**
 * Is this signed file a release this app may install? Returns { ok: true, release } or { ok: false, why }.
 * keys: the release keys built into the app. current: the running version. channel: which kind of copy.
 */
export function checkManifest(m, { product, current, keys, channel = "windows", now = Date.now() }) {
  const fail = (why) => ({ ok: false, why });
  if (!Array.isArray(keys) || !keys.length) return fail("no-keys");
  if (!m || typeof m !== "object" || m.format !== FORMAT) return fail("format");
  if (!CHANNELS.includes(channel)) return fail("product");
  if (m.product !== product || m.channel !== channel) return fail("product");
  if (typeof m.version !== "string" || !VERSION_RE.test(m.version)) return fail("version");
  if (!allowedInstallerUrl(m.url)) return fail("url");
  if (!Number.isSafeInteger(m.size) || m.size < 1 || m.size > MAX_INSTALLER) return fail("size");
  if (typeof m.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(m.sha256)) return fail("sha256");
  const t = Date.parse(m.released);
  if (typeof m.released !== "string" || !Number.isFinite(t) || t > now + 86_400_000) return fail("released");
  const sig = m.sig;
  const key = keys.find((k) => keyIdOf(k) === sig?.keyId);
  if (!key) return fail("key");
  const msg = signedBytes(m), ed = b64(sig.ed25519), pq = b64(sig.mldsa65);
  if (ed?.length !== 64 || !pq) return fail("signature");
  let good = false;
  try {
    const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: b64(key.ed25519).toString("base64url") }, format: "jwk" });
    good = edVerify(null, msg, pub, ed) && ml_dsa65.verify(new Uint8Array(pq), msg, new Uint8Array(b64(key.mldsa65)));
  } catch { good = false; }
  if (!good) return fail("signature");
  // Checked last, so an old signed file reads as "nothing newer", not as a problem.
  if (!isNewer(m.version, current)) return fail("not-newer");
  const release = {};
  for (const k of FIELDS) release[k] = m[k];
  return { ok: true, release };
}

/** GET with redirects followed by hand, each hop checked. Returns the final response. */
export async function fetchHops(fetchImpl, url, { timeoutMs = 30_000, accept = "*/*" } = {}) {
  let at = url;
  for (let i = 0; i < 6; i++) {
    if (!allowedHop(at)) throw new Error("hop");
    const r = await fetchImpl(at, {
      headers: { "user-agent": "HardKeelUpdater", accept },
      credentials: "omit",
      cache: "no-store",
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
    if ([301, 302, 303, 307, 308].includes(r.status)) {
      const next = r.headers.get("location");
      if (!next) throw new Error("hop");
      at = new URL(next, at).href;
      continue;
    }
    if (!r.ok) throw new Error(`status ${r.status}`);
    return r;
  }
  throw new Error("hops");
}

export { MAX_MANIFEST };
export async function readManifest(fetchImpl, url) {
  const r = await fetchHops(fetchImpl, url, { timeoutMs: 15_000, accept: "application/json, application/octet-stream" });
  const text = await r.text();
  if (text.length > MAX_MANIFEST) throw new Error("too big");
  return JSON.parse(text);
}

/** SHA-256 of a file, or null if it can't be read. */
export function fileHash(path) {
  try { return createHash("sha256").update(readFileSync(path)).digest("hex"); } catch { return null; }
}
/** Is this the downloaded installer the release names, byte for byte? */
export function fileMatches(path, release) {
  try { if (statSync(path).size !== release.size) return false; } catch { return false; }
  return fileHash(path) === release.sha256;
}

export const installerName = (release) => `${release.product}-${release.version}.exe`;

/** Downloads the installer into dir, checking size and hash as it goes. Returns its path. */
export async function downloadInstaller(fetchImpl, release, dir) {
  mkdirSync(dir, { recursive: true });
  const final = join(dir, installerName(release));
  if (fileMatches(final, release)) return final;
  const part = `${final}.part`;
  rmSync(part, { force: true });
  const r = await fetchHops(fetchImpl, release.url, { timeoutMs: 10 * 60_000, accept: "application/octet-stream" });
  const hash = createHash("sha256");
  let bytes = 0;
  const out = createWriteStream(part);
  const done = new Promise((resolve, reject) => { out.on("finish", resolve); out.on("error", reject); });
  try {
    for await (const chunk of r.body) {
      bytes += chunk.length;
      if (bytes > release.size) throw new Error("too big");
      hash.update(chunk);
      if (!out.write(chunk)) await new Promise((res) => out.once("drain", res));
    }
    out.end();
    await done;
  } catch (e) {
    out.destroy();
    rmSync(part, { force: true });
    throw e;
  }
  if (bytes !== release.size || hash.digest("hex") !== release.sha256) {
    rmSync(part, { force: true });
    throw new Error("mismatch");
  }
  renameSync(part, final);
  return final;
}

/** Removes downloaded installers and leftovers except the one named keep. */
export function tidy(dir, keep = null) {
  let names = [];
  try { names = readdirSync(dir); } catch { return; }
  for (const n of names) if (n !== keep && /\.(exe|part)$/.test(n)) rmSync(join(dir, n), { force: true });
}

/** The app's own choice, kept in a small file: automatic updates are on unless the person turned them off. */
export function readAuto(file) {
  try { return JSON.parse(readFileSync(file, "utf8")).auto !== false; } catch { return true; }
}

/**
 * The silent install that replaces this copy. NSIS per-user installers from electron-builder take /S for
 * silent, --updated to keep the person's shortcuts as they are and --force-run to open the app again after.
 */
export function installArgs({ relaunch = false } = {}) {
  return ["/S", "--updated", ...(relaunch ? ["--force-run"] : [])];
}

/**
 * The updater's loop. It reads the signed file, downloads a newer installer when automatic updates are
 * on, and reports what it found. It never installs by itself: the app decides when that's welcome.
 * state(): { auto, checking, available: version|null, ready: version|null, path, release, error }.
 */
export function createUpdater({ product, current, keys, dir, fetchImpl, auto, url = manifestUrl(product), onChange = () => {}, log = () => {} }) {
  const st = { auto: auto(), checking: false, available: null, ready: null, path: null, release: null, error: "", now: false };
  const changed = () => { try { onChange(view()); } catch {} };
  const view = () => ({ auto: st.auto, checking: st.checking, available: st.available, ready: st.ready, error: st.error });
  async function check() {
    if (st.checking) return view();
    st.checking = true; st.auto = auto(); st.error = "";
    changed();
    try {
      const m = await readManifest(fetchImpl, url);
      const c = checkManifest(m, { product, current, keys });
      if (!c.ok) {
        if (c.why !== "not-newer") { st.error = "check"; log(`update file refused: ${c.why}`); }
        st.available = null; st.ready = null; st.path = null; st.release = null;
        tidy(dir);
        return view();
      }
      st.release = c.release;
      st.available = c.release.version;
      if (st.auto) {
        st.path = await downloadInstaller(fetchImpl, c.release, dir);
        st.ready = c.release.version;
        tidy(dir, installerName(c.release));
        log(`update ${c.release.version} downloaded and checked`);
      }
    } catch (e) {
      st.error = "check";
      log(`update check failed: ${e?.message || e}`);
    } finally {
      st.checking = false;
      changed();
    }
    return view();
  }
  /**
   * "Update now": downloads and checks the newer version even with automatic updates off, so the app
   * can install it straight away. Resolves with the version, or null.
   */
  async function fetchNow() {
    if (!st.release) await check();
    if (!st.release) return null;
    if (st.ready && st.path && fileMatches(st.path, st.release)) { st.now = true; return st.ready; }
    try {
      st.path = await downloadInstaller(fetchImpl, st.release, dir);
      st.ready = st.release.version;
      st.now = true;
      tidy(dir, installerName(st.release));
      log(`update now: ${st.ready} downloaded and checked`);
      return st.ready;
    } catch (e) { log(`update now: download failed: ${e?.message || e}`); return null; } finally { changed(); }
  }
  /** The installer to run now, checked once more, or null. */
  function installer() {
    if ((!st.auto && !st.now) || !st.ready || !st.path || !st.release) return null;
    if (!fileMatches(st.path, st.release)) { st.ready = null; st.path = null; changed(); return null; }
    return st.path;
  }
  function setAuto(on) {
    st.auto = on === true;
    if (!st.auto) { st.ready = null; st.path = null; tidy(dir); }
    changed();
    return view();
  }
  return { check, installer, fetchNow, setAuto, state: view };
}
