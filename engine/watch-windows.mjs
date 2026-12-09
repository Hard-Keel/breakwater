// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The Windows side of the listening watch. One PowerShell process stays open and, every few seconds,
// writes a line saying which apps have the microphone or camera on (from Windows' own privacy record),
// which programs hold internet connections, and where those programs live. Look only: it reads and
// never changes anything. Signatures and keyboard abilities are looked up once per program and cached.
import { spawn } from "node:child_process";
import { runPs } from "./powershell.mjs";
import { diag } from "./diag.mjs";
import { readFile, stat } from "node:fs/promises";
import { createReadStream } from "node:fs";
import { createHash } from "node:crypto";
import { peImports, capabilities } from "./keystroke.mjs";
import { sha256 } from "./investigate.mjs";

/** How often the watch looks, in milliseconds. */
export const WATCH_EVERY_MS = 13_700;
const PE_MAX_BYTES = 96 * 1024 * 1024;

export const WATCH_PS = (everyMs = WATCH_EVERY_MS) => String.raw`
$ErrorActionPreference = 'SilentlyContinue'
$kinds = 'microphone','webcam'
function T($v) { if ($v -and $v -gt 0) { [DateTime]::FromFileTimeUtc([int64]$v).ToString('o') } else { $null } }
while ($true) {
  $consent = @()
  foreach ($hive in 'HKCU','HKLM') { foreach ($k in $kinds) {
    $base = "$($hive):\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$k"
    foreach ($e in (Get-ChildItem $base)) {
      if ($e.PSChildName -eq 'NonPackaged') {
        foreach ($n in (Get-ChildItem $e.PSPath)) { $p = Get-ItemProperty $n.PSPath
          if ($p.LastUsedTimeStart) { $consent += [pscustomobject]@{ kind=$k; app=$n.PSChildName; nonPackaged=$true; start=(T $p.LastUsedTimeStart); stop=(T $p.LastUsedTimeStop) } } }
      } else { $p = Get-ItemProperty $e.PSPath
        if ($p.LastUsedTimeStart) { $consent += [pscustomobject]@{ kind=$k; app=$e.PSChildName; nonPackaged=$false; start=(T $p.LastUsedTimeStart); stop=(T $p.LastUsedTimeStop) } } }
    } } }
  $conns = @(Get-NetTCPConnection -State Established | Where-Object { $_.RemoteAddress -notin '127.0.0.1','::1' } |
    ForEach-Object { [pscustomobject]@{ pid=[int]$_.OwningProcess; remote=$_.RemoteAddress; port=[int]$_.RemotePort } })
  $want = @{}; foreach ($c in $conns) { $want[$c.pid] = $true }
  $remote = @{}; foreach ($c in $conns) { $remote[[string]$c.remote] = $true }
  $dns = @(Get-DnsClientCache | Where-Object { $_.Type -in 1,28 -and $remote[[string]$_.Data] } |
    ForEach-Object { [pscustomobject]@{ name=$_.Entry; data=[string]$_.Data } })
  $livePaths = @($consent | Where-Object { $_.nonPackaged -and -not $_.stop } | ForEach-Object { $_.app.Replace('#','\') })
  $procs = @(Get-Process | Where-Object { $_.Path -and ($want[$_.Id] -or $_.Path -like '*\WindowsApps\*' -or $livePaths -contains $_.Path) } |
    ForEach-Object { [pscustomobject]@{ pid=$_.Id; name=$_.ProcessName; path=$_.Path } })
  # Every program running from outside Windows' own folder, for the herd list; and half-open connections, for floods.
  $every = @(Get-Process | Where-Object { $_.Path -and $_.Path -notlike "$env:SystemRoot\*" } | ForEach-Object { [pscustomobject]@{ pid=$_.Id; name=$_.ProcessName; path=$_.Path } })
  $syn = @(Get-NetTCPConnection -State SynReceived | Select-Object -First 2000 | ForEach-Object { [pscustomobject]@{ remote=[string]$_.RemoteAddress } })
  [pscustomobject]@{ at=(Get-Date).ToUniversalTime().ToString('o'); consent=$consent; conns=$conns; procs=$procs; dns=$dns; every=$every; syn=$syn } | ConvertTo-Json -Compress -Depth 4
  [Console]::Out.Flush()
  Start-Sleep -Milliseconds ${everyMs}
}`;


/** Turns PowerShell's JSON (single items come out as objects, not arrays) into a sample. */
export function parseSample(line) {
  let o;
  try { o = JSON.parse(line); } catch { return null; }
  const arr = (v) => (Array.isArray(v) ? v : v ? [v] : []);
  return { at: o.at, consent: arr(o.consent), conns: arr(o.conns), procs: arr(o.procs), dns: arr(o.dns), every: arr(o.every), syn: arr(o.syn) };
}

/**
 * Starts the watch. onSample(sample) runs for every reading. Returns { stop }.
 * If PowerShell exits it is started again, waiting longer each time, up to five minutes.
 */
export function startWatch(onSample, { everyMs = WATCH_EVERY_MS, spawnFn = spawn } = {}) {
  let child = null, stopped = false, wait = 5_000, buf = "", timer = null, starts = 0, firstSeen = false;
  const run = () => {
    if (stopped) return;
    starts++;
    diag("watch", starts === 1 ? "starting the listening watch" : `starting the listening watch again (try ${starts})`);
    child = runPs(WATCH_PS(everyMs), { spawnFn, what: "watch" });
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (d) => {
      buf += d;
      let i;
      while ((i = buf.indexOf("\n")) >= 0) {
        const s = parseSample(buf.slice(0, i).trim());
        buf = buf.slice(i + 1);
        if (s) { wait = 5_000; if (!firstSeen) { firstSeen = true; diag("watch", `first reading came in: ${s.consent.length} microphone or camera uses, ${s.conns.length} connections, ${s.procs.length} programs`); } onSample(s); }
      }
      if (buf.length > 4_000_000) buf = "";
    });
    child.on("error", () => {});
    child.on("exit", () => { child = null; if (!stopped) { timer = setTimeout(run, wait); wait = Math.min(wait * 2, 300_000); } });
  };
  run();
  return { stop() { stopped = true; clearTimeout(timer); child?.kill(); } };
}

/** Reads the note Windows keeps on files that came from the internet (the Zone.Identifier stream). */
export function parseZone(text) {
  const get = (k) => (String(text || "").match(new RegExp(`^${k}=(.*)$`, "mi")) || [])[1]?.trim() || "";
  const zone = Number(get("ZoneId"));
  if (!text || !Number.isFinite(zone)) return null;
  return { zone, url: get("HostUrl"), referrer: get("ReferrerUrl") };
}

const hashFile = (path) => new Promise((resolve) => {
  const h = createHash("sha256");
  createReadStream(path).on("data", (d) => h.update(d)).on("error", () => resolve("")).on("end", () => resolve(h.digest("hex")));
});

const BLANK = { signature: "Unknown", signer: "", sha256: "", created: null, company: "", product: "", description: "", originalName: "", from: null, parent: null };

/**
 * What Breakwater knows about each program file: its signature, whether it can read the keyboard, its
 * fingerprint, what it says it is, where it was downloaded from, and what started it. Kept in memory and
 * saved by the caller; a program is looked at again when its size or date changes. Look only.
 */
export function programBook(saved = {}, { spawnFn = spawn, read = readFile, statFn = stat, hashFn = hashFile } = {}) {
  const book = { ...saved };
  const pending = new Set();
  let busy = false;

  async function lookup(paths) {
    const list = Buffer.from(JSON.stringify(paths)).toString("base64");
    const script = String.raw`$ErrorActionPreference='SilentlyContinue'
$p = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${list}')) | ConvertFrom-Json
$procs = @(Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath)
$byId = @{}; foreach ($q in $procs) { $byId[[int]$q.ProcessId] = $q }
@(foreach ($path in $p) {
  $s = Get-AuthenticodeSignature -LiteralPath $path
  $v = (Get-Item -LiteralPath $path).VersionInfo
  $z = (Get-Content -LiteralPath $path -Stream Zone.Identifier) -join [Environment]::NewLine
  $me = @($procs | Where-Object { $_.ExecutablePath -eq $path })[0]
  $up = if ($me) { $byId[[int]$me.ParentProcessId] } else { $null }
  [pscustomobject]@{ path=$path; status="$($s.Status)"; signer="$($s.SignerCertificate.Subject)";
    company="$($v.CompanyName)"; product="$($v.ProductName)"; description="$($v.FileDescription)"; originalName="$($v.OriginalFilename)";
    zone=$z; parentName="$($up.Name)"; parentPath="$($up.ExecutablePath)" }
}) | ConvertTo-Json -Compress`;
    return new Promise((resolve) => {
      let out = "";
      const c = runPs(script, { spawnFn, what: "programs", quietExit: true });
      c.stdout.setEncoding("utf8");
      c.stdout.on("data", (d) => { out += d; });
      c.on("error", () => resolve([]));
      c.on("exit", () => { try { const v = JSON.parse(out); resolve(Array.isArray(v) ? v : [v]); } catch { if (out.trim()) diag("programs", `couldn't read the answer about ${paths.length} programs`); resolve([]); } });
    });
  }

  async function look(paths) {
    busy = true;
    try {
      const fresh = [];
      for (const path of paths) {
        try {
          const st = await statFn(path);
          const stamp = `${st.size}|${Math.round(st.mtimeMs)}`;
          if (book[path]?.stamp === stamp) continue;
          let caps = { keys: false, net: false, keyCalls: [] }, hash = "";
          if (st.size <= PE_MAX_BYTES) { const buf = await read(path); caps = capabilities(peImports(buf)); hash = sha256(buf); }
          else hash = await hashFn(path);
          const born = Number.isFinite(st.birthtimeMs) && st.birthtimeMs > 0 ? st.birthtimeMs : st.mtimeMs;
          book[path] = { ...BLANK, stamp, caps, sha256: hash, created: new Date(born).toISOString() };
          fresh.push(path);
        } catch { book[path] = { ...BLANK, stamp: "missing", caps: { keys: false, net: false, keyCalls: [] } }; }
      }
      for (let i = 0; i < fresh.length; i += 40)
        for (const s of await lookup(fresh.slice(i, i + 40)))
          if (book[s.path]) Object.assign(book[s.path], {
            signature: s.status || "Unknown", signer: s.signer || "",
            company: s.company || "", product: s.product || "", description: s.description || "", originalName: s.originalName || "",
            from: parseZone(s.zone), parent: s.parentName ? { name: s.parentName, path: s.parentPath || "" } : null,
          });
    } finally { busy = false; }
  }

  return {
    /** Asks for these programs to be looked at; returns true when something new was learned. */
    async want(paths) {
      for (const p of paths) if (p && !book[p]) pending.add(p);
      if (busy || !pending.size) return false;
      const batch = [...pending]; pending.clear();
      await look(batch);
      return true;
    },
    signatures() { return Object.fromEntries(Object.entries(book).map(([p, v]) => [p, v.signature])); },
    caps() { return Object.fromEntries(Object.entries(book).map(([p, v]) => [p, v.caps])); },
    /** Everything known about one program, or null. */
    info(path) { const v = book[path]; return v ? { path, ...v } : null; },
    save() { return book; },
  };
}
