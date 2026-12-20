// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Habit coaching: small, patient tips about how the computer is used day to day, one at a time. On by
// default. Everything here is worked out on this computer and stays on it: habits are never findings,
// so they never reach the shared threat data. Breakwater never opens a browser's password store to do
// this; it only reads whether the browser is set to keep passwords. Pure.

const DAY = 86_400_000;
/** No tips in the first day after install: let the person settle in. */
export const TIP_QUIET_HOURS = 26;
/** "Remind me later" puts a tip away for this many days. */
export const LATER_DAYS = 17;
/** An extension count that's worth a word. */
export const MANY_EXTENSIONS = 8;
/** A screen that locks within this many seconds of being left counts as locking. */
const LOCK_WITHIN = 30 * 60;
const NEVER = 4294967295;

// Extensions a browser puts there itself.
const BUILT_IN_EXT = new Set([
  "nmmhkkegccagdldgiimedpiccmgmieda", "ghbmnnjooekpmoecnnnilnnbdlolhkhi", "pjkljhegncpnkpknbcohdijeoejaedia", "blpcfgokakmgnkcojhhkbfbldkacnbeo",
  "apdfllckaahabafndbhieahigkjlhalf", "aapocclcgogkmnckokdopfmhonfmgoek", "aohghmighlieiainnegkcijnfilokake", "felcaaldnbdncclmgdcncolpebgiejap",
  "pkedcjkdefgpdelpbcmbmeomcjbeemfm", "coobgpohoikkiipiblmjeljniedjpjpf", "jmjflgjpcpepeafmmgdpfkogkghcpiha", "ihmafllikibpmigkcoadcmckbfhibefp",
]);
const MANAGER_APPS = /\b(bitwarden|1password|keepass(xc)?|dashlane|lastpass|proton pass|nordpass|roboform|keeper password|enpass)\b/i;
const MANAGER_EXT = new Set([
  "nngceckbapebfimnlniiiahkandclblb", "jbkfoedolllekgbhcbcoahefnbanhhlh", "{446900e4-71c2-419f-a6a7-df9c091e268b}",
  "aeblfdkhhhdcdjpifhhbdiojplfjncoa", "dppgmdbiimibapkepcbdbmkaabgiofem", "{d634138d-c276-4fc8-924b-40a0ea21d284}",
  "hdokiejnpimakedhajhdlcegeplioahd", "fdjamakpfbbddfjaooikfcpapjohcfmg", "ghmbeldphafepmbegfdlkpapadhbakde",
]);

const num = (v) => { const t = String(v ?? "").trim(); const n = Number(t); return t && Number.isFinite(n) ? n : null; };
const powerIndex = (text, kind) => { const m = String(text || "").match(new RegExp(`Current ${kind} Power Setting Index:\\s*0x([0-9a-f]+)`, "i")); return m ? parseInt(m[1], 16) : null; };

/**
 * The few facts habits need, boiled down from the this-PC read and the browser read. No names of
 * files, sites or people survive this step.
 */
export function habitFacts(pc, browsers) {
  const h = pc?.habits || {};
  const apps = Array.isArray(pc?.apps) ? pc.apps.map(String) : [];
  const exts = [], saves = [];
  let managerExt = false;
  for (const b of browsers?.browsers || []) {
    for (const p of b.profiles || []) {
      const mine = (p.extensions || []).filter((id) => !BUILT_IN_EXT.has(id));
      if (mine.some((id) => MANAGER_EXT.has(id))) managerExt = true;
      exts.push({ browser: b.name, count: mine.length });
      if (p.savesPasswords && !saves.includes(b.name)) saves.push(b.name);
    }
  }
  const downloads = Array.isArray(pc?.downloads) ? pc.downloads : [];
  const sleepAc = powerIndex(h.sleep, "AC"), sleepDc = powerIndex(h.sleep, "DC");
  const wakeAc = powerIndex(pc?.wakeLock, "AC"), wakeDc = powerIndex(pc?.wakeLock, "DC");
  const displayAc = powerIndex(h.displayOff, "AC");
  const delay = num(h.delayLock);
  return {
    admin: typeof h.admin === "boolean" ? h.admin : null,
    smartscreenOff: /^off$/i.test(String(h.smartscreen || "")) || num(h.smartscreenPolicy) === 0,
    unsignedDownloads: downloads.filter((d) => num(d?.zone) >= 3 && !/^valid$/i.test(String(d?.signature || ""))).length,
    pausedUntil: [h.pausedUntil, h.pausedQuality].map((x) => Date.parse(x)).filter(Number.isFinite).sort((a, b) => b - a)[0] ?? null,
    lock: {
      saver: String(h.saverActive) === "1" && String(h.saverSecure) === "1" && !!String(h.saverExe || "").trim() && (num(h.saverTimeout) || 0) > 0 && num(h.saverTimeout) <= LOCK_WITHIN,
      policy: (num(h.inactivity) || 0) > 0 && num(h.inactivity) <= LOCK_WITHIN,
      dynamic: num(h.dynamicLock) === 1,
      // Sleeping soon after being left, and asking for the password on waking, also locks it.
      sleep: wakeAc !== 0 && sleepAc !== null && sleepAc > 0 && sleepAc <= LOCK_WITHIN && (sleepDc === null || (wakeDc !== 0 && sleepDc > 0 && sleepDc <= LOCK_WITHIN)),
      // On laptops with modern standby, the screen turning off puts it to sleep, and Windows asks for the
      // password after the "If you've been away" delay (DelayLockInterval; 4294967295 is Never).
      display: h.modernStandby === true && delay !== NEVER && displayAc !== null && displayAc > 0 && displayAc + (delay || 0) <= LOCK_WITHIN && wakeAc !== 0,
      known: h.saverActive !== undefined || h.inactivity !== undefined || h.sleep !== undefined,
      // What's set, so the tip can name the one thing that stops it locking on this computer.
      saverPicked: !!String(h.saverExe || "").trim(),
      saverAsks: String(h.saverSecure) === "1",
      saverMinutes: num(h.saverTimeout) > 0 ? Math.round(num(h.saverTimeout) / 60) : null,
      sleepMinutes: sleepAc > 0 ? Math.round(sleepAc / 60) : null,
      sleepAsks: wakeAc !== 0,
      neverAsks: delay === NEVER,
    },
    passwords: { browsers: saves, manager: managerExt || apps.some((a) => MANAGER_APPS.test(a)) },
    extensions: exts.filter((e) => e.count >= MANY_EXTENSIONS).sort((a, b) => b.count - a.count),
  };
}

const longDate = (t) => new Date(t).toLocaleDateString("en-US", { month: "long", day: "numeric" });

/**
 * Why this computer doesn't lock when it's left, from what's actually set, and the one change that fixes it.
 * Windows hides the trap: "On resume, display logon screen" does nothing while the screen saver is (None).
 */
export function lockCause(lk) {
  const steps = (first) => `Open Screen saver settings with the button below. ${first} Then press OK. Pressing Windows key + L when you get up locks it right away.`;
  const sleep = lk.sleepMinutes ? lk.sleepAsks ? ` It goes to sleep after ${lk.sleepMinutes} minutes, which is too long to count.` : ` It goes to sleep after ${lk.sleepMinutes} minutes, but doesn't ask for your password when it wakes.` : "";
  if (!lk.saverPicked && lk.saverAsks) return {
    title: "Your screen saver is (None), so the lock tick does nothing",
    why: `"On resume, display logon screen" is ticked, but it only works when a screen saver is picked, and yours is (None). So nothing locks this computer when you walk away.${sleep}`,
    how: steps(`Change Screen saver from (None) to Blank, set Wait to 5 minutes, and keep "On resume, display logon screen" ticked.`) };
  if (lk.saverPicked && !lk.saverAsks) return {
    title: "Your screen saver comes on, but doesn't lock",
    why: `The screen saver starts${lk.saverMinutes ? ` after ${lk.saverMinutes} minutes` : ""}, but "On resume, display logon screen" isn't ticked, so anyone can move the mouse and carry on as you.`,
    how: steps(`Tick "On resume, display logon screen"${lk.saverMinutes && lk.saverMinutes > 10 ? " and set Wait to 5 minutes" : ""}.`) };
  if (lk.saverPicked && lk.saverAsks) return {
    title: `Your screen only locks after ${lk.saverMinutes || "many"} minutes`,
    why: `The screen saver locks this computer, but only after ${lk.saverMinutes || "a long"} minutes. Anyone nearby has that long once you step away.`,
    how: steps("Set Wait to 5 minutes.") };
  return {
    title: "Nothing locks your screen when you walk away",
    why: `No screen saver is set, and nothing else locks this computer within half an hour.${sleep}`,
    how: steps(`Change Screen saver from (None) to Blank, set Wait to 5 minutes, and tick "On resume, display logon screen".`) };
}

/**
 * Every tip that applies today, most useful first. answers: the checkup's answers, so a tip doesn't
 * argue with what the person already said. Each: { id, title, why, how, acts }.
 */
export function habitTips(hf, { now = Date.now(), answers = {} } = {}) {
  if (!hf) return [];
  const tips = [];
  const tip = (t) => tips.push({ acts: [], ...t });

  const pw = hf.passwords || {};
  if (!pw.manager && answers.passwords !== "A password manager" && (pw.browsers?.length || answers.passwords === "Saved in my browser" || answers.passwords === "I reuse a few")) {
    tip({ id: "passwords", title: "Keep your passwords in a password manager",
      why: `${pw.browsers?.length ? `${pw.browsers.join(" and ")} ${pw.browsers.length === 1 ? "is" : "are"} set to keep your passwords, and harmful programs look for passwords in browsers first.` : "Harmful programs look for passwords saved in browsers first."} A separate password manager is safer: it keeps them locked behind one main password that only you know, and makes a different password for every site easy.`,
      how: "Bitwarden is our pick: free, on every phone and computer, and checked by outside security firms every year. Install it, let it bring in the passwords your browser kept, then turn off saving in the browser. Change your email password first, then your bank.", acts: ["bitwarden"] });
  }
  if (hf.smartscreenOff) {
    tip({ id: "warnings", title: "Let Windows warn you about unknown downloads",
      why: "The warning that says \"Windows protected your PC\" is switched off, so programs nobody vouches for open without a word.",
      how: "Open App & browser control with the button below and turn on Check apps and files. When the warning appears, choose Don't run unless you know exactly where the program came from.", acts: ["appbrowser"] });
  } else if (hf.unsignedDownloads >= 2) {
    tip({ id: "warnings", title: "Slow down when Windows says \"Windows protected your PC\"",
      why: `There ${hf.unsignedDownloads === 1 ? "is a program" : `are ${hf.unsignedDownloads} programs`} in your Downloads from the last month that no maker vouches for. Windows warns before opening these, and the warning is right more often than not.`,
      how: "When the warning appears, choose Don't run, then get the program from its maker's own website instead. Delete downloads you no longer need: Breakwater can show you the folder.", acts: ["downloads"] });
  }
  if (hf.pausedUntil && hf.pausedUntil > now) {
    tip({ id: "updates", title: "Let Windows update",
      why: `Windows updates are paused until ${longDate(hf.pausedUntil)}. Most break-ins use holes that already have a fix waiting.`,
      how: "Open Windows Update with the button below and press Resume updates. If updates come at a bad time, set your active hours there instead, so Windows restarts when you're not using it.", acts: ["updates"] });
  }
  const lk = hf.lock || {};
  if (lk.known && !lk.saver && !lk.policy && !lk.dynamic && !lk.sleep && !lk.display) {
    const c = lockCause(lk);
    tip({ id: "lock", title: c.title, why: c.why, how: c.how, acts: ["screensaver"] });
  }
  if (hf.admin) {
    tip({ id: "admin", title: "Use an everyday account that isn't an administrator",
      why: "You sign in every day with an account that can change anything on this computer. A harmful program you open gets the same power.",
      how: "Add a second account for everyday use in Other users: choose Add account, then make it a standard user. Use it day to day, and Windows asks for this account's password when something needs to install. It takes about five minutes.", acts: ["otherusers"] });
  }
  const many = hf.extensions?.[0];
  if (many) {
    tip({ id: "extensions", title: "Clear out browser extensions you don't use",
      why: `${many.browser} has ${many.count} extensions. Each one can see the pages you visit, and extensions are sometimes sold to new owners who add tracking.`,
      how: `In ${many.browser}, open the menu, choose Extensions, then Manage extensions, and remove anything you don't use every week. Keep your ad blocker and your password manager.` });
  }
  return tips;
}

/**
 * The one tip to show now, or null. state: { current, later: { id: ISO }, off: [id] }.
 * Quiet in the first day, while anything is red, and while recovery is up. The tip on show stays until
 * it's fixed, put off or turned off, so the person never gets a different one every time they look.
 */
export function pickTip(tips, state = {}, { now = Date.now(), installedAt, red = false, recovery = false, on = true } = {}) {
  if (!on || red || recovery) return null;
  const installed = Date.parse(installedAt);
  if (Number.isFinite(installed) && now - installed < TIP_QUIET_HOURS * 3_600_000) return null;
  const off = new Set(state.off || []);
  const open = tips.filter((t) => !off.has(t.id) && !(Date.parse(state.later?.[t.id]) > now));
  return open.find((t) => t.id === state.current) || open[0] || null;
}

/** When "Remind me later" brings a tip back. */
export const laterUntil = (now = Date.now()) => new Date(now + LATER_DAYS * DAY).toISOString();
