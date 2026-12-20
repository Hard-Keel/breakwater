// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Audit mode: a checkup done together, one step at a time. Breakwater shows what it already found for
// each part of the computer, and asks about the things only the person knows: their email, their
// passwords, their backups, their phone. Breakwater starts quiet and suggests a checkup only when what
// it sees says one is worth doing. Answers stay on this computer. Pure.

const DAY = 86_400_000;
/** No checkup suggestion in the first days after install, unless something is red. */
export const QUIET_DAYS = 3;
/** A checkup is suggested again after this many days. */
export const AUDIT_AGAIN_DAYS = 183;

const has = (findings, ids) => findings.filter((f) => ids.includes(f.ruleId));
const lines = (fs) => fs.map((f) => ({ key: f.key, title: f.title, light: f.light || "note" }));

/**
 * p: { findings: [{ key, ruleId, title, light, about }], defender, changes: { alerts }, log: [{ kind, label, end }], now }
 * Returns the steps in order. Each: { id, title, says, state: "good"|"look"|"ask", items, how, acts, question, options }.
 * For "ask" steps the person's answer decides; "how" is what to do about a worrying answer.
 */
export function auditSteps(p = {}) {
  const f = p.findings || [];
  const now = p.now || Date.now();
  const steps = [];
  const step = (s) => steps.push({ items: [], acts: [], ...s });

  const av = has(f, ["bw-av-off", "bw-av-stale", "bw-av-tamper", "bw-def-behavior", "bw-def-cloud"]);
  step({ id: "protection", title: "Virus protection", acts: ["defender"],
    state: av.length ? "look" : p.defender ? "good" : "look",
    says: av.length ? av.length === 1 ? "One part of your virus protection isn't doing its job." : `${av.length} parts of your virus protection aren't doing their job.` : p.defender?.state === "other" ? `${p.defender.other} is on and up to date.` : p.defender ? "Microsoft Defender is on, up to date, and protected from being switched off." : "Breakwater hasn't read your virus protection yet. Press Scan this computer on Home first.",
    items: lines(av), how: "Open Windows Security with the button below and turn on anything that's off. Tamper protection matters most: it stops harmful software from switching the rest off." });

  const upd = has(f, ["bw-updates-stale", "bw-os-unsupported", "bw-reboot-pending"]);
  step({ id: "updates", title: "Windows updates", state: upd.length ? "look" : "good",
    says: upd.length ? "Windows is missing security fixes." : "Windows has its security fixes.", items: lines(upd),
    how: "Open Settings > Windows Update and press Check for updates. Restart when it asks. Most break-ins use holes that already have a fix." });

  const start = [...has(f, ["bw-startup-unsigned", "bw-startup-tampered", "bw-keylogger-known"]),
    ...(p.changes?.alerts || []).filter((a) => a.light && /starts with Windows|scheduled task/i.test(a.title)).map((a) => ({ key: `change|${a.name || a.title}`, title: a.title, light: a.light }))];
  step({ id: "startup", title: "Programs that start by themselves", acts: ["startup"],
    state: start.length ? "ask" : "good", items: lines(start),
    says: start.length ? `${start.length === 1 ? "This program starts" : "These programs start"} every time you sign in, and nobody vouches for ${start.length === 1 ? "it" : "them"}.` : "Every program that starts by itself is signed by its maker, or lives where Windows keeps its own.",
    question: start.length ? `Do you know ${start.length === 1 ? "this program" : "every program here"}?` : null, options: ["Yes", "No", "Not sure"],
    how: "Open Startup apps with the button below and turn off any you don't know. Then run a Microsoft Defender Offline scan from Windows Security." });

  const remote = has(f, ["bw-remote-tool", "bw-rdp-on", "bw-remote-assistance"]);
  step({ id: "remote", title: "Remote control", state: remote.length ? "ask" : "good", items: lines(remote),
    says: remote.length ? "Something on this computer lets another person see and use it from somewhere else." : "Nothing lets someone else control this computer from afar.",
    question: remote.length ? "Did you set this up with someone you trust, and do you still use it?" : null, options: ["Yes", "No", "Not sure"],
    how: "Uninstall remote-control programs you don't use in Settings > Apps > Installed apps. If a caller or a pop-up asked you to install one, treat it as a scam and use the I think I've been hacked walk-through." });

  const recent = (p.log || []).filter((x) => now - Date.parse(x.end) <= 30 * DAY);
  const apps = [...new Map(recent.map((x) => [`${x.kind}|${x.label}`, x])).values()];
  const watch = has(f, ["bw-watch-mic-unknown", "bw-watch-mic-history", "bw-watch-side-upload", "bw-watch-keyreader", "bw-watch-mic-app"]);
  step({ id: "listening", title: "Your microphone and camera", acts: ["privacy-microphone", "privacy-camera"],
    state: watch.length || apps.length ? "ask" : "good",
    items: [...lines(watch), ...apps.filter((a) => !watch.some((w) => w.title.includes(a.label))).slice(0, 6).map((a) => ({ key: `log|${a.kind}|${a.label}`, title: `${a.label} used your ${a.kind}`, light: "note" }))],
    says: watch.length ? "Breakwater saw programs it can't vouch for using your microphone or camera." : apps.length ? `${apps.length === 1 ? "One app" : `${apps.length} apps`} used your microphone or camera in the last month.` : "Nothing has used your microphone or camera since Breakwater started watching.",
    question: watch.length || apps.length ? "Do you know every app on this list?" : null, options: ["Yes", "No", "Not sure"],
    how: "Turn off access for any app you don't know in Microphone settings and Camera settings. If one of them is a program you never installed, use the I think I've been hacked walk-through." });

  const net = [...has(f, ["bw-root-intercept", "bw-root-debug", "bw-vpn-dns-leak"]),
    ...(p.changes?.alerts || []).filter((a) => a.light && /certificate|proxy|name lookups|DNS/i.test(a.title)).map((a) => ({ key: `change|${a.name || a.title}`, title: a.title, light: a.light }))];
  step({ id: "traffic", title: "Who can read your web traffic", state: net.length ? "look" : "good", items: lines(net),
    says: net.length ? "Something on this computer could read or redirect your web traffic." : "Nothing is set up to read or redirect your web traffic.",
    how: "Open each item for what it is. A certificate or proxy you didn't add is a serious sign: use the I think I've been hacked walk-through." });

  const br = has(f, ["bw-no-blocker", "bw-blocker-retired", "bw-browser-chrome", "bw-browser-edge", "bw-firefox-etp"]);
  step({ id: "browser", title: "Your web browser", state: br.length ? "look" : "good", items: lines(br),
    says: br.length ? "Your browser could block more of the ads and trackers that carry scams." : "Your browser blocks ads and trackers.",
    how: "Open each item for the fix. A good ad blocker stops most fake download buttons and scam pop-ups before you see them." });

  step({ id: "email", title: "Your email account", state: "ask",
    says: "Your email is the key to everything else: every password reset goes there. Breakwater can't see it from here, so it asks.",
    question: "When you sign in to your email on a new device, does it ask for a code from your phone?", options: ["Yes", "No", "Not sure"],
    how: "Turn on two-step sign-in. Gmail: myaccount.google.com > Security > 2-Step Verification. Outlook: account.microsoft.com > Security. iCloud: Settings on your iPhone > your name > Sign-In & Security. An app like Google Authenticator is safer than text messages." });

  step({ id: "passwords", title: "Your passwords", state: "ask",
    says: "Reused passwords are how one leak turns into many break-ins.",
    question: "How do you keep your passwords?", options: ["A password manager", "Saved in my browser", "I reuse a few", "On paper"],
    how: "Bitwarden is our pick for a password manager: it's free, it works on every phone and computer, and outside security firms check it every year. Start with your email password, then your bank, then the rest as you sign in to each." });

  step({ id: "backups", title: "Backups", state: "ask",
    says: "Ransomware locks your files and asks for money. A copy somewhere else means you never have to pay.",
    question: "Is there a copy of your important files somewhere other than this computer?", options: ["Yes", "No", "Not sure"],
    how: "Turn on OneDrive backup for Documents, Pictures and Desktop in Settings > Accounts > Windows backup, or copy them to a USB drive you keep unplugged." });

  step({ id: "phone", title: "Your phone number", state: "ask",
    says: "Thieves can move your number to their own phone and receive your sign-in codes. A PIN on your phone account stops that.",
    question: "Does your phone company ask for a PIN before your number can be moved?", options: ["Yes", "No", "Not sure"],
    how: "Call your phone company or open their app and add a number-transfer PIN (also called a port-out PIN or Number Lock)." });

  return steps;
}

/** Answers that mean "worth fixing". Unknown counts as worth a look. */
const WORRY = new Set(["No", "Not sure", "Saved in my browser", "I reuse a few", "On paper"]);

/** Where the checkup ended up: what's good, and what's left to do, in the order of the steps. */
export function auditSummary(steps, answers = {}) {
  const left = [], good = [];
  for (const s of steps) {
    const a = answers[s.id];
    const worry = s.state === "look" || (s.state === "ask" && s.question && (a === undefined || WORRY.has(a)));
    if (s.state === "ask" && s.id === "startup" && a === "Yes") { good.push(s); continue; }
    (worry ? left : good).push(s);
  }
  return { left, good };
}

/**
 * Whether to suggest a checkup, and why, in one plain sentence. Quiet in the first days, and quiet once
 * a checkup is recent. p: { findings, changes, installedAt, lastAudit, now }.
 */
export function auditNeeded(p = {}) {
  const now = p.now || Date.now();
  const f = p.findings || [];
  const red = f.some((x) => x.light === "red");
  const installed = Date.parse(p.installedAt);
  if (!red && Number.isFinite(installed) && now - installed < QUIET_DAYS * DAY) return null;
  const last = Date.parse(p.lastAudit);
  const since = Number.isFinite(last) ? now - last : Infinity;
  if (has(f, ["bw-av-off", "bw-av-stale", "bw-av-tamper"]).length && since > 7 * DAY) return { why: "Your virus protection isn't fully on. A checkup goes through it with you." };
  if (has(f, ["bw-remote-tool"]).some((x) => x.light) && since > 7 * DAY) return { why: "A remote-control tool is running. A checkup helps you decide whether it belongs." };
  if ((p.changes?.alerts || []).filter((a) => a.light).length >= 2 && since > 7 * DAY) return { why: "A few things changed in places harmful software likes to hide." };
  if (!Number.isFinite(last) && Number.isFinite(installed) && now - installed >= 14 * DAY) return { why: "You haven't done a checkup yet. It takes about ten minutes." };
  if (Number.isFinite(last) && since > AUDIT_AGAIN_DAYS * DAY) return { why: "It's been six months since your last checkup." };
  return null;
}
