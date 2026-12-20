// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Recovery mode: "I think I've been hacked." A walk-through in three parts: stop it on this computer,
// take back your accounts in the right order (from another device), then watch for what comes next.
// Breakwater brings it up by itself when what it sees points to someone having got in. The reset list
// and what the person ticks off stay on this computer and are never shared. Pure.

/** Signs strong enough for Breakwater to raise recovery on its own. */
const STRONG = new Set(["bw-keylogger-known", "bw-watch-keyreader", "bw-startup-tampered", "bw-root-intercept"]);
const LISTEN = new Set(["bw-watch-mic-unknown", "bw-watch-side-upload", "bw-watch-script-online"]);
/** Signs that count in pairs. A setting, like Remote Desktop being on, is never one: only what someone did. */
const WEAK = new Set(["bw-av-off", "bw-rdp-signin-outside", "bw-signin-burst", "bw-root-private-key", "bw-root-lookalike"]);

/**
 * Whether what Breakwater sees points to someone having got in.
 * p: { findings: [{ key, ruleId, title, light, about }], changes: { alerts } }
 * Returns { suspected, signs: [{ key, title }] }. One strong sign is enough; weaker ones count in pairs.
 */
export function compromiseSigns(p = {}) {
  const signs = [], weak = [];
  for (const f of p.findings || []) {
    const v = f.about?.verdict;
    if (v === "bad" || STRONG.has(f.ruleId) || (LISTEN.has(f.ruleId) && f.light === "red" && v !== "ok" && v !== "unclear")) signs.push({ key: f.key, title: f.title });
    else if (v === "suspicious" || (f.ruleId === "bw-remote-tool" && f.light) || WEAK.has(f.ruleId)) weak.push({ key: f.key, title: f.title });
  }
  // A new certificate or proxy counts once per item, however many lists Windows shows it in.
  const seen = new Set();
  for (const a of p.changes?.alerts || []) {
    const key = `change|${a.name || a.title}`;
    if (a.light && /proxy|certificate/i.test(a.title) && !seen.has(key)) { seen.add(key); weak.push({ key, title: a.title }); }
  }
  const all = [...signs, ...(signs.length || weak.length >= 2 ? weak : [])];
  return { suspected: signs.length > 0 || weak.length >= 2, signs: all };
}

const S = (id, title, how, extra = {}) => ({ id, title, how, ...extra });

/** The walk-through. Accounts come in the order that matters: whoever has your email can reset everything else. */
export const PLAN = [
  { id: "stop", title: "Stop it on this computer", tab: "This computer", lede: "Do these here, in order.", steps: [
    S("stop-live", "If someone is controlling your screen right now", "If the mouse moves by itself, or someone on the phone is telling you what to click: hang up, then turn off Wi-Fi or unplug the network cable. Don't let them back in, whoever they say they are. Real tech support never calls you first."),
    S("stop-end", "End what Breakwater flagged", "Open each red item on Home and press End this program. Then turn off its microphone, camera or startup access with the buttons beside it.", { page: "home" }),
    S("stop-remote", "Remove remote-control programs you didn't choose", "Open Settings > Apps > Installed apps and uninstall any remote-control program you didn't set up yourself with someone you trust: TeamViewer, AnyDesk, ScreenConnect and the like."),
    S("stop-scan", "Run a Microsoft Defender Offline scan", "Press Virus scan options to open Windows Security, choose Microsoft Defender Offline scan, and press Scan now. The computer restarts and the scan takes about 15 minutes. It finds things that hide while Windows is running.", { act: "scan" }),
    S("stop-again", "Check again when it's back", "When the computer has restarted, open Breakwater and press Scan again on Home. If the same things are still there, see the last step of this walk-through."),
  ] },
  { id: "accounts", title: "Take back your accounts", tab: "Your accounts", lede: "Use your phone or another computer, not this one, until the scan is clean. For each: a new password you've never used, two-step sign-in on, then sign out every other device.", steps: [
    S("acct-email", "Your email", "Every password reset goes to your email, so it comes first, and do every address you have. Change the password, turn on two-step sign-in, and choose Sign out of all other sessions. Then check two things a thief changes: forwarding rules (mail quietly copied to someone else) and the recovery phone number and email."),
    S("acct-main", "Your Microsoft, Google or Apple account", "The account your phone and this computer sign in with. It can hold your saved passwords, photos and payment cards. Change the password, turn on two-step sign-in, and remove any devices you don't recognize."),
    S("acct-manager", "Your password manager, if you have one", "Change its main password and turn on two-step sign-in. If you didn't use one before, now is a good time: Bitwarden is our pick, and it's free."),
    S("acct-bank", "Your bank and credit cards", "Call the number on the back of each card. Tell them your computer may have been broken into, and ask them to watch for unusual payments. Then change your online banking password and turn on alerts for every payment."),
    S("acct-phone", "Your phone company", "Ask for a number-transfer PIN (also called a port-out PIN or Number Lock). It stops a thief from moving your number to their phone to receive your codes."),
    S("acct-pay", "PayPal, Venmo, Cash App and Zelle", "Change each password, turn on two-step sign-in, and look for payments or new contacts you didn't make."),
    S("acct-shop", "Shops that keep your card", "Amazon, eBay, Walmart and any store that keeps your card. Change the password and check recent orders and the delivery addresses on file."),
    S("acct-social", "Social media", "Facebook, Instagram, X and the rest. Change the password, turn on two-step sign-in, and check for posts or messages you didn't send. Warn friends if any went out in your name."),
    S("acct-work", "Work or school accounts", "Tell your IT team today, even if nothing looks wrong. They can check what you can't."),
    S("acct-rest", "Everywhere else you used the same password", "Change it everywhere it was used, starting with anything that holds money or your identity. A password manager makes this quick: it lists the sites for you."),
  ] },
  { id: "after", title: "Watch what comes next", tab: "Afterward", lede: "Most of the damage from a break-in shows up later. These keep it small.", steps: [
    S("after-freeze", "Freeze your credit", "In the US, a credit freeze is free and stops anyone opening a loan or card in your name. Do it with each of the three bureaus: Equifax, Experian and TransUnion. You can lift it any time you need credit."),
    S("after-watch", "Watch your statements and sign-in alerts for a month", "Look at your bank and card statements every week, and read every new sign-in alert. Anything you don't recognize, call the bank or reset that account straight away."),
    S("after-report", "If money was taken, report it", "Call your bank first. In the US, report identity theft at IdentityTheft.gov: it gives you a recovery plan and the letters you'll need. A police report helps with banks too."),
    S("after-reset", "If the signs come back", "If Breakwater still flags the same program after the offline scan, the safest fix is to reset Windows: Settings > System > Recovery > Reset this PC, choosing Remove everything. Put your files back from a backup made before the trouble started, and reinstall programs from their makers' own sites."),
  ] },
];

/** Every step in order, with the person's own sites added to the accounts part just before "everywhere else". */
export function recoverySteps(extra = []) {
  const mine = extra.map((x) => S(x.id, x.name, "Change the password, turn on two-step sign-in if it offers it, and sign out every other device.", { mine: true }));
  return PLAN.map((part) => ({ ...part, steps: part.id === "accounts" ? [...part.steps.slice(0, -1), ...mine, part.steps.at(-1)] : part.steps }));
}

/** How far along: { done, total }. */
export function recoveryProgress(parts, done = {}) {
  const all = parts.flatMap((p) => p.steps);
  return { done: all.filter((s) => done[s.id]).length, total: all.length };
}

/** A site the person adds to their reset list: a short name, nothing else. */
export function cleanSiteName(name) {
  const n = String(name || "").replace(/[\u0000-\u001f<>]/g, "").replace(/\s+/g, " ").trim().slice(0, 60);
  return n || null;
}
