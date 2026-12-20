// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Breakwater's window. It behaves like a desktop app, not a web page: every screen fits the window and
// nothing scrolls. Each screen gives the gist in plain words and what to do; a click on anything opens
// its full story, with buttons that do the next step from inside the app. Long lists turn pages.
import { bw, el, svg, light, ring, mark, whenLine, ago } from "./common.js";

const SETTINGS = [
  ["closeOnX", "Quit Breakwater when I close this window",
    "Left off, closing the window keeps Breakwater watching from the tray."],
  ["startWithWindows", "Start with Windows", "Breakwater starts quietly in the tray when you sign in."],
  ["notify", "Tell me when something changes", "A notice for a new problem, or one that came back."],
  ["herd", "Warn me about programs others flagged",
    "When a program other Breakwater users flagged starts here, Breakwater asks you about it, at most 3 times a day. It stops a program only if this computer's own checks also find it suspicious."],
  ["habitTips", "Tips about everyday habits", "One small tip at a time. Worked out on this computer and never shared."],
  ["homeNetwork", "Check my home network too", "Only for a network that's yours. Breakwater looks and changes nothing."],
  ["factoryPasswords", "Test my devices' factory passwords", "Scans try each maker's factory password once on devices with a sign-in box. Nothing on them changes."],
  ["autoUpdate", "Keep Breakwater up to date", "Installs updates signed by Hard Keel as Breakwater starts, and while it sits in the tray. Left off, Settings tells you when one is out."],
];

// Three places to go. Settings sits behind the gear, and the hacked walk-through is a button just above it on every page.
const PAGES = [
  ["home", "Home"],
  ["results", "Results"],
  ["watching", "Watching now"],
];
const NAMES = { home: "Home", results: "Results", watching: "Watching now", settings: "Settings", herdtest: "Herd test", recovery: "Recovery", scan: "The scan" };

const ACTS = {
  end: "End this program",
  "privacy-microphone": "Microphone settings",
  "privacy-camera": "Camera settings",
  startup: "Startup apps",
  scan: "Virus scan options",
  folder: "Show its folder",
  defender: "Open Windows Security",
  appbrowser: "App & browser control",
  updates: "Windows Update",
  lockscreen: "Lock screen settings",
  screensaver: "Screen saver settings",
  otherusers: "Other users",
  bitwarden: "Get Bitwarden",
  downloads: "Open Downloads",
  adminpage: "Open its admin page",
};
const WORD = { red: "Needs you now", yellow: "Worth a look", green: "Looks fine", note: "Good to know" };
// A finding with no light that still lowers a grade is worth doing, as the saved report calls it, never just good to know.
const tierOfItem = (i) => i.tier || (/^(exposed|critical)$/.test(i.risk || "") ? "exposed" : /^(check|info|look)$/.test(i.risk || "") ? "check" : i.risk ? "hardening" : null);
const wordOf = (d) => (d.light === "note" && d.costs ? "Worth doing" : WORD[d.light] || "");
const VERDICT = { bad: "On the threat list", suspicious: "Looks out of place", remote: "Remote-control tool", unclear: "Can't vouch for it", ok: "Known and signed" };

const state = { page: "home", detail: null, pages: {}, rtab: "pc", busy: null, said: null, part: 0, scan: null };
let S = null;

const go = (p) => { state.page = p; state.detail = null; state.said = null; draw(); };
const open = (d) => { state.detail = d; state.said = null; state.busy = null; draw(); };
/** Results, opened on one of its tabs: this PC, the home network, or habits and passwords. */
const goResults = (tab) => { state.rtab = tab || state.rtab; go("results"); };
const back = () => { state.detail = state.detail?.parent || null; state.said = null; draw(); };

const head = (eyebrow, title, lede, side) => el("div", { class: "head" },
  el("div", { class: "head-row" }, el("div", {}, el("p", { class: "eyebrow", text: eyebrow }), el("h1", { text: title })), side || null),
  lede ? el("p", { class: "lede", text: lede }) : null);

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

// ---------- lists that turn pages instead of scrolling ----------

/**
 * A list that fills the space it's given and turns pages. Rows wrap, so they differ in height: every row is
 * laid out once to find where each page starts, and a row is never cut short. The full story of each row is
 * one click away.
 */
function pane(key, rows, row, { empty = "Nothing here." } = {}) {
  const box = el("div", { class: "pane" });
  const body = el("div", { class: "pane-rows" });
  const foot = el("div", { class: "pager" });
  box.append(body, foot);
  /** Where each page starts, for the room the rows have now. */
  const pageStarts = () => {
    const room = body.clientHeight;
    body.replaceChildren(...rows.map(row));
    const kids = [...body.children];
    const starts = [0];
    kids.forEach((k, i) => {
      const top = kids[starts.at(-1)].offsetTop;
      if (i > starts.at(-1) && k.offsetTop + k.offsetHeight - top > room) starts.push(i);
    });
    return starts;
  };
  const render = () => {
    if (!rows.length) { body.replaceChildren(el("p", { class: "note", text: empty })); foot.replaceChildren(); return; }
    // The page numbers take room of their own: put them in first when there will be more than one page.
    foot.classList.remove("on");
    let starts = pageStarts();
    if (starts.length > 1) { foot.classList.add("on"); starts = pageStarts(); }
    const pages = starts.length;
    const at = Math.min(state.pages[key] || 0, pages - 1);
    state.pages[key] = at;
    body.replaceChildren(...rows.slice(starts[at], starts[at + 1] ?? rows.length).map(row));
    foot.replaceChildren(...(pages > 1 ? [
      el("button", { class: "turn", text: "‹", "aria-label": "Previous page", disabled: at === 0, onclick: () => { state.pages[key] = at - 1; render(); } }),
      el("span", { text: `${at + 1} of ${pages}` }),
      el("button", { class: "turn", text: "›", "aria-label": "Next page", disabled: at >= pages - 1, onclick: () => { state.pages[key] = at + 1; render(); } }),
    ] : []));
  };
  requestAnimationFrame(() => render());
  return box;
}

/** One row: a light, a title on one line, a short line under it, and a way in. */
function rowOf(r) {
  return el("button", { class: "rowi", onclick: () => (r.run ? r.run() : r.go ? go(r.go) : open(r)) },
    r.light ? light(r.light) : el("span", { class: "light note" }),
    el("span", { class: "rt" }, el("b", { text: r.title }), el("small", { text: r.sub || "" })),
    el("span", { class: "chev", text: "›" }));
}

// ---------- what each thing is, for the rows and the full story ----------

const firstSentence = (t) => (String(t || "").match(/^.*?[.!?](\s|$)/) || [t || ""])[0].trim();

function fromItem(i, from) {
  const a = i.about;
  return {
    key: i.key, light: i.light || "note", costs: (!i.light || i.light === "note") && /^(exposed|hardening)$/.test(tierOfItem(i) || ""), title: i.title, kind: i.kind, from,
    sub: i.fixed ? "Fixed just now. The next scan will confirm it." : a ? (a.clues?.length ? `${VERDICT[a.verdict]}: ${a.clues[0]}` : firstSentence(a.what)) : firstSentence(i.fix),
    what: a?.what || null, fix: a?.todo || i.fix || null, about: a || null, knowable: i.light === "yellow" && !!i.key, known: i.known,
    ways: i.ways || null, fixed: !!i.fixed,
  };
}

function fromChange(a) {
  return { key: `change|${a.name || a.title}`, light: a.light || "note", title: a.title, sub: firstSentence(a.fix) || "New since the last scan.", fix: a.fix, from: "home", what: null, about: null };
}

function fromLive(x, from) {
  const a = x.about;
  return {
    key: `live|${x.kind}|${x.label}`, light: x.light, kind: x.kind, from,
    title: `${a?.name || x.label} is using your ${x.kind}`,
    sub: a && a.verdict !== "ok" && a.clues?.length ? `${VERDICT[a.verdict]}: ${a.clues[0]}`
      : x.servers.length ? `Talking to ${plural(x.servers.length, "server", "servers")}.${x.expected ? " Normal for this app." : ""}` : "Not talking to the internet.",
    what: a?.what || (x.expected ? `${x.label} is a calling, meeting or streaming app, so using your ${x.kind} is normal.` : null),
    fix: a?.todo || (x.light === "green" ? null : `If you're not using ${x.label} right now, close it and turn off its ${x.kind} access.`),
    about: a || null,
  };
}

// ---------- the full story of one thing ----------

/** One paragraph, or several when the text comes as a list of lines. */
const paras = (t) => (Array.isArray(t) ? t : [t]).filter(Boolean).map((x) => el("p", { class: "para", text: x }));

function detail(d) {
  const a = d.about;
  const acts = [...new Set([...(a?.acts || (d.kind ? [`privacy-${d.kind}`] : [])), ...(d.acts || [])])];
  const doAct = async (id) => {
    if (id === "end" && state.busy !== "confirm-end") { state.busy = "confirm-end"; draw(); return; }
    if (id === "fixit" && state.busy !== "confirm-fix") { state.busy = "confirm-fix"; draw(); return; }
    state.busy = id; draw();
    const r = await bw.act(id, d.key);
    if (r?.fixed) d.fixed = true;
    state.busy = null; state.said = r?.said || null; draw();
  };
  const w = d.ways || {};
  const fixBtn = w.fix && !d.fixed ? el("button", { class: "btn small primary", text: state.busy === "fixit" ? "Working… answer Windows' prompt if it asks" : w.fix.label, disabled: !!state.busy && state.busy !== "confirm-fix", onclick: () => doAct("fixit") }) : null;
  const openBtn = w.open ? el("button", { class: `btn small${w.fix && !d.fixed ? "" : " primary"}`, text: state.busy === "open" ? "Opening…" : w.open.label, disabled: !!state.busy && !/^confirm/.test(state.busy), onclick: () => doAct("open") }) : null;
  const askFix = state.busy === "confirm-fix" && w.fix ? el("div", { class: "confirm" },
    el("span", { text: `Breakwater ${w.fix.did}.${w.fix.admin ? " Windows will ask you to allow it first." : ""}${w.fix.restart ? " It takes effect after a restart." : ""} To put it back later: ${w.fix.undo}.` }),
    el("button", { class: "btn small primary", text: "Go ahead", onclick: () => doAct("fixit") }),
    el("button", { class: "btn small", text: "Cancel", onclick: () => { state.busy = null; draw(); } })) : null;
  const confirm = state.busy === "confirm-end" ? el("div", { class: "confirm" },
    el("span", { text: `End ${a?.name || "this program"} now? Anything unsaved in it is lost. If it starts itself, it comes back after a restart until you turn that off too.` }),
    el("button", { class: "btn small danger", text: "End it", onclick: () => doAct("end") }),
    el("button", { class: "btn small", text: "Cancel", onclick: () => { state.busy = null; draw(); } })) : null;

  const factList = a?.facts?.length ? a.facts : d.facts || [];
  const facts = factList.length ? el("dl", { class: "facts" }, factList.map(([k, v]) => [el("dt", { text: k }), el("dd", { text: v, title: v })])) : null;
  return [
    el("button", { class: "back", onclick: back, text: `‹ ${d.parent?.title || NAMES[d.from] || "Back"}` }),
    el("div", { class: "dhead" }, d.eyebrow ? null : light(d.light), el("span", { class: "eyebrow", text: d.eyebrow || (a ? `${wordOf(d)} · ${VERDICT[a.verdict]}` : wordOf(d)) })),
    el("h1", { class: "dtitle", text: d.title }),
    d.what ? el("div", { class: "block" }, el("p", { class: "label", text: d.whatLabel || "What this is" }), ...paras(d.what)) : null,
    d.fix ? el("div", { class: "block" }, el("p", { class: "label", text: d.fixLabel || "What to do" }), ...paras(d.fix)) : null,
    d.note ? el("p", { class: "note", text: d.note }) : null,
    d.ask ? el("div", { class: "ask" }, el("p", { class: "q", text: d.ask.question }),
      el("div", { class: "choices" }, d.ask.options.map((o) => el("button", { class: `choice${d.ask.answer === o ? " picked" : ""}`, text: o, onclick: async () => { await bw.journal("audit", { id: d.ask.id, answer: o }); back(); } })))) : null,
    d.fixed ? el("p", { class: "said", text: "Fixed just now. The next scan will confirm it." }) : null,
    fixBtn || openBtn || acts.length || d.knowable ? el("div", { class: "acts" }, fixBtn, openBtn,
      ...acts.map((id) => el("button", { class: `btn small${id === "end" ? " danger" : ""}`, text: state.busy === id ? "Working…" : ACTS[id], disabled: !!state.busy && state.busy !== "confirm-end", onclick: () => doAct(id) })),
      d.knowable ? el("button", { class: "btn small quiet", text: d.known ? "Show this again" : "I know about this", onclick: async () => { await bw.know(d.key, !d.known); back(); } }) : null) : null,
    d.tip ? el("div", { class: "acts" },
      el("button", { class: "btn small", text: "Remind me later", onclick: async () => { await bw.journal("habits", { later: d.tip }); back(); } }),
      el("button", { class: "btn small quiet", text: "Not for me", title: "Turns off this tip. You can bring it back in Settings.", onclick: async () => { await bw.journal("habits", { off: d.tip }); back(); } })) : null,
    d.step ? el("div", { class: "acts" }, d.goPage ? el("button", { class: "btn small", text: `Open ${NAMES[d.goPage] || "it"}`, onclick: () => go(d.goPage) }) : null, el("button", { class: `btn small${S.recovery.done[d.step] ? "" : " primary"}`, text: S.recovery.done[d.step] ? "Mark as not done" : "Mark as done",
      onclick: async () => { await bw.journal("recovery", { id: d.step, done: !S.recovery.done[d.step] }); back(); } })) : null,
    confirm, askFix,
    state.said ? el("p", { class: "said", text: state.said }) : null,
    facts,
    d.rows ? el("p", { class: "label", text: d.rowsLabel || (d.rows.length ? "What Breakwater found on it" : "Nothing to fix on it") }) : null,
    d.rows?.length ? pane(`rows-${d.key}`, d.rows, (r) => rowOf({ ...r, parent: d })) : null,
  ];
}

// ---------- the pages ----------

/** A gear, drawn here so it needs no icon set: eight flat teeth round a hole. */
function gear() {
  const pts = [];
  for (let k = 0; k < 8; k++) for (const [d, r] of [[-12, 7.4], [-7, 10], [7, 10], [12, 7.4]]) {
    const t = ((k * 45 + d) * Math.PI) / 180;
    pts.push(`${(12 + r * Math.cos(t)).toFixed(2)},${(12 + r * Math.sin(t)).toFixed(2)}`);
  }
  return svg("svg", { viewBox: "0 0 24 24", width: 20, height: 20, "aria-hidden": "true" },
    svg("polygon", { points: pts.join(" "), fill: "none", stroke: "currentColor", "stroke-width": 1.6, "stroke-linejoin": "round" }),
    svg("circle", { cx: 12, cy: 12, r: 3.2, fill: "none", stroke: "currentColor", "stroke-width": 1.6 }));
}

function sidebar(s) {
  const ll = s.listening?.live || [];
  const dot = {
    home: s.finishedAt ? lightOf(todoOf(s)) : s.light,
    watching: ll.some((l) => l.light === "red") ? "red" : ll.some((l) => l.light === "yellow") ? "yellow" : null,
  };
  return el("nav", { class: "side", "aria-label": "Pages" },
    el("a", { class: "brand", onclick: () => go("home"), title: "Home" }, mark(28), el("span", { text: "BREAKWATER" })),
    el("ul", { class: "steps" }, PAGES.map(([id, name]) => el("li", {},
      el("button", { class: `jump${id === state.page ? " now" : ""}`, "data-page": id, onclick: () => go(id) },
        name, dot[id] && dot[id] !== "green" ? light(dot[id]) : null)))),
    hackedButton(s),
    el("div", { class: "foot" },
      el("div", {},
        `Breakwater ${s.version}`, el("br"), "Only changes what you approve", el("br"),
        el("a", { class: "site", text: "hardkeel.com", title: "Open hardkeel.com in your browser", onclick: () => bw.site("home") }), el("br"),
        el("a", { text: "Quit Breakwater", onclick: () => bw.quit() })),
      el("button", { class: `gear${state.page === "settings" ? " now" : ""}`, title: "Settings", "aria-label": "Settings", onclick: () => go("settings") }, gear())));
}

/**
 * The way out when something feels wrong, on every page, just above Settings. Amber and calm by
 * default; red, with the reason, when Breakwater sees signs of a break-in.
 */
function hackedButton(s) {
  const raised = !!s.recovery?.raised;
  const now = state.page === "recovery" && !state.detail;
  return el("button", { class: `hacked${raised ? " raised" : ""}${now ? " now" : ""}`, onclick: () => go("recovery") },
    raised ? "Signs of a break-in" : "Think you've been hacked?",
    raised ? el("span", { text: "Walk me through it" }) : null);
}

/** The overview's headline, worked out from the same list as its buttons, so the two never disagree. */
function gist(s, todo) {
  const reds = todo.filter((i) => i.light === "red" && !i.fixed).length;
  const yellows = todo.filter((i) => i.light === "yellow" && !i.fixed).length;
  // Every lit row is counted, so the headline and the list under it never disagree.
  const more = yellows ? `, and ${yellows} more ${yellows === 1 ? "is" : "are"} worth a look` : "";
  if (reds === 1) return `One thing needs you now${more}.`;
  if (reds) return `${plural(reds, "thing needs", "things need")} you now${more}.`;
  if (yellows && !s.items.length && s.reasons.length) return s.reasons[0];
  if (yellows) return `${plural(yellows, "thing is", "things are")} worth a look.`;
  return "Your computer looks fine. Nothing needs you right now.";
}
const lightOf = (todo) => (todo.some((i) => i.light === "red" && !i.fixed) ? "red" : todo.some((i) => i.light === "yellow" && !i.fixed) ? "yellow" : "green");

const readFail = (s) => (s.readProblem ? [{ key: "readfail", light: "yellow", title: "Breakwater couldn't read this computer's settings", sub: "It will try again at the next scan. What went wrong is in its log, under Settings.", go: "settings" }] : []);
const openRow = (r) => (r.run ? r.run() : r.go ? go(r.go) : open(r));

/** Everything that needs the person, the one list the overview, its headline, its button and the sidebar all read. */
function todoOf(s, from = "home") {
  return [
    ...s.items.map((i) => fromItem(i, from)),
    ...readFail(s),
    ...(s.items.length ? [] : s.reasons.map((r) => ({ key: `reason|${r}`, light: "yellow", title: r, sub: "", from }))),
    // A new problem or one that came back is already in the list as itself; only the other changes add a row.
    ...(s.changes?.alerts || []).filter((a) => a.light && a.kind !== "new" && a.kind !== "came-back").map((a) => ({ ...fromChange(a), from })),
  ];
}

/**
 * What threat sharing sends, in plain words, opened from Home's first-run line and from Settings. Kept in step
 * with engine/telemetry.mjs (the report) and engine/herd-client.mjs (the herd outbox).
 */
function sharingDetail(s, from) {
  return { key: "sharing", light: "note", from, eyebrow: "Threat sharing", title: "What Breakwater shares",
    whatLabel: "What's shared",
    what: [
      "When Breakwater finds something harmful, it sends Hard Keel details about the threat, not about you. Those details help warn everyone who runs Breakwater.",
      "Counts are sent as rough ranges, such as \u201c2 to 5\u201d, never an exact number, so a count can't point to one home.",
      "Which checks found something, with a range for how often. The kinds and makers of devices on your home network, also as ranges. This computer's score as a band of ten, such as 70 to 79, how many Defender protections are off, Breakwater's version, and that the computer runs Windows.",
      "For a program Breakwater flags: its fingerprint, who made and signed it, its name and file name, what started it, whether it starts by itself, and the servers on the internet it talked to. For anything on Hard Keel's warning list that turns up here: a scrambled fingerprint of it, and whether this computer flagged it too.",
    ],
    fixLabel: "What isn't shared",
    fix: [
      "Your name, your files, what you browse or type, your habits, folder paths, device serial numbers, or the names of your devices and networks.",
      "Each report carries a code that changes every day, so one day's reports can't be tied to the next.",
      "Like any connection, sending a report shows Hard Keel's server this computer's internet address. Hard Keel doesn't record it or attach it to the threat data.",
    ],
    note: `To stop sharing, turn off Share anonymized threat data in Settings.${s.sharing.live ? "" : " This is a test copy, so nothing is sent yet."}` };
}

function home(s) {
  const todo = todoOf(s);
  const early = todo.filter((r) => !String(r.key).startsWith("reason|"));
  const light = s.finishedAt ? lightOf(todo) : s.light;
  const rank = { red: 0, yellow: 1, green: 2 };
  const ll = [...(s.listening?.live || [])].sort((a, b) => (rank[a.light] ?? 3) - (rank[b.light] ?? 3));
  const tile = (label, text, run, color) => el("button", { class: "tile", onclick: run },
    el("span", { text: label }), el("b", { text, class: color || "" }));
  const g = s.card?.overall;
  const n = s.network;
  const netAll = n?.read ? [...n.devices, ...n.general] : [];
  // Same count as Results > Home network: every thing to fix on a device, plus the network-wide ones.
  const netFix = n?.read ? n.devices.reduce((k, d) => k + d.findings.length, 0) + n.general.length : 0;

  const share = !s.sharing.firstRunSeen ? el("div", { class: "strip" },
    el("span", { text: "Breakwater shares anonymized threat data with Hard Keel: details about threats it finds, not about you." }),
    el("button", { class: "link", text: "What's shared", onclick: () => open(sharingDetail(s, "home")) }),
    el("button", { class: "btn small", text: "Got it", onclick: () => bw.sharing({ firstRunSeen: true }) })) : null;

  const raised = s.recovery?.raised ? el("div", { class: "strip alarm" },
    el("span", { text: "Breakwater sees signs that someone may have got into this computer. It will walk you through what to do." }),
    el("button", { class: "btn small danger", text: "Walk me through it", onclick: () => go("recovery") })) : null;
  const t = s.habits?.tip;
  const tipOpen = () => open({ key: `tip|${t.id}`, tip: t.id, light: "note", eyebrow: "A good habit · one tip at a time", from: "home", title: t.title, what: t.why, fix: t.how, acts: t.acts });
  const tip = t ? el("div", { class: "strip tip" },
    el("span", {}, el("b", { text: "A good habit: " }), t.title),
    el("button", { class: "btn small", text: "Show me", onclick: tipOpen }),
    el("button", { class: "link", text: "Later", onclick: () => bw.journal("habits", { later: t.id }) })) : null;
  return el("div", { class: "page" },
    raised || share || tip,
    el("div", { class: `status ${light}` }, ring(light),
      el("div", { class: "words" }, el("div", { class: "t", text: s.finishedAt || s.running ? gist(s, todo) : "Breakwater hasn't scanned this computer yet." }), el("div", { class: "when", text: whenLine(s) })),
      heroActs(s, todo)),
    ...(s.finishedAt ? [
      el("p", { class: "label", text: todo.length ? "What to do" : "All clear" }),
      pane("home", todo, rowOf, { empty: "Nothing needs you. Breakwater keeps watch from the tray." }),
    ] : [
      // Before the first scan the headline already says so: the one thing to do is the scan button above.
      el("p", { class: "label", text: "What to do" }),
      el("p", { class: "para", text: s.running ? "Breakwater is scanning this computer. What it finds shows here when it's done."
        : "Press Scan this computer to start Breakwater's first scan. It takes a minute or two." }),
      // The listening watch runs before any scan, so what it finds still lists here.
      early.length ? pane("home", early, rowOf) : el("div", { class: "spacer" }),
    ]),
    el("div", { class: "tiles" },
      tile("Your grade", g ? `${g.grade}. ${SHORT[g.grade]}` : "Ready after the first scan", () => goResults("pc"), g ? { yellow: "amber", red: "red" }[TONE[g.grade]] : ""),
      tile("Watching now", ll.length ? `${ll[0].about?.name || ll[0].label} is using your ${ll[0].kind}${ll.length > 1 ? ` and ${ll.length - 1} more` : ""}` : "Nothing is using your mic or camera", () => go("watching"),
        ll.some((l) => l.light === "red") ? "red" : ll.some((l) => l.light === "yellow") ? "amber" : ""),
      tile("Home network", !n?.on ? "Not included in scans yet" : !n.read ? "Looked at in your next scan" : netFix ? `${plural(netFix, "thing", "things")} worth fixing on ${plural(n.devices.length, "device", "devices")}` : `${plural(n.devices.length, "device", "devices")}, nothing to fix`,
        () => goResults("network"), netAll.some((x) => x.light === "red") ? "red" : netAll.some((x) => x.light === "yellow") ? "amber" : "")));
}

/**
 * The overview's buttons. Before the first scan: scan. While scanning: watch it. After: the first fix is
 * the main button, and scanning again is the quiet one, so a finished scan never looks undone.
 */
function heroActs(s, todo) {
  if (s.running) return scanProgress(s);
  if (!s.finishedAt) return el("button", { class: "btn primary", text: "Scan this computer", onclick: startScan });
  const first = todo.find((r) => !r.fixed && (r.light === "red" || r.light === "yellow"));
  return el("div", { class: "heroacts" },
    first ? el("button", { class: "btn primary", text: "Show me the first fix", onclick: () => openRow(first) }) : null,
    el("button", { class: `btn${first ? " small quiet" : ""}`, text: "Scan again", onclick: startScan }));
}

/** "Scanning… 40%", a thin bar and the step under way. Plain words, nothing to press. */
function scanProgress(s) {
  const pct = Math.round((s.progress?.fraction || 0) * 100);
  return el("div", { class: "scanstate", role: "status", "aria-live": "polite" },
    el("div", { class: "st" }, el("span", { class: "pulse" }), el("span", { text: `Scanning… ${pct}%` })),
    el("progress", { max: 100, value: pct, "aria-label": `Scan ${pct}% done` }),
    el("div", { class: "sub", text: s.progress?.text || "Getting started" }));
}

function watching(s) {
  const l = s.listening;
  const top = head("Watching now", "Who's using your mic and camera", "Breakwater watches this all the time. Calls and meetings are normal. A program nobody vouches for, sending data while it listens, is not.");
  if (!l?.on) {
    const waited = l?.waitingSince ? Date.now() - Date.parse(l.waitingSince) : 0;
    const say = !l?.windows ? "The listening watch runs on Windows. It starts when Breakwater does."
      : waited < 90_000 ? "The listening watch is starting. Its first look takes a few seconds."
      : "The listening watch hasn't started. Breakwater wrote what went wrong to its log, which you can open from Settings.";
    return el("div", { class: "page" }, top, el("p", { class: "note", text: say }));
  }
  const rank = { red: 0, yellow: 1, green: 2 };
  const now = [...l.live].sort((a, b) => (rank[a.light] ?? 3) - (rank[b.light] ?? 3)).map((x) => fromLive(x, "watching"));
  const log = l.log.map((x) => ({ key: `log|${x.kind}|${x.label}|${x.end}`, light: "note", from: "watching",
    title: `${x.label} used your ${x.kind}`, sub: `${ago(x.end)}${x.servers.length ? `, talking to ${plural(x.servers.length, "server", "servers")}` : ""}`,
    what: `${x.label} had your ${x.kind} on from ${new Date(x.start).toLocaleString()} to ${new Date(x.end).toLocaleString()}.`,
    fix: x.servers.length ? `While it listened it talked to: ${x.servers.slice(0, 8).join(", ")}${x.servers.length > 8 ? ` and ${x.servers.length - 8} more` : ""}.` : null }));
  return el("div", { class: "page" }, top,
    el("div", { class: "cols" },
      el("div", { class: "col" }, el("p", { class: "label", text: "Right now" }), pane("live", now, rowOf, { empty: "Nothing is using your microphone or camera right now." })),
      el("div", { class: "col" }, el("p", { class: "label", text: "Recent use" }), pane("log", log, rowOf, { empty: "No use recorded yet." }))),
    el("p", { class: "note", text: "This record stays on this computer. Breakwater works alongside Windows Security, not instead of it." }));
}

/** Defender as one finding under This PC: a light, a line, and every protection one click away. */
function defenderRow(s) {
  const d = s.defender;
  if (!d || d.state === "unknown") return null;
  const base = { key: "defender", from: "results", acts: ["defender"], eyebrow: "Microsoft Defender" };
  if (d.state === "other") return { ...base, light: "green", title: `${d.other} is your antivirus`, sub: "Microsoft Defender is standing by. Breakwater works alongside either one.",
    what: `${d.other} is your antivirus, so Microsoft Defender is standing by. That's fine: Breakwater works alongside either one.` };
  if (d.state !== "defender") return { ...base, light: "red", title: "No antivirus is on", sub: "Turn on Microsoft Defender. It's free and built into Windows.",
    what: "Nothing is checking files for viruses.", fix: "Turn on Microsoft Defender: it's free and built into Windows. Open Windows Security and turn on Real-time protection." };
  const soft = (r) => r.key === "ransomware" || r.key === "pua";
  const offs = d.rows.filter((r) => r.on === false && !soft(r));
  return { ...base, light: offs.length ? "yellow" : "green",
    title: offs.length ? `Microsoft Defender: ${plural(offs.length, "protection is", "protections are")} off` : "Microsoft Defender: every protection is on",
    sub: offs.length ? offs.map((r) => r.label).join(", ") : "Defender judges files. Breakwater watches what programs do.",
    what: "Defender judges files. Breakwater watches what programs do. This checks that Defender is set up to do its part.",
    fix: offs.length ? "Open Windows Security and turn the protections listed below back on." : "Ransomware protection is optional. It can block some programs from saving files, so turn it on if you keep things you can't lose.",
    facts: d.rows.map((r) => [r.label, r.on === true ? "On" : r.on === false ? (soft(r) ? "Off · optional" : "Off") : "Can't tell"]) };
}

/** What the updater found, in one line under the settings. Nothing when this copy is up to date. */
function updateLine(s) {
  const u = s.update;
  if (u?.move) return el("div", { class: "offtips" }, el("span", { class: "note", text: "Breakwater now installs for everyone on this computer, in Program Files, and keeps itself up to date from there. Moving takes administrator approval once. Your settings stay." }),
    el("button", { class: "btn small quiet", text: "Move to Program Files", onclick: async () => { const r = await bw.move(); state.said = r?.said || null; draw(); } }),
    state.said ? el("p", { class: "said", text: state.said }) : null);
  if (!u?.available) return null;
  const v = (u.auto && u.ready) || u.available;
  return el("div", { class: "offtips" }, el("span", { class: "note", text: state.updateSaid || `Breakwater ${v} is ready to install. Breakwater closes and opens again by itself.` }),
    state.updateSaid ? null : el("button", { class: "btn small", text: "Update now", onclick: async () => {
      state.updateSaid = "Getting the update ready. Breakwater closes once it's downloaded and checked."; draw();
      const r = await bw.updateNow().catch(() => null);
      state.updateSaid = r?.said || null; draw();
    } }));
}

function settings(s) {
  const box = (id, label, help, checked, onchange, more) => el("div", { class: "set" },
    el("input", { type: "checkbox", id, checked, onchange }),
    el("div", {}, el("label", { for: id, text: label }), el("div", { class: "help", text: help }), more || null));
  return el("div", { class: "page" }, head("Settings", "How Breakwater runs", null),
    el("div", { class: "sets" },
      ...SETTINGS.filter(([name]) => name !== "factoryPasswords" || s.settings.homeNetwork).map(([name, label, help]) => box(`set-${name}`, label, help, s.settings[name], (e) => bw.set(name, e.target.checked))),
      box("set-share", "Share anonymized threat data with Hard Keel",
        `Details about the threats Breakwater finds, not about you. Hard Keel doesn't record your internet address.${s.sharing.live ? "" : " Test copy: nothing is sent yet."}`,
        s.sharing.share, (e) => bw.sharing({ share: e.target.checked }),
        el("button", { class: "link", text: "What's shared", onclick: () => open(sharingDetail(s, "settings")) }))),
    updateLine(s),
    s.habits?.off?.length ? el("div", { class: "offtips" }, el("span", { class: "note", text: `You turned off ${s.habits.off.length === 1 ? "one tip" : `${s.habits.off.length} tips`}.` }),
      el("button", { class: "btn small quiet", text: s.habits.off.length === 1 ? "Bring it back" : "Bring them back", onclick: () => bw.journal("habits", { back: "all" }) })) : null,
    el("div", { class: "offtips" }, el("span", { class: "note", text: "If something doesn't load, Breakwater's log says why. It stays on this computer." }),
      el("button", { class: "btn small quiet", text: "Open Breakwater's log", onclick: () => bw.openLog() }),
      s.herd?.testBuild ? el("button", { class: "btn small quiet", text: "Herd test", onclick: () => go("herdtest") }) : null));
}

/** Test copies only: a pretend herd list, signed with the test key and kept on this computer, to try each level. */
function herdTest(s) {
  const h = s.herd || {};
  const t = h.test || {};
  const run = (what, level) => async () => { const r = await bw.herdTest(what, level); state.said = r?.note || null; draw(); };
  const step = (label, text, ...acts) => el("div", { class: "how" }, el("p", { class: "label", text: label }), text ? el("p", { class: "para", text }) : null, acts.length ? el("div", { class: "acts" }, ...acts) : null);
  const picked = t.name ? `${t.name}${t.signed ? " has a publisher's signature, so Stop it falls back to a question: that's the safety catch working." : " has no publisher's signature. Stop it works if it sits in a user folder like Downloads."}` : "Pick a harmless program, like one in your Downloads folder.";
  const on = !!t.name;
  return el("div", { class: "page" }, head("Settings", "Herd test", "Pretend a program was flagged by other Breakwater users, then start it. Nothing is sent, and the pretend list stays on this computer."),
    s.settings.herd ? null : el("p", { class: "note", text: "Herd warnings are off in Settings, so nothing will show until you turn them back on." }),
    step("1. Choose a program", picked, el("button", { class: "btn small", text: t.name ? "Choose another…" : "Choose a program…", onclick: run("pick") })),
    step("2. Pick a level, then start the program", t.level ? `Set to ${{ caution: "a yellow line", ask: "a question", block: "a stop" }[t.level]}. If it's already running, it counts as just started.` : null,
      ...[["caution", "Yellow line"], ["ask", "Ask when it starts"], ["block", "Stop it when it starts"]].map(([lvl, label]) =>
        el("button", { class: `btn small${t.level === lvl ? " primary" : ""}`, text: label, disabled: !on, onclick: run("program", lvl) }))),
    step("3. Flag an address", t.address ? "Done: look on Watching now for a yellow line." : "Marks one internet address this computer is talking to right now. Addresses only ever get a yellow line.",
      el("button", { class: "btn small", text: "Flag an address", onclick: run("address") })),
    state.said ? el("p", { class: "note", text: state.said }) : null,
    el("div", { class: "offtips" }, el("span", { class: "note", text: `${h.count ? `${h.count} on the test list` : "The test list is empty"} · ${h.asksToday || 0} of 3 questions used today` }),
      el("button", { class: "btn small quiet", text: "Clear the test list and my answers", onclick: run("clear") })));
}

// ---------- the home network ----------

const PORT = { 21: "file transfer", 22: "remote sign-in (SSH)", 23: "old remote sign-in (Telnet)", 53: "name lookups", 80: "web page", 139: "file sharing",
  443: "secure web page", 445: "file sharing", 515: "printing", 548: "file sharing", 554: "video stream", 631: "printing", 1883: "smart-home messages",
  1900: "UPnP", 3389: "Remote Desktop", 5000: "web page", 5900: "screen sharing (VNC)", 7547: "provider's remote management", 8080: "web page",
  8443: "secure web page", 8883: "smart-home messages", 9100: "printing", 62078: "iPhone sync" };
const doors = (open) => (open.length ? open.slice(0, 8).map((p) => (PORT[p] ? `${p} ${PORT[p]}` : String(p))).join(", ") + (open.length > 8 ? ` and ${open.length - 8} more` : "") : "None answered");
const an = (w) => (/^[aeiou]/i.test(w) ? `an ${w}` : `a ${w}`);

function fromDevice(d) {
  const what = d.kind ? an(`${d.maker ? `${d.maker} ` : ""}${d.kind}`) : d.maker ? `a device made by ${d.maker}` : "a device Breakwater couldn't name";
  const web = d.open.some((p) => [443, 80, 8443, 8080, 8000, 8888, 5000].includes(p));
  const fixes = d.findings.length;
  const how = d.basis.length ? ` Breakwater worked that out from ${d.basis.slice(0, 2).join(" and ")}${d.confidence === "low" ? ", so it's a best guess" : ""}.` : "";
  // A maker name alone means little to most people: say where it came from and how to be sure.
  const guessed = d.maker && !d.model && !d.router && d.basis.some((b) => /maker in its network address/.test(b));
  const sure = guessed
    ? ` Breakwater read the name ${d.maker} from a maker code at the start of its network address${d.kind && d.basis.some((b) => /ports/.test(b)) ? `, and which ports answer says it's a ${d.kind}` : ""}, so it's a guess. To be sure, find ${d.ip} in your router's list of devices, or look at the label on the ${d.kind || "device"}.`
    : "";
  return {
    key: `dev|${d.ip}`, light: d.findings.length && d.light === "green" ? "note" : d.light, from: "results", eyebrow: `${d.router ? "Your router" : "A device on your network"} · ${fixes && d.light === "green" ? `${plural(fixes, "thing", "things")} to fix` : WORD[d.light] || ""}`,
    title: d.label,
    sub: fixes ? `${plural(fixes, "thing", "things")} to fix · ${d.ip}` : `${d.kind ? d.kind[0].toUpperCase() + d.kind.slice(1) : "Device"}${d.maker && d.kind ? ` · ${d.maker}` : ""} · ${d.ip}`,
    what: `This looks like ${what}${d.model ? `, model ${d.model}` : ""}.${d.router ? " It's the router this computer uses to reach the internet." : ""}${guessed ? sure : how}`,
    fix: d.findings.length ? null : "Nothing to fix. If you don't know what it is, check the devices you own; one you can't account for is worth a new Wi-Fi password.",
    facts: [["Address", d.ip], ["Network name", d.hostname || "None given"], ["Maker", d.maker || "Not known"], ["Model", d.model || "Not known"], ["Open doors", doors(d.open)]],
    acts: web ? ["adminpage"] : [],
    rows: d.findings.map((f) => ({ ...fromItem(f, "results"), acts: web ? ["adminpage"] : [], sub: f.carried ? "From the last factory password test" : firstSentence(f.fix) })),
  };
}

const RANK = { red: 0, yellow: 1, note: 2, green: 3 };
const worstFirst = (rows) => [...rows].sort((a, b) => (RANK[a.light] ?? 2) - (RANK[b.light] ?? 2));

function networkTab(s) {
  const n = s.network;
  if (!n?.on) return [
    el("div", { class: "how" },
      el("p", { class: "label", text: "Your home network isn't in your scans" }),
      el("p", { class: "para", text: "Routers, cameras, TVs, printers and smart plugs are how most homes get broken into. Breakwater knocks on each one to see which doors are open, and checks whether your router opened doors to the internet. It looks and changes nothing." }),
      el("p", { class: "para", text: "Only do this on a network that's yours, like your home Wi-Fi." }),
      el("div", { class: "acts" }, el("button", { class: "btn small primary", text: "This is my network: include it in scans", onclick: () => bw.set("homeNetwork", true) }))),
    el("div", { class: "spacer" })];
  if (!n.read) return [s.running ? el("p", { class: "note", text: "Breakwater is looking at your network as part of this scan. It takes a few minutes." })
    : el("div", { class: "row" }, el("p", { class: "note", text: "Breakwater looks at your network in your next scan." }), el("button", { class: "btn small primary", text: "Scan this computer", onclick: startScan })),
    el("div", { class: "spacer" })];
  const weak = n.devices.filter((d) => d.findings.some((f) => f.ruleId === "net-default-login")).length;
  const logins = el("div", { class: "how" },
    el("p", { class: "label", text: "Factory passwords" }),
    el("p", { class: "para", text: n.testing ? "Breakwater is testing them in this scan."
      : !s.settings.factoryPasswords ? "Turned off in Settings, so scans don't test them."
      : n.testedAt ? `Tested ${ago(n.testedAt)}. ${weak ? `${plural(weak, "device still uses its", "devices still use their")} factory password.` : "No device took its factory password."} Every scan you start tests them again.`
      : "Not tested yet. Your next scan tests them." }));
  // Only devices with something to fix are listed; the rest are one press away.
  const all = worstFirst(n.devices.map(fromDevice));
  const toFix = all.filter((d) => n.devices.find((x) => `dev|${x.ip}` === d.key)?.findings.length);
  const everyDevice = el("button", { class: "link", text: `Show all ${plural(n.devices.length, "device", "devices")}`, disabled: !n.devices.length,
    onclick: () => open(listDetail("alldevices", "Every device on your network", "Results · Home network", all, "Everything that answered in the last scan, with what Breakwater worked out about each one.")) });
  return [el("div", { class: "cols" },
    el("div", { class: "col" }, el("div", { class: "labelrow" }, el("p", { class: "label", text: toFix.length ? `To fix on ${plural(toFix.length, "device", "devices")}` : "Devices" }), everyDevice),
      pane("devices", toFix, rowOf, { empty: n.devices.length ? `Nothing to fix on the ${plural(n.devices.length, "device", "devices")} that answered.` : "No devices answered this time." })),
    el("div", { class: "col" }, el("p", { class: "label", text: "The network as a whole" }),
      pane("netwide", worstFirst(n.general.map((f) => fromItem({ ...f, light: f.light === "green" ? "note" : f.light }, "results"))), rowOf, { empty: "Nothing about the network as a whole needs you." }),
      logins))];
}

// ---------- the report card ----------

const TONE = { A: "green", B: "green", C: "yellow", D: "red", F: "red" };
const GRADE_WORD = { A: "Great shape.", B: "Good shape.", C: "Fair.", D: "Needs work.", F: "Needs work." };
const PART_NAME = { pc: "This PC", network: "Your home network", habits: "Habits and passwords" };
const PART_WEIGHT = { pc: 0.5, network: 0.25, habits: 0.25 };

/** The overall grade in words, naming the part that pulls it down most. */
function gradeWords(c) {
  const o = c.overall;
  const worst = Object.entries(c.parts).filter(([, p]) => p.checked && p.score < 100)
    // The lowest letter is the one people see, so it names that part; weight only breaks a tie.
    .sort((a, b) => a[1].score - b[1].score || PART_WEIGHT[b[0]] - PART_WEIGHT[a[0]])[0];
  if (!worst || o.grade === "A") return o.grade === "A" ? "Great shape. Nothing big to fix." : GRADE_WORD[o.grade];
  return `${GRADE_WORD[o.grade]} ${PART_NAME[worst[0]]} ${worst[0] === "habits" ? "pull" : "pulls"} it down most.`;
}

/**
 * One line under the tabs: what pulls this part's grade down, by name. listed, for a tab whose list isn't
 * just the grade's own items, gives the list's real counts, so the line and the page numbers agree.
 */
function partWhy(p, listed) {
  if (!p?.checked) return null;
  const items = p.items || [];
  if (!items.length || p.grade === "A") return null; // the list already says so
  const top = items.slice(0, 2).map((x) => x.title.replace(/[.]$/, ""));
  if (listed) {
    const pull = items.length === 1 ? `${top[0]} pulls this ${p.grade} down.` : `Pulling this ${p.grade} down most: ${top.join("; ")}.`;
    return `${pull} ${listed.fix ? `${plural(listed.fix, "thing", "things")} to fix below` : "Nothing else to fix"}${listed.fyi ? `, then ${listed.fyi} good to know` : ""}.`;
  }
  if (items.length === 1) return `The one thing below pulls this ${p.grade} down.`;
  const rest = items.length - top.length;
  return `Pulling this ${p.grade} down: ${top.join("; ")}${rest ? `; and ${plural(rest, "smaller thing", "smaller things")}` : ""}.`;
}

const SHORT = { A: "Great shape.", B: "Good shape.", C: "Fair. A few fixes would help.", D: "Some things need fixing.", F: "Some things need fixing." };

/** The grade over the last checks, as a small line in the corner. Stays on this computer. */
function trend(history) {
  if (history.length < 2) return el("span", { class: "trend empty", text: "Grade history after a few scans" });
  const W = 96, H = 24, pad = 3;
  const xs = (i) => pad + (i * (W - 2 * pad)) / (history.length - 1);
  const ys = (v) => pad + ((100 - v) * (H - 2 * pad)) / 100;
  const pts = history.map((h, i) => `${xs(i).toFixed(1)},${ys(h.score).toFixed(1)}`).join(" ");
  const first = history[0], last = history.at(-1), moved = last.score - first.score;
  return el("span", { class: "trend", title: "Your grade over time" },
    svg("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": "Your grade over time" },
      svg("polyline", { points: pts, fill: "none", stroke: "currentColor", "stroke-width": 1.6, "stroke-linejoin": "round", "stroke-linecap": "round" }),
      svg("circle", { cx: xs(history.length - 1), cy: ys(history.at(-1).score), r: 2.5, fill: "currentColor" })),
    el("small", { text: `${first.grade && last.grade && first.grade !== last.grade ? `${first.grade} to ${last.grade}` : moved > 0 ? "Better" : moved < 0 ? "Slipping" : "Steady"} over ${history.length} scans` }));
}

function fixDetail(part, fix, s) {
  const gain = `Fixing this raises your ${part} grade.`;
  if (fix.kind === "finding") {
    const f = [...s.report.now, ...s.report.soon, ...s.report.fyi].find((y) => y.key === fix.key);
    return f ? { ...fromItem(f, "results"), eyebrow: `Raises your grade · ${part}`, what: [fromItem(f, "results").what, gain].filter(Boolean).join(" ") } : { key: fix.key, light: "note", from: "results", title: fix.title, what: gain };
  }
  if (fix.kind === "tip") return { key: `tip|${fix.id}`, light: "note", from: "results", eyebrow: `Raises your grade · ${part}`, title: fix.title, what: [fix.why, gain].filter(Boolean).join(" "), fix: fix.how, acts: fix.acts };
  const st = s.audit?.steps.find((x) => x.id === fix.id);
  return { key: `answer|${fix.id}`, light: "note", from: "results", eyebrow: `Raises your grade · ${part}`, title: fix.title, what: [st?.says, gain].filter(Boolean).join(" "), fix: st?.how || null, acts: st?.acts || [],
    ask: st?.question ? { id: st.id, question: st.question, options: st.options, answer: s.audit.answers[st.id] } : null };
}

const RTABS = [["pc", "This PC"], ["network", "Home network"], ["habits", "Habits and passwords"]];

/**
 * This PC: what Breakwater found on the computer, Defender included. Things to fix come first, worst first,
 * then the good-to-know notes. A Defender with every protection on goes under Looking good instead.
 */
function pcRows(s) {
  const mine = [...s.report.now, ...s.report.soon, ...s.report.fyi].filter((i) => !i.net);
  const toFix = (i) => i.light === "red" || i.light === "yellow" || /^(exposed|hardening)$/.test(tierOfItem(i) || "");
  const d = defenderRow(s);
  const fix = worstFirst([...(d && d.light !== "green" ? [d] : []), ...readFail(s), ...mine.filter(toFix).map((i) => fromItem({ ...i, light: i.light || "note" }, "results"))]);
  const fyi = mine.filter((i) => !toFix(i)).map((i) => fromItem({ ...i, light: i.light || "note" }, "results"));
  return { fix, fyi, fine: d && d.light === "green" ? [d] : [] };
}

/** The checkup button says how many questions it asks. */
const answerLabel = (s) => { const n = questionsFor(s, true).length || PERSON.length; return n === 1 ? "Answer 1 question" : `Answer ${n} questions`; };

function habitsTab(s) {
  const p = s.card.parts.habits;
  if (!p.checked) return [el("div", { class: "how" },
    el("p", { class: "label", text: "Not graded yet" }),
    el("p", { class: "para", text: "Four quick questions about email, passwords, backups and your phone. Your answers stay on this computer." }),
    el("div", { class: "acts" }, el("button", { class: "btn small primary", text: answerLabel(s), onclick: askOnly }))), el("div", { class: "spacer" })];
  const rows = [...p.items].sort((a, b) => b.gain - a.gain).map((x) => ({ ...fixDetail("Habits and passwords", x, s), light: x.gain >= 9 ? "yellow" : "note", sub: firstSentence(x.why || s.audit?.steps.find((st) => st.id === x.id)?.says || "") || "Raises your grade" }));
  return [
    pane("habits", rows, rowOf, { empty: "Good habits all round. Nothing to work on." }),
    el("div", { class: "row" }, el("span", { class: "note", text: p.answered ? "Your answers count toward this grade." : "Answer the four questions to finish this grade." }),
      el("button", { class: `btn small${p.answered ? " quiet" : " primary"}`, text: p.answered ? "Change my answers" : answerLabel(s), onclick: askOnly }))];
}

/** A collapsed list from the foot of Results, opened as its own short page. */
function listDetail(key, title, eyebrow, rows, what) {
  return { key, light: "note", eyebrow, title, from: "results", what, rows, rowsLabel: rows.length ? "The list" : "Nothing here" };
}

function results(s) {
  const c = s.card;
  if (!c || !s.finishedAt) return el("div", { class: "page" }, head("Results", "Nothing to show yet", s.running ? "Breakwater is scanning. Your results appear here when it's done." : "Your results appear after Breakwater's first scan."),
    s.running ? scanProgress(s) : el("div", { class: "acts" }, el("button", { class: "btn primary", text: "Scan this computer", onclick: startScan })), el("div", { class: "spacer" }));
  const o = c.overall;
  const tab = RTABS.some(([id]) => id === state.rtab) ? state.rtab : "pc";
  const letter = (id) => (c.parts[id].checked ? c.parts[id].grade : "–");
  const tabs = el("div", { class: "tabs", role: "tablist" }, RTABS.map(([id, name]) => el("button", {
    class: `tab${tab === id ? " now" : ""} g-${c.parts[id].checked ? TONE[c.parts[id].grade] : "none"}`, role: "tab", "aria-selected": tab === id ? "true" : "false", "data-tab": id,
    onclick: () => { state.rtab = id; draw(); } }, name, el("b", { class: "tg", text: letter(id) }))));

  const changes = [...(s.changes?.alerts || []).map((a) => ({ ...fromChange(a), from: "results" })), ...(s.changes?.fixed || []).map((t) => ({ key: `fixed|${t}`, light: "green", title: `Fixed: ${t}`, sub: "Gone since the last scan.", from: "results" }))];
  const pc = pcRows(s);
  const good = [...pc.fine, ...s.good.map((t, i) => ({ key: `good|${i}`, light: "green", title: firstSentence(t), sub: t, what: t, from: "results" }))];
  const skipped = s.skipped.filter((k) => k?.target || k?.reason).map((k, i) => ({ key: `skip|${i}`, light: "note", title: k.target || "Part of the scan", sub: k.reason || "",
    what: k.reason ? `Breakwater couldn't check this: ${k.reason}.` : "Breakwater couldn't check this part this time. It tries again in the next scan.", from: "results" }));
  const more = (label, n, d) => el("button", { class: "more", disabled: !n, onclick: () => open(d) }, label, el("span", { text: String(n) }));

  const why = partWhy(c.parts[tab], tab === "pc" ? { fix: pc.fix.length, fyi: pc.fyi.length } : null);
  const body = tab === "pc" ? [pane("pc", [...pc.fix, ...pc.fyi], rowOf, { empty: "Nothing on this computer needs you." })]
    : tab === "network" ? networkTab(s) : habitsTab(s);
  return el("div", { class: "page" },
    el("div", { class: `gradeline ${TONE[o.grade]}` },
      el("div", { class: "gradebox" }, el("b", { text: o.grade })),
      el("div", { class: "words" }, el("p", { class: "eyebrow", text: "Results · your grade" }), el("p", { class: "t", text: gradeWords(c) }),
        el("p", { class: "when", text: o.cap ? "Held at C until the most serious problem is fixed." : whenLine(s) }))),
    tabs,
    why ? el("p", { class: "whyline", text: why }) : null,
    state.said ? el("p", { class: "said", text: state.said }) : null,
    ...body,
    el("div", { class: "rfoot" },
      more("Looking good", good.length, listDetail("good", "What looks good", "Results · Looking good", good, "Everything Breakwater checked that's set up well.")),
      more("Changes", changes.length, listDetail("changes", "What changed since the last scan", "Results · Changes", changes, null)),
      more("Couldn't check", skipped.length, listDetail("skipped", "What Breakwater couldn't check", "Results · Couldn't check", skipped, "Breakwater tries these again in the next scan.")),
      el("span", { class: "grow" }),
      trend(c.history),
      el("button", { class: "link", text: "Save a full report", title: "Save everything Breakwater found as a file, if you want a copy", onclick: async () => { state.said = (await bw.exportReport())?.said || null; draw(); } })));
}

// ---------- "I think I've been hacked" ----------

function recovery(s) {
  const r = s.recovery;
  const part = r.parts[Math.min(state.part, r.parts.length - 1)];
  const lede = r.suspected ? `Breakwater saw ${r.signs.length === 1 ? "a sign" : "signs"} that someone may have got in: ${r.signs[0].title}. Take it one step at a time. Breakwater remembers where you are.`
    : "Take it one step at a time. You can stop and come back: Breakwater remembers where you are. Nothing here leaves this computer.";
  const rows = part.steps.map((x, k) => ({ key: x.id, step: x.id, title: x.title, goPage: x.page, eyebrow: `${part.title} · Step ${k + 1} of ${part.steps.length}`, mine: x.mine, light: r.done[x.id] ? "green" : "note", sub: r.done[x.id] ? "Done" : firstSentence(x.how),
    what: null, fix: x.how, acts: x.act ? [x.act] : [], from: "recovery" }));
  // A step that names a button carries it on its own row, so the row never points at something that isn't there.
  const rowAct = (x) => (x.acts[0] && ACTS[x.acts[0]] && !r.done[x.step] ? el("span", { class: "btn small rowact", role: "button", tabindex: 0, text: state.busy === x.acts[0] ? "Opening…" : ACTS[x.acts[0]],
    onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); e.stopPropagation(); e.currentTarget.click(); } },
    onclick: async (e) => { e.stopPropagation(); state.busy = x.acts[0]; draw(); await bw.act(x.acts[0], x.key).catch(() => null); state.busy = null; draw(); } }) : null);
  const tick = (x) => { const act = rowAct(x); return el("button", { class: `rowi tickrow${act ? " withact" : ""}`, onclick: () => open(x) },
    el("span", { class: `tick${r.done[x.step] ? " on" : ""}`, role: "checkbox", "aria-checked": r.done[x.step] ? "true" : "false", tabindex: 0,
      onclick: async (e) => { e.stopPropagation(); await bw.journal("recovery", { id: x.step, done: !r.done[x.step] }); draw(); } }),
    el("span", { class: "rt" }, el("b", { text: x.title }), el("small", { text: x.sub })),
    act,
    x.mine ? el("span", { class: "chev", text: "×", title: "Remove from your list", onclick: async (e) => { e.stopPropagation(); await bw.journal("recovery", { remove: x.step }); draw(); } }) : el("span", { class: "chev", text: "›" })); };
  const input = el("input", { class: "site", placeholder: "Add a site or account to your list", maxlength: 60 });
  const add = async () => { if (input.value.trim()) { await bw.journal("recovery", { add: input.value }); draw(); } };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") add(); });
  return el("div", { class: "page" },
    head("Recovery", "Let's get you safe again", lede,
      el("span", { class: "count", text: `${r.progress.done} of ${r.progress.total} done` })),
    el("div", { class: "tabs" }, r.parts.map((p, k) => el("button", { class: `tab${k === state.part ? " now" : ""}`, onclick: () => { state.part = k; draw(); } },
      `${k + 1}. ${p.tab}`, el("span", { text: `${p.steps.filter((x) => r.done[x.id]).length}/${p.steps.length}` })))),
    el("p", { class: "note", text: `${part.title}. ${part.lede}` }),
    pane(`rec-${part.id}`, rows, tick),
    el("div", { class: "nav" },
      part.id === "accounts" ? el("div", { class: "addsite" }, input, el("button", { class: "btn small", text: "Add", onclick: add })) : el("span"),
      r.raised ? el("button", { class: "btn small quiet", text: "I've dealt with this", title: "Breakwater stops raising this until it sees new signs", onclick: async () => { await bw.journal("recovery", { settled: true }); draw(); } })
        : state.part < r.parts.length - 1 ? el("button", { class: "btn small primary", text: "Next part ›", onclick: () => { state.part += 1; draw(); } }) : el("span")));
}

// ---------- the scan: one button, everything Breakwater looks at, and the questions only you can answer ----------

const PERSON = ["email", "passwords", "backups", "phone"];
const DAY = 86_400_000;
/** How long a "Just this computer" answer holds before the scan asks again. */
const ASK_AGAIN_DAYS = 30;
const older = (iso, days) => !iso || !(Date.now() - Date.parse(iso) < days * DAY);

/** The questions this scan asks: ones never answered, or all four once the answers are six months old. */
function questionsFor(s, all) {
  const steps = (s.audit?.steps || []).filter((x) => PERSON.includes(x.id) && x.question);
  const stale = !!s.audit?.last && older(s.audit.last, 183);
  return steps.filter((x) => all || stale || !s.audit.answers[x.id]);
}

function startScan() {
  if (S.running) { state.scan ||= { phase: "wait", qs: [], qi: 0 }; go("scan"); return; }
  const askNet = !S.settings.homeNetwork && older(S.scanPrefs?.netNo, ASK_AGAIN_DAYS);
  state.scan = { phase: askNet ? "net" : "go", network: S.settings.homeNetwork ? null : false, qs: questionsFor(S).map((x) => x.id), qi: 0 };
  if (state.scan.phase === "go") begin(); else go("scan");
}
/** Just the four questions, from Results. */
function askOnly() { state.scan = { phase: "questions", only: true, qs: questionsFor(S, true).map((x) => x.id), qi: 0 }; go("scan"); }

async function begin() {
  const sc = state.scan;
  sc.after = Date.now();
  sc.phase = sc.qs.length ? "questions" : "wait";
  await bw.scan({ network: sc.network });
  go("scan");
}

function scanPage(s) {
  const sc = state.scan || (state.scan = { phase: s.running ? "wait" : "done", qs: [], qi: 0 });
  const working = s.running ? el("div", { class: "scanning" }, el("span", { class: "pulse" }),
    el("progress", { max: 100, value: Math.round((s.progress?.fraction || 0) * 100), "aria-label": "How far the scan has got" }),
    el("span", { text: `Scanning this computer, Defender, your browsers${s.settings.homeNetwork && !s.network?.skipped ? " and your home network" : ""}${s.network?.testing ? ". It tries each device's factory password once and changes nothing" : ""}.` })) : null;
  const choice = (text, primary, fn) => el("button", { class: `btn${primary ? " primary" : ""}`, text, onclick: fn });

  if (sc.phase === "net") return el("div", { class: "page" },
    head("Before the scan", "Is this your home network?", "Breakwater can also look at the other devices on it: your router, TV, cameras, printer and the rest. It checks for weak spots, like a device still on its factory password, and changes nothing."),
    el("p", { class: "para wide", text: "Only say yes on a network that's yours. A café, an office or a hotel isn't." }),
    el("div", { class: "acts" },
      choice("Yes, it's mine: include it", true, () => { sc.network = true; begin(); }),
      choice("Just this computer", false, async () => { sc.network = false; await bw.journal("scan", { netNo: true }); begin(); })),
    el("div", { class: "spacer" }));

  if (sc.phase === "questions" && sc.qi < sc.qs.length) {
    const st = (s.audit?.steps || []).find((x) => x.id === sc.qs[sc.qi]);
    if (!st) { sc.qi += 1; return scanPage(s); }
    const answer = s.audit.answers[st.id];
    const next = async () => {
      sc.qi += 1;
      if (sc.qi >= sc.qs.length) { await bw.journal("audit", { finished: true }); sc.phase = sc.only ? "answered" : "wait"; }
      draw();
    };
    return el("div", { class: "page" },
      el("div", { class: "progress", "aria-label": `Question ${sc.qi + 1} of ${sc.qs.length}` }, sc.qs.map((_, k) => el("span", { class: k < sc.qi ? "past" : k === sc.qi ? "now" : "" }))),
      el("p", { class: "eyebrow", text: `${sc.only ? "Your answers" : "While Breakwater scans"} · Question ${sc.qi + 1} of ${sc.qs.length}` }),
      el("h1", { text: st.title }),
      el("p", { class: "para wide", text: st.says }),
      el("div", { class: "ask" }, el("p", { class: "q", text: st.question }),
        el("div", { class: "choices" }, st.options.map((o) => el("button", { class: `choice${answer === o ? " picked" : ""}`, text: o, onclick: async () => { await bw.journal("audit", { id: st.id, answer: o }); next(); } })))),
      el("p", { class: "note", text: "Your answers stay on this computer. They help Breakwater grade your habits and pick what to suggest." }),
      el("div", { class: "spacer" }),
      working,
      el("div", { class: "nav" }, el("span"), el("button", { class: "btn small quiet", text: "Skip this one ›", onclick: next })));
  }

  if (sc.phase === "answered") return el("div", { class: "page" },
    head("Thank you", "Your answers are in", "Your grade now counts them. You can change an answer any time under Results, Habits and passwords."),
    el("div", { class: "acts" }, choice("See my results", true, () => goResults("habits"))), el("div", { class: "spacer" }));

  if (s.running) return el("div", { class: "page" },
    head("Scanning", "Breakwater is scanning", "It takes a minute or two, longer with your home network. You can close this window: Breakwater carries on and lights the tray when it's done."),
    working, el("div", { class: "spacer" }));

  // Finished.
  const todo = todoOf(s, "scan").filter((i) => !i.fixed && (i.light === "red" || i.light === "yellow"));
  const reds = todo.filter((i) => i.light === "red").length;
  const light = lightOf(todo);
  const yellows = todo.length - reds;
  const words = s.error ? s.error : reds ? `${plural(reds, "thing needs", "things need")} you now${yellows ? `, and ${yellows} more ${yellows === 1 ? "is" : "are"} worth fixing` : ""}.` : todo.length ? `${plural(todo.length, "thing is", "things are")} worth fixing. Nothing urgent.` : "Nothing needs you. Your computer looks good.";
  return el("div", { class: "page" },
    head("Scan finished", words, todo.length ? "Start with the first one. Each fix has a button that opens the right page in Windows, and some Breakwater can make for you." : null),
    el("div", { class: `status ${light}` }, ring(light),
      el("div", { class: "words" }, el("div", { class: "t", text: todo[0] ? todo[0].title : "All clear" }), el("div", { class: "when", text: todo[0]?.sub || whenLine(s) })),
      el("div", { class: "heroacts" },
        todo[0] ? el("button", { class: "btn primary", text: "Show me the fix", onclick: () => openRow(todo[0]) }) : null,
        el("button", { class: `btn${todo[0] ? " small quiet" : ""}`, text: "Back to Home", onclick: () => { state.scan = null; go("home"); } }))),
    todo.length > 1 ? el("p", { class: "label", text: "Then these" }) : null,
    todo.length > 1 ? pane("scan-rest", todo.slice(1), rowOf) : el("div", { class: "spacer" }));
}

const VIEWS = { home, results, watching, recovery, settings, herdtest: herdTest, scan: scanPage };

async function draw() {
  try { S = await bw.status(); }
  catch (e) {
    console.error(`Breakwater's status didn't load: ${e?.message || e}`);
    document.getElementById("app").replaceChildren(el("div", { class: "page" }, head("Breakwater", "Breakwater couldn't load", "It wrote what went wrong to its log, in its folder under AppData. Closing and opening Breakwater again may help.")));
    return;
  }
  let view;
  try { view = state.detail ? el("div", { class: "page detail" }, detail(state.detail)) : VIEWS[state.page](S); }
  catch (e) {
    console.error(`the ${state.detail ? "detail" : state.page} page didn't draw: ${e?.stack || e}`);
    view = el("div", { class: "page" }, head("Breakwater", "This page couldn't load", "Breakwater wrote what went wrong to its log. You can open it from Settings."));
  }
  document.getElementById("app").replaceChildren(el("div", { class: "shell" }, sidebar(S), el("main", {}, view)));
}

bw.onChange(() => { if (!state.busy) draw(); });
// The tray's Scan button: the same scan, with the same questions first.
bw.onScan(async () => { if (!S) S = await bw.status(); startScan(); });
// The tray's "I think I've been hacked".
bw.onGo?.((page) => { if (VIEWS[page]) go(page); });
// A new window size means a new number of rows per page.
let sized = 0;
window.addEventListener("resize", () => { clearTimeout(sized); sized = setTimeout(draw, 163); });
draw();
setInterval(() => { if (!state.busy) draw(); }, 60_000);
