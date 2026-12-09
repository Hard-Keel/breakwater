// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The short list that opens from the tray icon: the light, what needs looking at, and two buttons.
import { bw, el, light, mark, whenLine } from "./common.js";

async function draw() {
  const s = await bw.status();
  const box = document.getElementById("box");
  const list = [
    ...s.items.map((i) => el("li", {}, light(i.light), el("span", { text: i.title }))),
    ...(s.items.length ? [] : s.reasons.map((r) => el("li", {}, light("yellow"), el("span", { text: r })))),
  ];
  // replaceChildren would print an empty slot as the word "null", so empty slots are dropped first.
  box.replaceChildren(...[
    el("div", { class: "brand" }, mark(18), el("span", { text: "BREAKWATER" })),
    el("div", { class: "state" }, light(s.light), el("b", { text: s.label })),
    el("div", { class: "when", text: whenLine(s) }),
    list.length ? el("ul", {}, list) : null,
    s.more ? el("div", { class: "more", text: `and ${s.more} more` }) : null,
    el("div", { class: "acts" },
      el("button", { class: "btn primary", text: "Open Breakwater", onclick: () => bw.openWindow() }),
      el("button", { class: "btn", text: s.running ? "Scanning…" : "Scan", onclick: () => bw.scanInWindow() })),
  ].filter(Boolean));
  bw.popupSize(Math.ceil(box.getBoundingClientRect().height) + 2);
}

bw.onChange(draw);
draw();
