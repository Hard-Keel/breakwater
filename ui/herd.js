// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The herd pop-up: a question when a flagged program starts, or word that Breakwater stopped one.
// It shows at the moment of risk only, at most 3 questions a day, and once per program ever.
import { bw, el, light, mark } from "./common.js";

async function draw() {
  const p = await bw.herdCurrent();
  const box = document.getElementById("box");
  if (!p) { box.replaceChildren(); return; }
  const stop = p.level === "block";
  const head = stop ? (p.stopped === false ? `Breakwater couldn't stop ${p.name}` : `Breakwater stopped ${p.name}`) : p.server ? `Stop ${p.name}?` : `Stop ${p.name}?`;
  const answer = (choice) => () => bw.herdAnswer(choice);
  box.replaceChildren(...[
    el("div", { class: "brand" }, mark(18), el("span", { text: "BREAKWATER" }), p.test ? el("em", { class: "testtag", text: "Test list" }) : null),
    el("div", { class: "state" }, light(stop ? "red" : "yellow"), el("b", { text: head })),
    el("p", { class: "why", text: p.why }),
    stop && p.stopped === false ? el("p", { class: "why", text: "Close it yourself if you don't know what it is." }) : null,
    el("div", { class: "acts" },
      stop ? el("button", { class: "btn primary", text: "OK", onclick: answer("ok") }) : el("button", { class: "btn primary", text: "Stop it", onclick: answer("stop") }),
      stop ? el("button", { class: "btn", text: "Let me through", onclick: answer("allow") }) : el("button", { class: "btn", text: "Allow", onclick: answer("allow") })),
    el("p", { class: "fine", text: stop ? "Let me through lets it run from now on. Start it again yourself." : "Allow lets it run from now on, and Breakwater won't ask about it again." }),
  ].filter(Boolean));
  bw.herdSize(Math.ceil(box.getBoundingClientRect().height) + 2);
}

bw.onChange(draw);
draw();
