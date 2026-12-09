// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Small helpers both windows use. Everything shown is set as text, never as HTML.
export const bw = window.breakwater;

export function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (v === true) n.setAttribute(k, "");
    else if (v !== false && v != null) n.setAttribute(k, String(v));
  }
  for (const c of kids.flat(Infinity)) if (c != null && c !== false) n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return n;
}

const SVG = "http://www.w3.org/2000/svg";
export function svg(tag, attrs = {}, ...kids) {
  const n = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
  for (const c of kids) n.append(c);
  return n;
}

/** The Hard Keel mark: three turning rings around a dot, as on hardkeel.com and in Benthic. */
export function mark(size = 28) {
  const ring = (cls, d, cx, cy, r) => svg("g", { class: `orbit ${cls}` },
    svg("path", { d, fill: "none", stroke: "#5aa99d", "stroke-width": 2.6, "stroke-linecap": "round" }),
    svg("circle", { cx, cy, r, fill: "#5aa99d" }));
  return svg("svg", { viewBox: "0 0 64 64", width: size, height: size, "aria-hidden": "true", style: "overflow:visible" },
    ring("o1", "M 53.01 41.35 A 23 23 0 1 1 24.13 10.39", 53.01, 41.35, 2),
    ring("o2", "M 17.43 26.70 A 15.5 15.5 0 1 1 40.89 44.70", 17.43, 26.70, 1.8),
    ring("o3", "M 29.37 40.08 A 8.5 8.5 0 1 1 36.25 24.64", 29.37, 40.08, 1.6),
    svg("circle", { cx: 32, cy: 32, r: 2.4, fill: "#5aa99d" }));
}

/** The status ring: a full circle in the light's color with a check, or a mark that asks for a look. */
export function ring(color) {
  const glyph = color === "green"
    ? svg("path", { d: "M 34 51 L 44 61 L 63 40", fill: "none", stroke: "currentColor", "stroke-width": 5, "stroke-linecap": "round", "stroke-linejoin": "round" })
    : svg("g", {}, svg("line", { x1: 48, y1: 32, x2: 48, y2: 54, stroke: "currentColor", "stroke-width": 5.5, "stroke-linecap": "round" }),
        svg("circle", { cx: 48, cy: 65, r: 3.4, fill: "currentColor" }));
  return el("div", { class: "ring" }, svg("svg", { viewBox: "0 0 96 96" },
    svg("circle", { cx: 48, cy: 48, r: 44, fill: "none", stroke: "rgba(255,255,255,.08)", "stroke-width": 4 }),
    svg("circle", { cx: 48, cy: 48, r: 44, fill: "none", stroke: "currentColor", "stroke-width": 4 }),
    glyph));
}

export const light = (color) => el("span", { class: `light ${color}`, role: "img", "aria-label": { green: "Green", yellow: "Yellow", red: "Red" }[color] || color });

/** "a few minutes ago", "3 hours ago", "2 days ago". */
export function ago(iso) {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return "";
  const m = Math.max(0, Math.round((Date.now() - t) / 60000));
  if (m < 2) return "just now";
  if (m < 60) return `${m} minutes ago`;
  const h = Math.round(m / 60);
  if (h < 24) return h === 1 ? "an hour ago" : `${h} hours ago`;
  const d = Math.round(h / 24);
  return d === 1 ? "yesterday" : `${d} days ago`;
}

export function whenLine(s) {
  if (s.running) return "Scanning now…";
  if (s.error) return s.error;
  return s.finishedAt ? `Last scanned ${ago(s.finishedAt)}` : "Not scanned yet";
}
