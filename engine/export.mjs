// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// "Save a copy": the full list as one plain web page, for someone who wants it on file or to show a
// helper. Everything in it is also in the app. It's written only where the person chooses, and every
// piece of text is escaped, so nothing in it can run.

const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

function item(i) {
  const a = i.about;
  return `<li><b>${esc(i.title)}</b>${a ? `<p>${esc(a.what)}</p>` : ""}${i.fix ? `<p class="fix">${esc(i.fix)}</p>` : ""}${a?.facts?.length
    ? `<table>${a.facts.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join("")}</table>` : ""}</li>`;
}
const section = (title, items, fn = item) => (items.length ? `<h2>${esc(title)} <span>${items.length}</span></h2><ul>${items.map(fn).join("")}</ul>` : "");

/** s: the status the window shows. Returns a self-contained page. */
export function reportHtml(s, { appVersion = "", now = new Date() } = {}) {
  const rows = (s.defender?.rows || []).map((r) => `<tr><th>${esc(r.label)}</th><td>${r.on === true ? "On" : r.on === false ? "Off" : "Can't tell"}</td></tr>`).join("");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Breakwater: ${esc(now.toISOString().slice(0, 10))}</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<style>body{font:15px/1.55 system-ui,sans-serif;max-width:820px;margin:40px auto;padding:0 20px;color:#1b2329}h1{font-size:26px;margin:0}h2{font-size:17px;margin:28px 0 8px;border-bottom:1px solid #dde3e7;padding-bottom:6px}h2 span{color:#7b8790;font-weight:400}
ul{padding-left:18px}li{margin:0 0 14px}li p{margin:4px 0}.fix{color:#46535c}table{border-collapse:collapse;margin-top:6px;font-size:13px}th{text-align:left;color:#6b7780;font-weight:500;padding:2px 14px 2px 0;vertical-align:top}td{padding:2px 0}.meta{color:#6b7780;font-size:13px}</style></head><body>
<h1>Breakwater</h1><p class="meta">${esc(s.label)}. Saved ${esc(now.toLocaleString())}${s.finishedAt ? `, from the check on ${esc(new Date(s.finishedAt).toLocaleString())}` : ""}. Breakwater ${esc(appVersion)} by Hard Keel, hardkeel.com.</p>
${section("Fix now", s.report?.now || [])}${section("Worth doing", s.report?.soon || [])}${section("Good to know", s.report?.fyi || [])}
${(s.changes?.alerts || []).length ? section("Changes since the last check", s.changes.alerts) : ""}
${rows ? `<h2>Defender checkup</h2><table>${rows}</table>` : ""}
${section("Looking good", s.good || [], (t) => `<li>${esc(t)}</li>`)}${section("Couldn't check", s.skipped || [], (k) => `<li>${esc(k.target)}: ${esc(k.reason)}</li>`)}
</body></html>`;
}
