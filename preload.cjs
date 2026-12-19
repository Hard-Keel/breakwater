// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The only doors between Breakwater's windows and the rest of the app. The windows can't reach files or the network.
const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("breakwater", {
  status: () => ipcRenderer.invoke("status:get"),
  onChange: (fn) => ipcRenderer.on("status:changed", () => fn()),
  scan: (ask) => ipcRenderer.invoke("scan:run", { network: ask?.network === true ? true : ask?.network === false ? false : null }),
  scanInWindow: () => ipcRenderer.invoke("scan:window"),
  onScan: (fn) => ipcRenderer.on("scan:start", () => fn()),
  onGo: (fn) => ipcRenderer.on("page:go", (_e, page) => fn(String(page))),
  know: (key, known) => ipcRenderer.invoke("item:know", String(key), known !== false),
  set: (name, value) => ipcRenderer.invoke("settings:set", String(name), value === true),
  sharing: (patch) => ipcRenderer.invoke("sharing:set", { share: patch?.share === undefined ? undefined : patch.share === true, firstRunSeen: patch?.firstRunSeen === true }),
  openWindow: () => ipcRenderer.invoke("window:open"),
  popupSize: (h) => ipcRenderer.invoke("popup:size", Number(h)),
  site: (page) => ipcRenderer.invoke("site:open", String(page)),
  act: (id, key) => ipcRenderer.invoke("item:act", String(id), String(key)),
  exportReport: () => ipcRenderer.invoke("report:save"),
  journal: (name, patch) => ipcRenderer.invoke("journal:set", String(name), JSON.parse(JSON.stringify(patch || {}))),
  openLog: () => ipcRenderer.invoke("log:open"),
  move: () => ipcRenderer.invoke("update:move"),
  updateNow: () => ipcRenderer.invoke("update:now"),
  quit: () => ipcRenderer.invoke("app:quit"),
  herdCurrent: () => ipcRenderer.invoke("herd:current"),
  herdAnswer: (choice) => ipcRenderer.invoke("herd:answer", ["stop", "allow", "ok"].includes(choice) ? choice : "ok"),
  herdSize: (h) => ipcRenderer.invoke("herd:size", Number(h)),
  herdTest: (what, level) => ipcRenderer.invoke("herd:test", ["pick", "program", "address", "clear"].includes(what) ? what : "", String(level || "")),
});
