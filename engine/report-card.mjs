// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The report card: one grade for how things stand overall, split into three parts a person can
// improve one at a time. The traffic light says whether you're safe right now; this says how you're doing.
// Worked out on this computer. Grades and their history are never shared.
import { homeScore, tierOf } from "./score.mjs";

// How much each part counts toward the overall grade. A part that wasn't checked drops out.
export const PART_WEIGHT = { pc: 0.5, network: 0.25, habits: 0.25 };
// What each everyday habit costs the habits grade.
export const HABIT_COST = { passwords: 16, warnings: 12, updates: 12, lock: 9, admin: 9, extensions: 5 };
// What the checkup answers cost it. Only answers the person gave count; "Not sure" counts half.
const ANSWER_COST = {
  passwords: { "I reuse a few": 22, "On paper": 6, "Saved in my browser": 0 },
  email: { No: 14, "Not sure": 7 },
  backups: { No: 8, "Not sure": 4 },
  phone: { No: 4, "Not sure": 2 },
};
const ANSWER_FIX = {
  passwords: "Move your passwords into a password manager, starting with your email",
  email: "Turn on two-step sign-in for your email",
  backups: "Keep a copy of your important files somewhere else",
  phone: "Add a PIN to your phone account",
};
export const HISTORY_KEEP = 97; // checks kept for the grade-over-time line
const COST = { exposed: { critical: 25, high: 15, medium: 8, low: 4 }, hardening: { critical: 9, high: 6, medium: 4, low: 2 } };

export const gradeOf = (score) => (score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 60 ? "D" : "F");
const isNetwork = (f) => f.area === "network" || /^net-/.test(f.ruleId || "");
const costOf = (f) => COST[tierOf(f)]?.[f.severity] ?? COST[tierOf(f)]?.medium ?? 0;

/** What takes points off a part, biggest first. The first is the fix that raises it most. */
const costs = (findings) => findings.filter((x) => costOf(x) > 0)
  .sort((a, b) => costOf(b) - costOf(a) || String(a.title).localeCompare(String(b.title)))
  .map((f) => ({ kind: "finding", ruleId: f.ruleId, target: f.target, title: f.title, gain: costOf(f) }));

function findingPart(findings) {
  const s = homeScore(findings);
  const items = costs(findings);
  return { checked: true, score: s.score, grade: s.grade, cap: s.cap, counts: s.counts, items, fix: items[0] || null };
}

/** The habits part, from the habit tips Breakwater worked out and the checkup answers the person gave. */
export function habitsPart(tips, answers = {}, { known = true } = {}) {
  const costs = [];
  for (const t of tips || []) if (HABIT_COST[t.id]) costs.push({ kind: "tip", id: t.id, title: t.title, gain: HABIT_COST[t.id] });
  for (const [id, by] of Object.entries(ANSWER_COST)) {
    const c = by[answers[id]];
    if (c) costs.push({ kind: "answer", id, title: ANSWER_FIX[id], gain: c });
  }
  const answered = Object.keys(ANSWER_COST).some((id) => answers[id]);
  if (!known && !answered) return { checked: false };
  // The same password problem seen twice (in the browser and in the checkup) counts once.
  const seen = new Set();
  const uniq = costs.filter((c) => { const k = c.id; if (seen.has(k)) return false; seen.add(k); return true; });
  const score = Math.max(0, 100 - uniq.reduce((n, c) => n + c.gain, 0));
  const items = [...uniq].sort((a, b) => b.gain - a.gain);
  return { checked: true, score, grade: gradeOf(score), cap: null, items, fix: items[0] || null, open: uniq.length, answered };
}

/**
 * { overall: { score, grade, cap }, parts: { pc, network, habits } }.
 * network is { checked: false } when the home network check is off or hasn't run, and then leaves
 * the overall alone rather than counting against it. A serious fix-now problem anywhere holds the
 * overall grade at C, as it does in Benthic.
 */
export function reportCard({ findings = [], networkOn = false, networkRead = false, tips = [], answers = {}, habitsKnown = true } = {}) {
  const parts = {
    pc: findingPart(findings.filter((f) => !isNetwork(f))),
    network: networkOn && networkRead ? findingPart(findings.filter(isNetwork)) : { checked: false },
    habits: habitsPart(tips, answers, { known: habitsKnown }),
  };
  let w = 0, sum = 0;
  for (const [k, p] of Object.entries(parts)) if (p.checked) { w += PART_WEIGHT[k]; sum += PART_WEIGHT[k] * p.score; }
  const score = w ? Math.round(sum / w) : 0;
  let grade = gradeOf(score), cap = null;
  if ((parts.pc.cap || parts.network.cap) && (grade === "A" || grade === "B")) { grade = "C"; cap = "C"; }
  return { overall: { score, grade, cap }, parts };
}

/** Adds this check's grades to the history: one entry per day (the latest wins), the newest last. */
export function addToHistory(history, card, at) {
  const day = String(at).slice(0, 10);
  const entry = { at, score: card.overall.score, grade: card.overall.grade,
    parts: Object.fromEntries(Object.entries(card.parts).map(([k, p]) => [k, p.checked ? p.score : null])) };
  return [...(history || []).filter((h) => String(h.at).slice(0, 10) !== day), entry]
    .sort((a, b) => String(a.at).localeCompare(String(b.at))).slice(-HISTORY_KEEP);
}
