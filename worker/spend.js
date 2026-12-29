// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
//
// Daily spending caps on the owner's AI keys, one for Claude and one for Gemini, shared by
// everyone (administrators included). quota.js limits each caller; this limits the bill.
//
// Before a call the most it could cost is held; when the answer ends the hold is replaced by
// what it really cost. A call whose hold does not fit is refused, so calls running at the same
// time cannot pass the cap together. If a call's end is never reported, its hold counts as
// spent. The totals live in one RateLimiterDO per family, so every Worker instance shares them.
//
// Amounts are whole micro-dollars: tokens times dollars per million tokens. The provider's own
// bill is the truth; this is an estimate from the usage it reports. auth.js imports this file, so
// it must not import auth.js back.
import { CLAUDE_DAILY_USD } from "../public/js/core/builtin-claude.js";

// Dollars per million tokens (platform.claude.com pricing, checked 2026-12-28). Longer Haiku
// prompts cost more, but worker.js refuses input that long.
const CLAUDE_PRICE = {
  "claude-fable-5-2": { in: 8, write: 10, read: 0.2, out: 40 },
  "claude-opus-5-6": { in: 4, write: 5, read: 0.2, out: 20 },
  "claude-sonnet-5-6": { in: 2, write: 2.5, read: 0.1, out: 10 },
  "claude-haiku-5-5": { in: 0.1, write: 0.125, read: 0.01, out: 0.5 },
};
// Google's prices from 2027-01-01 (ai.google.dev pricing, checked 2026-12-28); until then the
// Flash models cost half. Thinking is billed as output. An unknown model gets the Flash price.
const GEMINI_FLASH = { in: 1.5, out: 7.5 };
const GEMINI_PRICE = {
  "gemini-flash-lite-latest": { in: 0.3, out: 2.5 },
  "gemini-3.1-flash-lite": { in: 0.25, out: 1.5 },
};
// $14 per 1,000 Google searches. The first 5,000 a month are free; counted anyway.
const GEMINI_SEARCH = 14000;

const n = (v) => (Number.isFinite(v) && v > 0 ? v : 0);
const priceOf = (table, model, dflt) => (Object.hasOwn(table, model) ? table[model] : dflt);

// Tokens in some text, on the high side: English is nearer four bytes a token than three.
export const textTokens = (s) => Math.ceil(new TextEncoder().encode(String(s || "")).length / 3);

// usage: the Messages API usage object
export function claudeCost(model, usage = {}) {
  const p = priceOf(CLAUDE_PRICE, model, CLAUDE_PRICE["claude-fable-5-2"]);
  return Math.ceil(n(usage.input_tokens) * p.in + n(usage.cache_creation_input_tokens) * p.write + n(usage.cache_read_input_tokens) * p.read + n(usage.output_tokens) * p.out);
}
// The most a call can cost: all input written to the cache, all output used.
export const claudeMax = (model, inTokens, outTokens) => claudeCost(model, { cache_creation_input_tokens: inTokens, output_tokens: outTokens });

// usage: Google's usageMetadata, plus `searches`. Cached input is counted at the full price.
export function geminiCost(model, usage = {}) {
  const p = priceOf(GEMINI_PRICE, model, GEMINI_FLASH);
  return Math.ceil((n(usage.promptTokenCount) + n(usage.toolUsePromptTokenCount)) * p.in + (n(usage.candidatesTokenCount) + n(usage.thoughtsTokenCount)) * p.out + n(usage.searches) * GEMINI_SEARCH);
}
// Any Gemini model may end up answering, so the hold uses the Flash price.
export const geminiMax = (inTokens, outTokens, search) => geminiCost("", { promptTokenCount: inTokens, candidatesTokenCount: outTokens, searches: search ? 1 : 0 });

// ---- the caps -------------------------------------------------------------------
const CAPS = { claude: ["CLAUDE_DAILY_USD", CLAUDE_DAILY_USD], gemini: ["GEMINI_DAILY_USD", 2] };
// A missing or unreadable setting means the default, never "no limit". 0 turns the family off.
export function dailyCap(env, family) {
  const [name, dflt] = CAPS[family];
  const raw = env && env[name] != null ? String(env[name]).trim() : "";
  return Math.round((/^\d+(\.\d+)?$/.test(raw) ? Number(raw) : dflt) * 1e6);
}

const DAY_MS = 86400000;
const HOLD_MS = 15 * 60000; // no answer takes this long
const WARN = 0.8;

// Runs inside the Durable Object. State per UTC day: { spent, held: { id: [amount, time] }, warned }.
//   hold    -> { ok, busy?, spent, warn }  busy: it fits once the calls in progress end
//   settle  -> { ok, spent, warn }         the real cost replaces the hold
//   unwarn  -> { ok }                      the warning email failed, so send it again later
// warn is true once a day, on the call that takes spending to 80% or is refused for the cap.
export async function spendOp(storage, { op, day, cap = 0, amount = 0, id = "", held = 0, now = Date.now() }) {
  const key = "sp:" + day;
  const s = (await storage.get(key)) || { spent: 0, held: {}, warned: false, isNew: true };
  const first = s.isNew; delete s.isNew;
  for (const [k, [a, t]] of Object.entries(s.held)) if (now - t > HOLD_MS) { s.spent += a; delete s.held[k]; }
  let out = { ok: true };
  if (op === "unwarn") s.warned = false;
  else if (op === "settle") {
    // A hold that already ran out was counted as spent: correct that instead.
    if (s.held[id]) delete s.held[id]; else s.spent -= held;
    s.spent = Math.max(0, s.spent + amount);
  } else {
    const busyWith = Object.values(s.held).reduce((x, [a]) => x + a, 0);
    if (s.spent + busyWith + amount > cap) out = { ok: false, busy: s.spent + amount <= cap };
    else s.held[id] = [amount, now];
  }
  if (op !== "unwarn" && cap > 0 && !s.warned && (s.spent >= cap * WARN || (!out.ok && !out.busy))) { s.warned = true; out.warn = true; }
  await storage.put(key, s);
  // Yesterday stays: an answer that began before midnight settles on its own day.
  if (first) for (const k of (await storage.list({ prefix: "sp:" })).keys()) if (k < "sp:" + new Date(Date.parse(day) - DAY_MS).toISOString().slice(0, 10)) await storage.delete(k);
  return { ...out, spent: s.spent };
}

// Without the binding (local runs, tests) the totals are kept in memory. With it, an
// unreachable counter refuses the call: spending must not continue uncounted.
const _mem = new Map();
const memStore = (family) => {
  if (!_mem.has(family)) _mem.set(family, new Map());
  const m = _mem.get(family);
  return { get: async (k) => m.get(k), put: async (k, v) => { m.set(k, v); }, delete: async (k) => m.delete(k), list: async () => new Map(m) };
};
export function _resetLocalSpend() { _mem.clear(); }

async function call(env, family, args) {
  if (!env.RATE) return spendOp(memStore(family), args);
  const res = await env.RATE.get(env.RATE.idFromName("spend:" + family)).fetch("https://rate/spend", { method: "POST", body: JSON.stringify(args) });
  if (!res.ok) throw new Error("spend counter " + res.status);
  return res.json();
}

const LABEL = { claude: "Claude", gemini: "Gemini" };
export function spendMessage(family, resetIn) {
  const h = Math.max(1, Math.round(resetIn / 3600));
  return LABEL[family] + " has reached today's shared limit for all Darknode users. It resets in about " + h + (h === 1 ? " hour" : " hours") + " (midnight UTC). Pick another model, or try again then.";
}

// Hold `max` for one call. -> { ok: true, settle(cost) } | { ok: false, status, error, code, retryAfter }
// onWarn({ family, spent, cap, day }) sends the owner's email; if it throws, a later call tries again.
export async function holdSpend(env, ctx, family, max, onWarn, now = Date.now()) {
  const day = new Date(now).toISOString().slice(0, 10), cap = dailyCap(env, family), id = crypto.randomUUID();
  const later = (p) => { if (ctx && ctx.waitUntil) ctx.waitUntil(p); };
  const warn = (r) => {
    if (!r.warn || !onWarn) return;
    later((async () => {
      try { await onWarn({ family, spent: r.spent, cap, day }); }
      catch (e) {
        console.error("spend: warning email failed: " + String((e && e.message) || e).slice(0, 160));
        await call(env, family, { op: "unwarn", day }).catch(() => {});
      }
    })());
  };
  let r;
  try { r = await call(env, family, { op: "hold", day, cap, amount: max, id }); }
  catch (e) {
    console.error("spend: " + family + " counter unreachable: " + String((e && e.message) || e).slice(0, 160));
    return { ok: false, status: 503, code: "budget", retryAfter: 60, error: "The AI service is temporarily unavailable. Try again in a moment." };
  }
  warn(r);
  if (!r.ok && r.busy) return { ok: false, status: 429, code: "busy", retryAfter: 30, error: "The AI service is busy right now. Try again in a moment." };
  if (!r.ok) {
    const resetIn = Math.max(1, Math.ceil((Date.parse(day) + DAY_MS - now) / 1000));
    return { ok: false, status: 429, code: "budget", retryAfter: resetIn, error: spendMessage(family, resetIn) };
  }
  // Keeps the Worker alive to record the cost when the reader leaves mid-answer.
  let finish; later(new Promise((ok) => { finish = ok; }));
  let settled = false;
  const settle = async (cost) => {
    if (settled) return;
    settled = true;
    const args = { op: "settle", day, cap, id, held: max, amount: Number.isFinite(cost) ? Math.max(0, Math.ceil(cost)) : max };
    try { warn(await call(env, family, args)); }
    catch (_) { console.error("spend: " + family + " cost not recorded; the hold counts as spent"); }
    finish();
  };
  return { ok: true, settle };
}
