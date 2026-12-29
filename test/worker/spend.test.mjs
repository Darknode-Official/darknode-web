// Daily spending caps (worker/spend.js), the verified-email rule and IPv6 grouping. The route
// tests run the real Worker with a signed token and a real RateLimiterDO; only fetch is faked.
import { test, assert, group } from "../harness.mjs";
import { readFileSync } from "node:fs";
import worker from "../../worker/worker.js";
import { RateLimiterDO, ipBucket } from "../../worker/auth.js";
import { aiCaller, DAILY_MESSAGES } from "../../worker/quota.js";
import { spendOp, holdSpend, dailyCap, claudeCost, claudeMax, geminiCost, geminiMax, textTokens } from "../../worker/spend.js";
import { CLAUDE_DAILY_USD } from "../../public/js/core/builtin-claude.js";
import { buildSpendAlert } from "../../worker/spend-alert.js";

const DAY = "2027-01-10", NOON = Date.UTC(2027, 0, 10, 12);
function memStorage() {
  const m = new Map();
  return { m, get: async (k) => structuredClone(m.get(k)), put: async (k, v) => { m.set(k, structuredClone(v)); }, delete: async (k) => m.delete(k),
    list: async ({ prefix }) => new Map([...m].filter(([k]) => k.startsWith(prefix))) };
}
function rate() {
  const objs = new Map();
  return { objs, idFromName: (x) => x, get: (id) => { if (!objs.has(id)) { const st = memStorage(), o = new RateLimiterDO({ storage: st }); objs.set(id, { st, fetch: (u, i) => o.fetch(u instanceof Request ? u : new Request(u, i)) }); } return objs.get(id); } };
}
const totals = (r, family) => [...((r.objs.get("spend:" + family) || { st: memStorage() }).st.m.values())][0];

group("spend: prices and caps", () => {
  test("costs in micro-dollars, thinking and searches included", () => {
    assert.equal(claudeCost("claude-opus-5-6", { input_tokens: 1000, cache_creation_input_tokens: 1000, cache_read_input_tokens: 1000, output_tokens: 1000 }), 4000 + 5000 + 200 + 20000);
    assert.equal(claudeCost("claude-fable-5-2", { input_tokens: 1000, cache_creation_input_tokens: 1000, cache_read_input_tokens: 1000, output_tokens: 1000 }), 8000 + 10000 + 200 + 40000);
    assert.equal(geminiCost("gemini-3.6-flash", { promptTokenCount: 1000, candidatesTokenCount: 100, thoughtsTokenCount: 100, searches: 1 }), 1500 + 1500 + 14000);
    assert.equal(geminiCost("gemini-flash-lite-latest", { promptTokenCount: 1000, candidatesTokenCount: 1000 }), 2800);
  });
  test("an unknown model costs as much as the dearest one", () => {
    assert.equal(claudeCost("claude-new", { output_tokens: 10 }), claudeCost("claude-fable-5-2", { output_tokens: 10 }));
    assert.equal(geminiCost("constructor", { candidatesTokenCount: 10 }), 75);
  });
  test("what is held is never less than the same call can cost", () => {
    for (const m of ["claude-fable-5-2", "claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5"]) assert.ok(claudeMax(m, 900, 4096) >= claudeCost(m, { input_tokens: 900, output_tokens: 4096 }));
    assert.ok(geminiMax(900, 8192, true) >= geminiCost("gemini-3.8-flash", { promptTokenCount: 900, candidatesTokenCount: 8192, searches: 1 }));
    assert.equal(textTokens("abcdef"), 2);
  });
  test("a missing or unreadable setting is the default, never unlimited; 0 is off", () => {
    assert.equal(dailyCap({}, "claude"), CLAUDE_DAILY_USD * 1e6); assert.equal(dailyCap({}, "gemini"), 2e6);
    for (const bad of ["", " ", "abc", "-5", "Infinity", "1e9", "$5"]) assert.equal(dailyCap({ CLAUDE_DAILY_USD: bad }, "claude"), CLAUDE_DAILY_USD * 1e6, bad);
    assert.equal(dailyCap({ CLAUDE_DAILY_USD: "7.50" }, "claude"), 7.5e6); assert.equal(dailyCap({ GEMINI_DAILY_USD: 0 }, "gemini"), 0);
  });
  test("wrangler.toml sets $2 for Gemini, in production and staging, and leaves Claude to its one setting", () => {
    const t = readFileSync(new URL("../../worker/wrangler.toml", import.meta.url), "utf8");
    assert.ok(!/^\s*"?CLAUDE_DAILY_USD/m.test(t), "a second Claude setting would disagree with the website"); assert.equal(t.match(/^GEMINI_DAILY_USD = "2"$/gm).length, 2);
  });
});

group("spend: the counter", () => {
  const op = (st, o) => spendOp(st, { day: DAY, cap: 1000, now: NOON, ...o });
  test("calls in progress count, so they cannot pass the cap together", async () => {
    const st = memStorage();
    assert.equal((await op(st, { op: "hold", id: "a", amount: 600 })).ok, true);
    const b = await op(st, { op: "hold", id: "b", amount: 600 });
    assert.equal(b.ok, false); assert.equal(b.busy, true); assert.ok(!b.warn, "busy is not the limit");
    assert.equal((await op(st, { op: "settle", id: "a", held: 600, amount: 100 })).spent, 100);
    assert.equal((await op(st, { op: "hold", id: "b", amount: 600 })).ok, true);
  });
  test("one warning a day at 80%; a failed email is sent again", async () => {
    const st = memStorage(), spend = async (id, amount) => { const h = await op(st, { op: "hold", id, amount }), e = await op(st, { op: "settle", id, held: amount, amount }); return { warn: h.warn || e.warn }; };
    assert.ok(!(await spend("a", 799)).warn);
    assert.equal((await spend("b", 1)).warn, true);
    assert.ok(!(await spend("c", 10)).warn);
    await op(st, { op: "unwarn" });
    assert.equal((await spend("d", 10)).warn, true);
    assert.equal((await op(st, { op: "hold", id: "e", amount: 500 })).ok, false);
  });
  test("a refusal at the limit warns too, but not when the family is switched off", async () => {
    const st = memStorage();
    await op(st, { op: "hold", id: "a", amount: 700 }); await op(st, { op: "settle", id: "a", held: 700, amount: 700 });
    const r = await op(st, { op: "hold", id: "b", amount: 400 });
    assert.equal(r.ok, false); assert.equal(r.busy, false); assert.equal(r.warn, true);
    assert.ok(!(await spendOp(memStorage(), { op: "hold", day: DAY, cap: 0, amount: 1, id: "x", now: NOON })).warn);
  });
  test("a call that never reports back counts as spent; a late report corrects it", async () => {
    const st = memStorage();
    await op(st, { op: "hold", id: "a", amount: 500 });
    assert.equal((await op(st, { op: "hold", id: "b", amount: 100, now: NOON + 16 * 60000 })).spent, 500);
    assert.equal((await op(st, { op: "settle", id: "a", held: 500, amount: 50, now: NOON + 17 * 60000 })).spent, 50);
  });
  test("a new day starts at zero, keeps yesterday and drops older days", async () => {
    const st = memStorage();
    for (const day of ["2027-01-08", "2027-01-09", DAY]) await op(st, { op: "hold", id: "a", amount: 900, day });
    assert.deepEqual([...st.m.keys()], ["sp:2027-01-09", "sp:" + DAY]);
  });
});

group("spend: holdSpend", () => {
  test("an unreachable counter refuses the call", async () => {
    const real = console.error; console.error = () => {};
    try {
      const h = await holdSpend({ RATE: { idFromName: (x) => x, get: () => ({ fetch: async () => { throw new Error("down"); } }) } }, null, "claude", 1);
      assert.equal(h.ok, false); assert.equal(h.status, 503);
    } finally { console.error = real; }
  });
  test("the message names the provider and when it resets; the email is retried after a failure", async () => {
    const env = { RATE: rate(), CLAUDE_DAILY_USD: "1" }, waits = [], ctx = { waitUntil: (p) => waits.push(p) }, sent = [];
    const real = console.error; console.error = () => {};
    try {
      let fail = true;
      const warn = async (i) => { sent.push(i); if (fail) throw new Error("mail down"); };
      const a = await holdSpend(env, ctx, "claude", 900000, warn, NOON); await a.settle(900000); await a.settle(5);
      await Promise.all(waits); fail = false;
      const b = await holdSpend(env, ctx, "claude", 200000, warn, NOON);
      await Promise.all(waits);
      assert.equal(sent.length, 2); assert.equal(sent[1].spent, 900000, "settling twice counts once"); assert.equal(sent[1].cap, 1e6);
      assert.equal(b.status, 429); assert.equal(b.code, "budget"); assert.equal(b.retryAfter, 12 * 3600);
      assert.ok(/^Claude has reached.*12 hours.*midnight UTC/.test(b.error));
      await holdSpend(env, ctx, "claude", 200000, warn, NOON); await Promise.all(waits);
      assert.equal(sent.length, 2);
    } finally { console.error = real; }
  });
  test("the owner's email says how much, of what, and which setting to change", () => {
    const m = buildSpendAlert({ family: "gemini", spent: 1.61e6, cap: 2e6, day: DAY });
    assert.equal(m.subject, "Gemini spending is at 80% of today's limit");
    assert.ok(m.text.includes("$1.61 of the $2.00") && m.text.includes("GEMINI_DAILY_USD") && m.html.includes("GEMINI_DAILY_USD"));
  });
});

group("AI callers: verified email and IPv6", () => {
  test("only a verified email gets the signed-in allowance", () => {
    const u = (claims) => ({ kind: "user", uid: "u", claims });
    assert.equal(aiCaller(u({ email_verified: true })).kind, "user");
    for (const c of [{}, { email_verified: false }, { email_verified: "true" }, null, { admin: true }]) assert.deepEqual(aiCaller(u(c)), { kind: "anonymous", unverified: true });
    assert.deepEqual(aiCaller({ kind: "key" }), { kind: "anonymous" }); assert.deepEqual(aiCaller(undefined), { kind: "anonymous" });
  });
  test("IPv6 callers are counted by /64, IPv4 by address", () => {
    assert.equal(ipBucket("203.0.113.7"), "203.0.113.7"); assert.equal(ipBucket("::ffff:203.0.113.7"), "203.0.113.7");
    assert.equal(ipBucket("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::/64");
    assert.equal(ipBucket("2001:0DB8:0001:0002::9"), "2001:db8:1:2::/64");
    assert.equal(ipBucket("2001:db8::1"), "2001:db8:0:0::/64"); assert.ok(ipBucket("2001:db8:1:3::9") !== ipBucket("2001:db8:1:2::9"));
    assert.equal(ipBucket("::1"), "0:0:0:0::/64"); assert.equal(ipBucket(null), "unknown");
  });
});

group("AI routes: caps and verified email, end to end", () => {
  const P = "proj-s", b64u = (x) => Buffer.from(x).toString("base64url");
  let kp, jwk, ipN = 0;
  // The signing-key cache is shared by every test file, and one of them leaves it a year ahead.
  const clock = Date.now() + 3 * 365 * 86400000;
  async function token(claims) {
    kp ||= await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
    jwk ||= { ...(await crypto.subtle.exportKey("jwk", kp.publicKey)), kid: "spend" };
    const s = Math.floor(clock / 1000);
    const d = b64u(JSON.stringify({ alg: "RS256", kid: "spend" })) + "." + b64u(JSON.stringify({ aud: P, iss: "https://securetoken.google.com/" + P, sub: "u1", iat: s - 10, exp: s + 3000, auth_time: s - 100, email: "test@darknode.ai", ...claims }));
    return d + "." + b64u(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", kp.privateKey, new TextEncoder().encode(d)));
  }
  const events = (...xs) => xs.map((x) => "data: " + JSON.stringify(x) + "\n\n").join("");
  const CLAUDE = events({ type: "message_start", message: { usage: { input_tokens: 5, cache_creation_input_tokens: 1000, output_tokens: 1 } } }, { type: "content_block_delta", delta: { type: "text_delta", text: "hello" } }, { type: "message_delta", delta: { stop_reason: "end_turn" }, usage: { output_tokens: 200 } });
  const GEMINI = events({ candidates: [{ content: { parts: [{ text: '{"answer":"hi"}' }] }, finishReason: "STOP" }], usageMetadata: { promptTokenCount: 100, candidatesTokenCount: 10 } });
  async function ask(env, { path = "/api/chat", body, claims, ip, ai } = {}) {
    const auth = claims ? { Authorization: "Bearer " + await token(claims) } : {}, sent = [], waits = [];
    const rf = globalThis.fetch, rn = Date.now, rw = console.warn; console.warn = () => {};
    Date.now = () => clock;
    globalThis.fetch = async (u, init) => {
      const url = String(u);
      if (url.includes("/jwk/")) return new Response(JSON.stringify({ keys: [jwk] }));
      if (url.includes("firestore.googleapis.com")) return new Response("{}", { status: 404 });
      sent.push({ url, body: JSON.parse(init.body) });
      return ai ? ai(url) : new Response(url.includes("anthropic") ? CLAUDE : GEMINI);
    };
    try {
      const r = await worker.fetch(new Request("https://w.test" + path, { method: "POST", body: JSON.stringify(body), headers: { "cf-connecting-ip": ip || "198.51.100." + (++ipN), ...auth } }), { FIREBASE_PROJECT_ID: P, CLAUDE_DAILY_USD: "3", ANTHROPIC_KEY: "k", GEMINI_KEY: "g", ...env }, { waitUntil: (p) => waits.push(p) });
      const text = body.leave ? (await r.body.getReader().cancel(), "") : await r.text();
      await Promise.all(waits);
      let j = null; try { j = JSON.parse(text); } catch (_) {}
      return { status: r.status, text, j, sent, retry: r.headers.get("Retry-After") };
    } finally { globalThis.fetch = rf; Date.now = rn; console.warn = rw; }
  }
  const claude = { provider: "anthropic", model: "claude-haiku-5-5", messages: [{ role: "user", content: "hi" }] };
  const gemini = { provider: "gemini", model: "gemini-3.6-flash", messages: [{ role: "user", content: "hi" }] };
  const used = (R, id) => { const o = R.objs.get(id); return o ? [...o.st.m.values()][0] | 0 : 0; };

  test("Claude answers a verified user and the real cost is recorded", async () => {
    const RATE = rate(), r = await ask({ RATE }, { body: claude, claims: { email_verified: true } });
    assert.equal(r.status, 200); assert.ok(r.text.includes("hello") && r.text.includes("[DONE]"));
    assert.deepEqual(totals(RATE, "claude"), { spent: Math.ceil(5 * 0.1 + 1000 * 0.125 + 200 * 0.5), held: {}, warned: false });
  });
  test("an unverified email is refused Claude and Pro models, and nothing is sent or counted", async () => {
    for (const body of [claude, { ...gemini, model: "gemini-3.8-flash" }]) {
      const RATE = rate(), r = await ask({ RATE }, { body, claims: { email_verified: false, plan: "pro" } });
      assert.equal(r.status, 403); assert.equal(r.j.code, "verify_email"); assert.ok(/^Verify your email/.test(r.j.error));
      assert.equal(r.sent.length, 0); assert.equal(RATE.objs.size, 0);
    }
  });
  test("an unverified account shares its IP address's visitor allowance", async () => {
    const RATE = rate(), ip = "2001:db8:7:7::1";
    for (let i = 0; i < DAILY_MESSAGES.anonymous; i++) await ask({ RATE }, { body: gemini, ip: "2001:db8:7:7::" + (i + 1), ...(i % 2 ? {} : { claims: { sub: "u" + i } }) });
    const r = await ask({ RATE }, { body: gemini, ip, claims: { sub: "fresh" } });
    assert.equal(r.status, 429); assert.equal(r.j.code, "quota"); assert.ok(r.j.error.includes("Verify your email for more"));
    assert.ok((await ask({ RATE }, { body: gemini, ip })).j.error.includes("Sign in for more"));
    assert.equal((await ask({ RATE }, { body: gemini, ip, claims: { email_verified: true } })).status, 200);
  });
  test("Gemini chat, Darknode's fallback and Smart mode all count", async () => {
    const RATE = rate();
    assert.equal((await ask({ RATE }, { body: gemini })).status, 200);
    assert.equal(totals(RATE, "gemini").spent, 225);
    assert.equal((await ask({ RATE }, { body: { ...gemini, provider: "darknode", model: "darknode" } })).status, 200);
    assert.equal(totals(RATE, "gemini").spent, 450);
    const s = await ask({ RATE }, { path: "/api/smart", body: { input: "hi" } });
    assert.equal(s.j.answer, "hi"); assert.deepEqual(totals(RATE, "gemini"), { spent: 675, held: {}, warned: false });
    assert.equal(s.sent[0].body.generationConfig.maxOutputTokens, 8192);
  });
  test("at the cap every route stops before calling the provider, and the message is given back", async () => {
    const env = { CLAUDE_DAILY_USD: "0.000001", GEMINI_DAILY_USD: "0" };
    for (const [o, name] of [[{ body: claude }, "Claude"], [{ body: gemini }, "Gemini"], [{ body: { ...gemini, provider: "darknode" } }, "Gemini"], [{ path: "/api/smart", body: { input: "hi" } }, "Gemini"]]) {
      const RATE = rate(), r = await ask({ ...env, RATE }, { ...o, claims: { email_verified: true, admin: false } });
      assert.equal(r.status, 429, name); assert.equal(r.j.code, "budget"); assert.ok(r.j.error.startsWith(name + " has reached")); assert.ok(+r.retry > 0);
      assert.equal(r.sent.length, 0);
      assert.equal(used(RATE, "quota:messages:u:u1"), 0); assert.equal(used(RATE, "quota:claude:u:u1"), 0);
    }
  });
  test("administrators are inside the cap too", async () => {
    assert.equal((await ask({ RATE: rate(), CLAUDE_DAILY_USD: "0.000001" }, { body: claude, claims: { email_verified: true, admin: true } })).j.code, "budget");
  });
  test("a failed call costs nothing; leaving mid-answer is charged, not left on hold", async () => {
    const RATE = rate(), claims = { email_verified: true };
    await ask({ RATE }, { body: claude, claims, ai: () => new Response("{}", { status: 529 }) });
    await ask({ RATE }, { body: gemini, claims, ai: () => new Response("{}", { status: 400 }) });
    assert.equal(totals(RATE, "claude").spent, 0); assert.deepEqual(totals(RATE, "gemini"), { spent: 0, held: {}, warned: false });
    await ask({ RATE }, { body: { ...claude, leave: true }, claims });
    const t = totals(RATE, "claude");
    assert.deepEqual(t.held, {}); assert.ok(t.spent > 0);
  });
  test("a stream that breaks still ends the hold", async () => {
    const RATE = rate();
    const broken = () => { let k = 0; return new Response(new ReadableStream({ pull(c) { if (k++) c.error(new Error("cut")); else c.enqueue(new TextEncoder().encode(CLAUDE.slice(0, 200))); } })); };
    await ask({ RATE }, { body: claude, claims: { email_verified: true }, ai: broken }).catch(() => {});
    await new Promise((ok) => setTimeout(ok, 20));
    assert.deepEqual(totals(RATE, "claude").held, {}); assert.ok(totals(RATE, "claude").spent > 0);
  });
});
