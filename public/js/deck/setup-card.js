// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
//
// The Deck home's company setup card. Before setup it asks three things (company name, main
// domain, what the company uses); after, it shows "Your setup": the checklist from
// deck/setup-plan.js with each step's plan and done state. The Deck owns storage, plans and
// navigation and passes them in `ctx`; this module only draws and reports clicks.
//
// The domain field ships empty: the sign-up email's company domain (never a free-mail
// provider or a Test Mode identity) and the last domain checked here are offered as
// one-click chips, the way the first-run check does.

import { STACK, setupSteps, cleanSetup } from "/js/deck/setup-plan.js?v=1";
import { normalizeDomain, workDomainFromEmail } from "/js/check/domain-check.js?v=1";

const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const isTestIdentity = (u) => !!(u && (u.isAnonymous || u.email === "test@darknode.ai" || /^(test|app-guest)-/.test(u.uid || "")));
const SHOW = 5; // open steps shown before "Show all"

// Survives home re-renders for this page load.
const S = { editing: false, all: false, saving: false, error: "" };

/**
 * mountSetup(slot, ctx)
 * ctx = {
 *   user, company, setup (saved answers or null), checked (a domain already checked here, or ""),
 *   icCheck (svg string),
 *   step(st) -> { done, locked, plan },        // plan: "Pro" / "Team" for a step above the current plan
 *   onSave({ company, domain, stack }) -> Promise, onSkip(), onDismiss(),
 *   onAct(st), onToggle(id)
 * }
 */
export function mountSetup(slot, ctx) {
  if (!slot) return;
  const setup = cleanSetup(ctx.setup);
  if (!setup || S.editing) drawForm(slot, ctx, setup);
  else drawList(slot, ctx, setup);
}

/** Open the answers form on the next draw (Settings > Workspace > Company setup). */
export function startEdit() { S.editing = true; S.error = ""; }

function drawForm(slot, ctx, setup) {
  const company = (setup && setup.company) || ctx.company || "";
  const domain = (setup && setup.domain) || "";
  const stack = new Set((setup && setup.stack) || []);
  const editing = S.editing && !!setup; // nothing saved yet: it is still the first setup
  const chips = [];
  const fromMail = isTestIdentity(ctx.user) ? "" : workDomainFromEmail(ctx.user && ctx.user.email);
  if (fromMail) chips.push(["From your email", fromMail]);
  if (ctx.checked && ctx.checked !== fromMail) chips.push(["Checked here", ctx.checked]);
  slot.innerHTML = `<div class="dk-onbd dk-setup" role="region" aria-label="Company setup">
    <div class="dk-onbd-h"><b>${editing ? "Edit your setup" : "Set up your company"}</b><button type="button" class="dx dk-su-x" data-su="${editing ? "cancel" : "skip"}">${editing ? "Cancel" : "Skip for now"}</button></div>
    <p class="dk-su-lede">Your answers decide which checks come first. Nothing is connected or uploaded.</p>
    <form class="dk-su-form" novalidate>
      <div class="dk-su-row">
        <label class="dk-su-f"><span>Company name</span><input name="company" type="text" maxlength="48" placeholder="Company name" value="${esc(company)}" autocomplete="organization" spellcheck="false"></label>
        <label class="dk-su-f"><span>Main domain</span><input name="domain" type="text" maxlength="253" placeholder="example.com" value="${esc(domain)}" autocomplete="off" autocapitalize="off" spellcheck="false"></label>
      </div>
      ${chips.length ? `<div class="dk-fr-chips">${chips.map(([why, d]) => `<span>${esc(why)}:</span><button type="button" class="dk-fr-chip" data-su-dom="${esc(d)}">Use ${esc(d)}</button>`).join("")}</div>` : ""}
      <fieldset class="dk-su-stack"><legend>What does the company use? Pick any, or none.</legend>
        ${STACK.map((s) => `<label class="dk-su-chip"><input type="checkbox" value="${s.id}"${stack.has(s.id) ? " checked" : ""}><span>${esc(s.label)}</span></label>`).join("")}
      </fieldset>
      <p class="dk-su-msg" role="alert"${S.error ? "" : " hidden"}>${esc(S.error)}</p>
      <div class="dk-su-btns"><button type="submit" class="dk-tibtn on"${S.saving ? " disabled" : ""}>${S.saving ? "Saving…" : setup && setup.domain ? "Save" : "Save and check the domain"}</button></div>
    </form>
  </div>`;
  const form = slot.querySelector("form");
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (S.saving) return;
    const raw = form.elements.domain.value.trim();
    const d = raw ? normalizeDomain(raw) : "";
    const name = form.elements.company.value.trim();
    if (raw && !d) return fail(slot, "That is not a domain name. Enter one like example.com.");
    if (!d && !name) return fail(slot, "Enter your company name or main domain.");
    const picked = [...form.querySelectorAll(".dk-su-stack input:checked")].map((i) => i.value);
    S.saving = true; S.error = "";
    try { await ctx.onSave({ company: name, domain: d, stack: picked }); S.editing = false; }
    catch (err) { S.error = (err && err.message) || "Could not save. Try again."; }
    S.saving = false;
    if (slot.isConnected) mountSetup(slot, Object.assign({}, ctx, { setup: Object.assign({}, setup || {}, { company: name, domain: d, stack: picked }) }));
  });
  slot.querySelectorAll("[data-su-dom]").forEach((b) => b.addEventListener("click", () => { form.elements.domain.value = b.dataset.suDom; form.elements.domain.focus(); }));
  const x = slot.querySelector("[data-su]");
  x.addEventListener("click", () => {
    if (x.dataset.su === "cancel") { S.editing = false; S.error = ""; mountSetup(slot, ctx); }
    else ctx.onSkip();
  });
}

function fail(slot, msg) {
  const m = slot.querySelector(".dk-su-msg");
  S.error = msg;
  if (m) { m.textContent = msg; m.hidden = false; }
}

function drawList(slot, ctx, setup) {
  // Steps the plan covers come first and make up the progress count. Steps above the plan
  // follow under their own label, named with the plan that includes them (an owner decision,
  // 2026-12-20: the checklist answers what the user said they use, so it says what covers it).
  const all = setupSteps(setup).map((st) => Object.assign({}, st, ctx.step(st)));
  const steps = all.filter((st) => !st.locked), paid = all.filter((st) => st.locked);
  const open = steps.filter((st) => !st.done), done = steps.filter((st) => st.done);
  if (!open.length && !paid.length) { slot.innerHTML = ""; return; } // all done: the card goes away
  const pending = open.concat(paid);
  const shown = S.all || pending.length <= SHOW + 1 ? pending : pending.slice(0, SHOW);
  const rest = pending.length - shown.length;
  const row = (st) => {
    if (st.locked) return `<div class="dk-onbd-step dk-su-step dk-su-paid"><span class="ck" aria-hidden="true"></span><span class="m"><span class="t">${esc(st.label)}</span><span class="d">${esc(st.why)}</span></span><span class="dk-su-plan" title="Included in ${esc(st.plan)}">${esc(st.plan)}</span><button type="button" class="go" data-su-go="${st.id}" aria-label="See plans: ${esc(st.label)} is included in ${esc(st.plan)}">See plans →</button></div>`;
    const tick = st.auto
      ? `<span class="ck" title="${st.done ? "Done" : "Ticks itself when done"}">${ctx.icCheck}</span>`
      : `<button type="button" class="ck" data-su-tick="${st.id}" aria-pressed="${st.done}" aria-label="${st.done ? "Mark not done" : "Mark done"}: ${esc(st.label)}">${ctx.icCheck}</button>`;
    const go = st.done ? "" : `<button type="button" class="go" data-su-go="${st.id}">${esc(st.go || "Open")} →</button>`;
    return `<div class="dk-onbd-step dk-su-step${st.done ? " done" : ""}">${tick}<span class="m"><span class="t">${esc(st.label)}</span><span class="d">${esc(st.why)}</span></span>${go}</div>`;
  };
  const title = setup.company ? `Your setup: ${esc(setup.company)}` : "Your setup";
  slot.innerHTML = `<div class="dk-onbd dk-setup" role="region" aria-label="Your setup">
    <div class="dk-onbd-h"><b>${title}</b><span class="pg">${done.length} of ${steps.length} done</span><button type="button" class="dx" data-su="edit">Edit answers</button><button type="button" class="dx" data-su="dismiss">Dismiss</button></div>
    <div class="dk-onbd-steps">${shown.map((st, i) => (st.locked && (i === 0 || !shown[i - 1].locked) ? `<div class="dk-su-sub">Included in a paid plan</div>` : "") + row(st)).join("")}${rest > 0 ? `<button type="button" class="dk-su-more" data-su="all">Show ${rest} more</button>` : ""}${done.map(row).join("")}</div>
  </div>`;
  slot.querySelectorAll("[data-su-go]").forEach((b) => b.addEventListener("click", () => { const st = all.find((x) => x.id === b.dataset.suGo); if (st) ctx.onAct(st); }));
  slot.querySelectorAll("[data-su-tick]").forEach((b) => b.addEventListener("click", () => ctx.onToggle(b.dataset.suTick)));
  slot.querySelectorAll("[data-su]").forEach((b) => b.addEventListener("click", () => {
    const a = b.dataset.su;
    if (a === "edit") { S.editing = true; S.error = ""; mountSetup(slot, ctx); }
    else if (a === "all") { S.all = true; mountSetup(slot, ctx); }
    else if (a === "dismiss") ctx.onDismiss();
  }));
}
