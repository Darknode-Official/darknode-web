// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
// Owner page (Deck scene "owner", owner only): are people coming back? Retention first (the
// numbers come from deck/owner-stats.js), then the people themselves, then what is waiting
// for an answer (upgrade and deletion requests, feedback, client errors), then the site-wide
// controls (announcement banner, ban list). Replaces the old console Admin page.
//
// Reads users/, usage/, upgradeRequests/, feedback/, errors/ and the settings docs directly
// (the rules let only the owner read them) and the Auth-only accounts and deletion requests
// through the Worker's owner-only /api/admin routes.
import { db } from "/js/firebase.js?v=20261021a";
import {
  collection, getDocs, doc, getDoc, setDoc, deleteDoc, addDoc, updateDoc, query, orderBy, serverTimestamp,
} from "https://www.gstatic.com/firebasejs/12.17.0/firebase-firestore.js";
import { retention, peopleRows, tsMs, isOwnerRow, ago, FILTERS, winbackStats } from "./owner-stats.js?v=1";

const S = { el: null, ctx: null, seq: 0, users: [], usage: new Map(), banned: [], filter: "all", q: "", open: "", inbox: null, ann: null, wb: null };
const E = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const toast = (m, t) => { try { S.ctx && S.ctx.toast ? S.ctx.toast(m, t) : window.showToast && window.showToast(m, t); } catch (_) {} };
const confirmIt = (title, body, o) => (window.dnConfirm ? window.dnConfirm(title, body, o) : Promise.resolve(false));
const api = async (path, o) => (await import("/js/core/api.js")).api(path, o);
const pct = (n, d) => (d ? Math.round((n / d) * 100) : 0);
const when = (ms) => (ms ? new Date(ms).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "-");
const PLAN = { free: "Free", pro: "Pro", team: "Team", enterprise: "Enterprise" };
const PRESETS = {
  maint: ["Maintenance", "Scheduled maintenance is underway. Some features may be briefly unavailable."],
  release: ["New release", "A new release is live. Update the desktop app and Nexus from Downloads to get the latest fixes."],
  security: ["Security notice", "Security notice: review your recent sign-ins and rotate any credentials you have stored."],
};

function injectStyle() {
  if (document.getElementById("own-css")) return;
  const st = document.createElement("style"); st.id = "own-css";
  st.textContent = `
.own-sub{color:#5a6680;font-size:12.5px;margin:-2px 0 0;line-height:1.5}
#ownKpis .own-kpis{grid-template-columns:repeat(5,minmax(0,1fr));margin:0 0 14px}
.own-kpi em{font-style:normal;font-size:.8rem;font-weight:600;opacity:.7;margin-left:6px}
.own-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:14px;margin:0 0 14px;align-items:start}
.own-panel{border:1px solid rgba(23,33,56,.12);border-radius:10px;background:#fff;padding:14px 16px;min-width:0}
.own-panel h2{margin:0 0 4px;font-size:14px;font-weight:650;color:#141c2e;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.own-panel h2 .n{font-size:11px;font-weight:700;border-radius:20px;padding:1px 8px;background:rgba(23,33,56,.07);color:#45506a}
.own-panel h2 .n.hot{background:rgba(198,40,40,.1);color:#c62828}
.own-note{font-size:12px;color:#5a6680;margin:0 0 10px;line-height:1.5}
.own-fun{display:grid;grid-template-columns:150px minmax(0,1fr) 72px;gap:6px 10px;align-items:center;font-size:12.5px;color:#2a3450}
.own-bar{height:10px;border-radius:5px;background:rgba(23,33,56,.06);overflow:hidden}
.own-bar i{display:block;height:100%;background:var(--dk-acc,#2552c6);border-radius:5px}
.own-fun .v{text-align:right;font-variant-numeric:tabular-nums;color:#141c2e;font-weight:600}
.own-fun .v small{color:#5a6680;font-weight:500}
.own-tbl{width:100%;border-collapse:collapse;font-size:12.5px;font-variant-numeric:tabular-nums}
.own-tbl th{text-align:left;font-weight:600;color:#5a6680;padding:5px 6px;border-bottom:1px solid rgba(23,33,56,.1)}
.own-tbl td{padding:6px;border-bottom:1px solid rgba(23,33,56,.06);color:#141c2e}
.own-tbl tr.z td{color:#9aa3b5}
.own-tbl td+td,.own-tbl th+th{text-align:right}
.own-bar2{display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin:0 0 10px}
.own-chip{appearance:none;border:1px solid rgba(23,33,56,.16);background:#fff;border-radius:20px;font:inherit;font-size:12px;font-weight:600;color:#2a3450;padding:3px 11px;cursor:pointer}
.own-chip.on{background:#141c2e;border-color:#141c2e;color:#fff}
.own-chip small{font-weight:500;opacity:.75;margin-left:3px}
.own-in{font:inherit;font-size:13px;border:1px solid rgba(23,33,56,.18);border-radius:7px;padding:6px 9px;box-sizing:border-box;background:#fff;min-width:0}
.own-bar2 .own-in{flex:1 1 200px;max-width:320px;margin-left:auto}
.own-btn{appearance:none;border:1px solid rgba(23,33,56,.16);background:#fff;border-radius:7px;font:inherit;font-size:12px;font-weight:600;color:#2a3450;padding:4px 10px;cursor:pointer;white-space:nowrap}
.own-btn:hover{border-color:var(--dk-acc,#2552c6);color:var(--dk-acc,#2552c6)}
.own-btn.pri{background:var(--dk-acc,#2552c6);border-color:var(--dk-acc,#2552c6);color:#fff}
.own-btn.bad{color:#c62828;border-color:rgba(198,40,40,.35)}
.own-btn:disabled{opacity:.55;cursor:default}
.own-ppl{border:1px solid rgba(23,33,56,.1);border-radius:8px;overflow:hidden}
.own-p{display:grid;grid-template-columns:minmax(0,2.4fr) repeat(4,minmax(0,1fr)) minmax(0,1.3fr);gap:4px 10px;align-items:center;padding:8px 12px;font-size:12.5px;color:#141c2e;cursor:pointer}
.own-p+.own-p,.own-p+.own-d,.own-d+.own-p{border-top:1px solid rgba(23,33,56,.07)}
.own-p:hover{background:rgba(23,33,56,.025)}
.own-p.hd{cursor:default;background:rgba(23,33,56,.03);font-size:11.5px;font-weight:600;color:#5a6680}
.own-p .who{min-width:0}
.own-p .who b{display:block;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.own-p .who>span{display:block;font-size:11.5px;color:#5a6680;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.own-p [data-l]::before{content:none}
.own-tag{display:inline-block;font-size:10.5px;font-weight:700;border-radius:20px;padding:0 7px;margin-left:5px;background:rgba(23,33,56,.07);color:#45506a;vertical-align:1px}
.own-tag.bad{background:rgba(198,40,40,.1);color:#c62828}
.own-tag.ok{background:rgba(18,168,95,.1);color:#0e7a46}
.own-d{padding:10px 12px 12px;background:rgba(23,33,56,.02);font-size:12.5px;color:#2a3450}
.own-kv{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:6px 16px;margin:0 0 10px}
.own-kv div span{display:block;font-size:11px;color:#5a6680}
.own-kv div b{font-weight:600;overflow-wrap:anywhere}
.own-days{display:flex;gap:2px;flex-wrap:wrap;margin:2px 0 10px}
.own-days i{width:9px;height:9px;border-radius:2px;background:rgba(23,33,56,.08)}
.own-days i.on{background:var(--dk-acc,#2552c6)}
.own-item{border-top:1px solid rgba(23,33,56,.07);padding:8px 0;font-size:12.5px;color:#141c2e}
.own-item:first-of-type{border-top:0}
.own-item .h{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.own-item .h .m{color:#5a6680;font-size:11.5px}
.own-item .h .sp{flex:1}
.own-item .msg{margin:4px 0 0;white-space:pre-wrap;overflow-wrap:anywhere;color:#2a3450}
.own-item pre{font-size:11px;white-space:pre-wrap;word-break:break-all;color:#5a6680;margin:4px 0 0}
.own-empty{font-size:12.5px;color:#5a6680;margin:2px 0}
.own-err{font-size:12.5px;color:#c62828;margin:2px 0}
.own-ann textarea{width:100%;min-height:62px;resize:vertical}
.own-row{display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin:8px 0 0}
.own-bans{display:flex;gap:6px;flex-wrap:wrap;margin:8px 0 0}
.own-bans span{font-size:12px;border:1px solid rgba(23,33,56,.14);border-radius:20px;padding:2px 4px 2px 10px;display:inline-flex;gap:4px;align-items:center}
.own-bans button{appearance:none;border:0;background:none;cursor:pointer;color:#5a6680;font:inherit;font-size:12px;padding:0 6px}
@media (max-width:900px){#ownKpis .own-kpis{grid-template-columns:repeat(3,minmax(0,1fr))}.own-grid{grid-template-columns:minmax(0,1fr)}}
@media (max-width:720px){
  #ownKpis .own-kpis{grid-template-columns:repeat(2,minmax(0,1fr))}
  .own-fun{grid-template-columns:110px minmax(0,1fr) 64px}
  .own-p{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}
  .own-p .who{grid-column:1/-1}
  .own-p.hd{display:none}
  .own-p [data-l]::before{content:attr(data-l) " ";color:#5a6680;font-size:11px}
  .own-bar2 .own-in{max-width:none;margin-left:0}
}`;
  document.head.appendChild(st);
}

// ctx: { toast, user, go }
export function mountOwner(el, ctx) {
  injectStyle();
  S.el = el; S.ctx = ctx || S.ctx; S.open = "";
  el.innerHTML = `
    <div class="dk-ovhead"><div><h1>Owner</h1><p class="own-sub">Who signs up, who comes back and what is waiting for your answer. Your own account is left out of the numbers.</p></div>
      <div><button class="own-btn" id="ownReload">Refresh</button></div></div>
    <div class="dk-ovp">
      <div id="ownKpis"><div class="dk-loading"><span class="sp"></span>Loading…</div></div>
      <div class="own-grid"><div class="own-panel" id="ownFunnel"></div><div class="own-panel" id="ownCohorts"></div></div>
      <div class="own-panel" id="ownPeople" style="margin:0 0 14px"></div>
      <div class="own-panel" id="ownWb" style="margin:0 0 14px"></div>
      <div class="own-grid"><div class="own-panel" id="ownInbox"></div><div class="own-panel" id="ownSite"></div></div>
    </div>`;
  el.querySelector("#ownReload").onclick = () => load();
  if (!el._ownWired) { el._ownWired = true; el.addEventListener("click", onClick); el.addEventListener("input", onInput); }
  load();
}

async function load() {
  const my = ++S.seq;
  const live = () => my === S.seq && S.el && S.el.isConnected;
  const [users, usage, banned, ann] = await Promise.all([loadUsers(), loadUsage(), loadBanned(), loadAnn()]);
  if (!live()) return;
  S.users = users; S.usage = usage; S.banned = banned; S.ann = ann;
  paintTop(); paintPeople(); paintSite();
  const [inbox, wb] = await Promise.all([loadInbox(), loadWb()]);
  if (!live()) return;
  S.inbox = inbox; S.wb = wb; paintInbox(); paintWb(); if (S.open) paintPeople();
}

// users/{uid} docs plus the Auth accounts that never got one (an email sign-up that never verified)
async function loadUsers() {
  let users = [];
  try { users = (await getDocs(collection(db, "users"))).docs.map((d) => ({ uid: d.id, ...d.data() })); }
  catch (e) { S.loadErr = e.message || String(e); return []; }
  S.loadErr = "";
  try {
    const r = await api("/api/admin/users");
    const have = new Map(users.map((u) => [u.uid, u]));
    for (const a of (r && r.users) || []) {
      const u = have.get(a.uid);
      if (u) { u.emailVerified = a.emailVerified; u.disabled = a.disabled; if (!u.lastLoginAt) u.lastLoginAt = a.lastLoginAt; if (!u.createdAt) u.createdAt = a.createdAt; continue; }
      users.push({ uid: a.uid, email: a.email, name: a.name, provider: (a.providers || []).join(", ") || "email", createdAt: a.createdAt, lastLoginAt: a.lastLoginAt, emailVerified: a.emailVerified, disabled: a.disabled, authOnly: true });
    }
  } catch (_) { /* Worker unreachable: the Firestore list still shows */ }
  return users;
}
async function loadUsage() {
  try { return new Map((await getDocs(collection(db, "usage"))).docs.map((d) => [d.id, d.data()])); } catch (_) { return new Map(); }
}
async function loadBanned() {
  try { const s = await getDoc(doc(db, "settings", "whitelist")); return ((s.exists() && s.data().banned) || []).map((x) => String(x).toLowerCase()); } catch (_) { return []; }
}
async function loadAnn() {
  try { const s = await getDoc(doc(db, "announcements", "current")); return s.exists() ? s.data() : {}; } catch (_) { return {}; }
}
async function loadWb() {
  try { return await api("/api/admin/winback"); } catch (e) { return { error: e.message || String(e) }; }
}
async function loadInbox() {
  const out = { upgrades: null, deletions: null, feedback: null, errors: null, fail: {} };
  const byTs = (a, b) => tsMs(b.ts) - tsMs(a.ts);
  await Promise.all([
    getDocs(query(collection(db, "upgradeRequests"), orderBy("ts", "desc"))).then((s) => { out.upgrades = s.docs.map((d) => ({ id: d.id, ...d.data() })); }, (e) => { out.fail.upgrades = e.message; }),
    api("/api/admin/deletions").then((r) => { out.deletions = (r && r.requests) || []; }, (e) => { out.fail.deletions = e.message; }),
    getDocs(collection(db, "feedback")).then((s) => { out.feedback = s.docs.map((d) => ({ id: d.id, ...d.data() })).sort(byTs); }, (e) => { out.fail.feedback = e.message; }),
    getDocs(collection(db, "errors")).then((s) => { out.errors = s.docs.map((d) => ({ id: d.id, ...d.data() })).sort(byTs); }, (e) => { out.fail.errors = e.message; }),
    // When the live build was made, so errors logged before it can be marked as from an older release.
    fetch("/build.json", { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).then((b) => { out.builtAt = b && Date.parse(b.at) || 0; }, () => {}),
  ]);
  return out;
}

function paintTop() {
  const box = (id) => S.el.querySelector(id);
  if (S.loadErr) { box("#ownKpis").innerHTML = `<p class="own-err">Couldn't read the user list: ${E(S.loadErr)}</p>`; box("#ownFunnel").innerHTML = ""; box("#ownCohorts").innerHTML = ""; return; }
  const r = retention(S.users);
  const kpi = (n, label, extra) => `<div class="own-kpi"><b>${n}${extra ? `<em>${extra}</em>` : ""}</b><span>${label}</span></div>`;
  box("#ownKpis").innerHTML = `<div class="own-kpis">
    ${kpi(r.total, "People signed up")}
    ${kpi(r.new7, "New this week")}
    ${kpi(r.returned, "Came back another day", r.total ? pct(r.returned, r.total) + "%" : "")}
    ${kpi(r.active7, "Used it this week")}
    ${kpi(r.active1, "Used it today")}</div>`;
  const top = r.funnel[0].n;
  box("#ownFunnel").innerHTML = `<h2>From sign-up to habit</h2>
    <p class="own-note">How far people get. A person came back when they used Darknode on two or more different days.</p>
    <div class="own-fun">${r.funnel.map((f) => `<span>${E(f.label)}</span><span class="own-bar"><i style="width:${pct(f.n, top)}%"></i></span><span class="v">${f.n} <small>${top ? pct(f.n, top) + "%" : ""}</small></span>`).join("")}</div>`;
  const rows = r.cohorts.map((c) => `<tr class="${c.signups ? "" : "z"}"><td>${E(new Date(c.start).toLocaleDateString(undefined, { day: "numeric", month: "short" }))}</td><td>${c.signups}</td><td>${c.signups ? `${c.returned} <small>(${pct(c.returned, c.signups)}%)</small>` : "-"}</td><td>${c.signups ? c.active7 : "-"}</td></tr>`).join("");
  box("#ownCohorts").innerHTML = `<h2>By week they joined</h2>
    <p class="own-note">Each row is the people who signed up that week (weeks start Monday, UTC) and how many of them stayed.</p>
    <table class="own-tbl"><thead><tr><th>Week of</th><th>Signed up</th><th>Came back</th><th>Active now</th></tr></thead><tbody>${rows}</tbody></table>`;
}

function usageOf(uid) {
  const d = S.usage.get(uid) || {};
  return [["nexus", "Nexus"], ["app", "App"], ["vm", "VMs"]].filter(([k]) => d[k] && tsMs(d[k].last)).map(([k, l]) => ({ label: l, last: tsMs(d[k].last), version: d[k].version || "" }));
}

function paintPeople() {
  const host = S.el.querySelector("#ownPeople"); if (!host) return;
  if (S.loadErr) { host.innerHTML = ""; return; }
  const now = Date.now();
  const count = (f) => peopleRows(S.users, { filter: f, banned: S.banned, now }).length;
  const rows = peopleRows(S.users, { filter: S.filter, q: S.q, banned: S.banned, now });
  const chips = FILTERS.map(([id, label]) => `<button class="own-chip${S.filter === id ? " on" : ""}" data-filter="${id}">${E(label)}<small>${count(id)}</small></button>`).join("");
  const list = rows.map(({ u, p, owner, banned }) => {
    const uses = usageOf(u.uid);
    const tags = (owner ? '<span class="own-tag ok">You</span>' : "") + (banned ? '<span class="own-tag bad">Banned</span>' : "")
      + (!p.verified ? '<span class="own-tag">Unverified</span>' : "") + (u.disabled ? '<span class="own-tag bad">Disabled</span>' : "");
    const open = S.open === u.uid;
    return `<div class="own-p" data-uid="${E(u.uid)}" role="button" tabindex="0" aria-expanded="${open}">
        <div class="who"><b>${E(u.email || u.uid)}${tags}</b><span>${E(u.name || (u.authOnly ? "Signed up, never opened the Deck" : ""))}</span></div>
        <div data-l="Joined">${E(when(p.joined))}</div>
        <div data-l="Last seen">${E(ago(p.last, now))}</div>
        <div data-l="Days used">${p.days}</div>
        <div data-l="Plan">${E(owner ? "Owner" : PLAN[u.tier] || "Free")}</div>
        <div data-l="Also uses">${uses.length ? E(uses.map((x) => x.label).join(", ")) : "-"}</div>
      </div>${open ? detailHtml(u, p, owner, banned, uses, now) : ""}`;
  }).join("");
  host.innerHTML = `<h2>People <span class="n">${S.users.length}</span></h2>
    <p class="own-note">Most recently seen first. Select a person for their details. "Came once" is everyone who has not been back on a second day yet: the people a reminder is for.</p>
    <div class="own-bar2">${chips}<input class="own-in" id="ownQ" type="search" placeholder="Search email or name" value="${E(S.q)}" aria-label="Search people"><button class="own-btn" id="ownCsv">Export CSV</button></div>
    <div class="own-ppl"><div class="own-p hd"><div>Person</div><div>Joined</div><div>Last seen</div><div>Days used</div><div>Plan</div><div>Also uses</div></div>
    ${list || `<div class="own-d own-empty">No one matches.</div>`}</div>`;
}

function detailHtml(u, p, owner, banned, uses, now) {
  const days = new Set(Array.isArray(u.recentDays) ? u.recentDays : []);
  const strip = Array.from({ length: 60 }, (_, i) => { const d = new Date(now - (59 - i) * 864e5).toISOString().slice(0, 10); return `<i class="${days.has(d) ? "on" : ""}" title="${d}"></i>`; }).join("");
  const kv = (k, v) => `<div><span>${E(k)}</span><b>${E(v)}</b></div>`;
  return `<div class="own-d">
    <div class="own-kv">
      ${kv("Account id", u.uid)}${kv("Sign-in", u.provider || "email")}${kv("Joined", p.joined ? new Date(p.joined).toLocaleString() : "-")}
      ${kv("Last seen", p.last ? new Date(p.last).toLocaleString() : "-")}${kv("Days used", p.days + (u.activeDays ? "" : " (estimated)"))}
      ${kv("Email verified", p.verified ? "Yes" : "No")}${kv("Terms accepted", u.tosAccepted ? "Yes" + (u.tosVersion ? ", " + u.tosVersion : "") : "No")}
      ${wbLine(u.uid, now)}${uses.map((x) => kv(x.label, ago(x.last, now) + (x.version ? " (" + x.version + ")" : ""))).join("")}
    </div>
    <div style="font-size:11px;color:#5a6680">Days the Deck was opened, last 60 days${days.size ? "" : ": none recorded yet"}</div>
    <div class="own-days">${strip}</div>
    ${owner ? "" : `<div class="own-row"><button class="own-btn${banned ? "" : " bad"}" data-ban="${E(String(u.email || "").toLowerCase())}">${banned ? "Unban" : "Ban from signing in"}</button>
      ${u.email ? `<button class="own-btn" data-copy="${E(u.email)}">Copy email</button>` : ""}</div>`}
  </div>`;
}

function wbLine(uid, now) {
  const w = S.wb && (S.wb.sent || []).find((x) => x.uid === uid);
  if (!w) return "";
  const v = (w.sentAt ? "Sent " + ago(w.sentAt, now) : "Not sent") + (w.off ? ", turned off" : "");
  return `<div><span>Reminder email</span><b>${E(v)}</b></div>`;
}

function itemsHtml(list, fail, empty, row) {
  if (fail) return `<p class="own-err">Couldn't load: ${E(fail)}</p>`;
  if (!list) return `<p class="own-empty">Loading…</p>`;
  if (!list.length) return `<p class="own-empty">${E(empty)}</p>`;
  return list.map(row).join("");
}

function paintInbox() {
  const host = S.el.querySelector("#ownInbox"); if (!host) return;
  const ib = S.inbox || { fail: {} };
  const ups = ib.upgrades ? ib.upgrades.filter((r) => r.status === "pending") : null;
  const errs = ib.errors ? ib.errors.slice(0, 20) : null;
  const n = (list, hot) => `<span class="n${hot && list && list.length ? " hot" : ""}">${list ? list.length : "…"}</span>`;
  host.innerHTML = `<h2>Waiting for you</h2>
    <p class="own-note">Answer these first: each one is a person asking for something. New plan requests are also emailed to you within 15 minutes, at most one email an hour.</p>
    <h2 style="margin-top:10px">Plan requests ${n(ups, true)}</h2>
    ${itemsHtml(ups, ib.fail.upgrades, "No open requests.", (r) => `<div class="own-item" data-rid="${E(r.id)}" data-uid="${E(r.uid || "")}" data-tier="${E(r.tier || "")}">
      <div class="h"><b>${E(PLAN[r.tier] || r.tier || "-")}</b><span class="m">${E(r.email || r.uid || "")} · ${E(ago(tsMs(r.ts)))}</span><span class="sp"></span>
      <button class="own-btn pri" data-act="grant">Grant ${E(PLAN[r.tier] || r.tier || "")}</button><button class="own-btn" data-act="dismiss">Dismiss</button></div>
      ${r.note ? `<div class="msg">${E(r.note)}</div>` : ""}</div>`)}
    <h2 style="margin-top:14px">Account deletion requests ${n(ib.deletions, true)}</h2>
    ${itemsHtml(ib.deletions, ib.fail.deletions, "None.", (x) => `<div class="own-item" data-del="${E(x.uid)}" data-email="${E(x.email || "")}">
      <div class="h"><b>${E(x.email || x.uid)}</b><span class="m">asked ${E(ago(tsMs(x.requestedAt)))}</span><span class="sp"></span><button class="own-btn bad" data-act="delacct">Delete account</button></div></div>`)}
    <h2 style="margin-top:14px">Feedback ${n(ib.feedback)}</h2>
    ${itemsHtml(ib.feedback, ib.fail.feedback, "No feedback yet.", (f) => `<div class="own-item" data-fb="${E(f.id)}">
      <div class="h"><b>${E(String(f.type || "note").replace(/^./, (c) => c.toUpperCase()))}</b><span class="m">${E(f.email || "anonymous")} · ${E(ago(tsMs(f.ts)))}</span><span class="sp"></span><button class="own-btn" data-act="fbdel">Delete</button></div>
      <div class="msg">${E(f.message || "")}</div>${f.url ? `<div class="h"><span class="m">${E(f.url)}</span></div>` : ""}</div>`)}
    <h2 style="margin-top:14px">Errors people hit ${n(ib.errors)}${ib.errors && ib.errors.length ? '<span class="sp" style="flex:1"></span><button class="own-btn" data-act="errclear">Clear all</button>' : ""}</h2>
    ${itemsHtml(errs, ib.fail.errors, "No errors logged.", (x) => `<div class="own-item" data-err="${E(x.id)}">
      <div class="h"><b style="font-family:var(--font-mono,monospace);font-weight:500;overflow-wrap:anywhere">${E(x.message || "")}</b></div>
      <div class="h"><span class="m">${E(x.email || "anonymous")} · ${E(ago(tsMs(x.ts)))}${x.url ? " · " + E(x.url) : ""}${ib.builtAt && tsMs(x.ts) && tsMs(x.ts) < ib.builtAt ? " · before the current release" : ""}</span></div>
      ${x.stack ? `<details><summary class="m" style="font-size:11.5px;color:#5a6680;cursor:pointer">Stack trace</summary><pre>${E(x.stack)}</pre></details>` : ""}</div>`)}
    ${ib.errors && ib.errors.length > 20 ? `<p class="own-empty">Showing the newest 20 of ${ib.errors.length}.</p>` : ""}`;
}

// How a scheduled email job last went (worker/cron-log.js)
function runLine(label, r) {
  if (!r) return `<p class="own-empty">${label}: none recorded yet.</p>`;
  return r.ok ? `<p class="own-empty">${label}: ${E(ago(r.at))}, ${r.sent} sent.</p>` : `<p class="own-err">${label}: failed ${E(ago(r.at))}. ${E(r.note)}</p>`;
}

// The one-time reminder email to people who came once (worker/winback.js).
function paintWb() {
  const host = S.el.querySelector("#ownWb"); if (!host) return;
  const w = S.wb;
  const head = (badge) => `<h2>Reminder email ${badge}</h2>
    <p class="own-note">One email, once per person, to people who used Darknode on a single day and have no watch or weekly summary: it asks them to set up the daily domain watch. Sent daily at 15:00 UTC to at most 25 people who joined 2 to 45 days ago.</p>`;
  if (!w) { host.innerHTML = head("") + '<p class="own-empty">Loading…</p>'; return; }
  if (w.error) { host.innerHTML = head("") + `<p class="own-err">Couldn't load: ${E(w.error)}</p>`; return; }
  const st = winbackStats(S.users, w.sent || []);
  const email = new Map(S.users.map((u) => [u.uid, u.email || u.uid]));
  const next = (w.next || []).map((uid) => email.get(uid) || uid);
  host.innerHTML = head(`<span class="n${w.on ? "" : " hot"}">${w.on ? "On" : "Off on this server"}</span>`) + `
    <div class="own-kv">
      <div><span>Sent</span><b>${st.sent}</b></div>
      <div><span>Came back after it</span><b>${st.sent ? st.cameBack + " (" + pct(st.cameBack, st.sent) + "%)" : "-"}</b></div>
      <div><span>Turned reminders off</span><b>${st.off}</b></div>
      <div><span>Next run</span><b>${next.length ? next.length + (next.length === 1 ? " person" : " people") : "No one"}</b></div>
    </div>
    ${next.length ? `<p class="own-note" style="margin-top:8px">${next.map(E).join(", ")}</p>` : ""}
    ${runLine("Last reminder run", (w.runs || {}).winback)}${runLine("Last Monday summary run", (w.runs || {}).digest)}${runLine("Last monthly summary run", (w.runs || {}).monthly)}${runLine("Last check for plan requests", (w.runs || {}).upgrades)}
    <div class="own-row"><button class="own-btn" data-act="wbtest">Send me a test</button></div>`;
}

function paintSite() {
  const host = S.el.querySelector("#ownSite"); if (!host) return;
  const a = S.ann || {};
  host.innerHTML = `<h2>Site banner <span class="n${a.active ? " hot" : ""}">${a.active ? "Showing" : "Off"}</span></h2>
    <p class="own-note">A one-line notice at the top of the site for everyone, for maintenance or a release.</p>
    <div class="own-ann"><textarea class="own-in" id="ownAnnText" maxlength="280" placeholder="Notice text" aria-label="Banner text">${E(a.text || "")}</textarea></div>
    <div class="own-row">${Object.entries(PRESETS).map(([k, [l]]) => `<button class="own-chip" data-preset="${k}">${E(l)}</button>`).join("")}
      <select class="own-in" id="ownAnnType" aria-label="Banner style"><option value="info"${a.type !== "warn" ? " selected" : ""}>Information</option><option value="warn"${a.type === "warn" ? " selected" : ""}>Warning</option></select></div>
    <div class="own-row"><button class="own-btn pri" data-act="annon">${a.active ? "Update banner" : "Show banner"}</button>${a.active ? '<button class="own-btn" data-act="annoff">Turn off</button>' : ""}</div>
    <h2 style="margin-top:18px">Banned <span class="n">${S.banned.length}</span></h2>
    <p class="own-note">These email addresses cannot sign in. Everyone else can.</p>
    <div class="own-row"><input class="own-in" id="ownBanIn" type="email" placeholder="Email address" aria-label="Email to ban" style="flex:1 1 200px"><button class="own-btn" data-act="banadd">Ban</button></div>
    <div class="own-bans">${S.banned.length ? S.banned.map((e) => `<span>${E(e)}<button data-ban="${E(e)}" title="Unban" aria-label="Unban ${E(e)}">Unban</button></span>`).join("") : '<p class="own-empty">No one is banned.</p>'}</div>`;
}

function onInput(e) {
  if (e.target.id === "ownQ") { S.q = e.target.value; const pos = e.target.selectionStart; paintPeople(); const q = S.el.querySelector("#ownQ"); if (q) { q.focus(); try { q.setSelectionRange(pos, pos); } catch (_) {} } }
}

async function onClick(e) {
  const t = e.target;
  const f = t.closest("[data-filter]"); if (f) { S.filter = f.dataset.filter; S.open = ""; paintPeople(); return; }
  const ban = t.closest("[data-ban]"); if (ban) { await toggleBan(ban.dataset.ban); return; }
  const cp = t.closest("[data-copy]"); if (cp) { try { await navigator.clipboard.writeText(cp.dataset.copy); toast("Email copied", "success"); } catch (_) {} return; }
  if (t.closest("#ownCsv")) { exportCsv(); return; }
  const pre = t.closest("[data-preset]"); if (pre) { const [, text] = PRESETS[pre.dataset.preset]; S.el.querySelector("#ownAnnText").value = text; S.el.querySelector("#ownAnnType").value = pre.dataset.preset === "security" ? "warn" : "info"; return; }
  const act = t.closest("[data-act]");
  if (act) { await doAct(act.dataset.act, act); return; }
  const row = t.closest(".own-p[data-uid]");
  if (row) { S.open = S.open === row.dataset.uid ? "" : row.dataset.uid; paintPeople(); }
}

async function doAct(act, btn) {
  const item = btn.closest(".own-item");
  try {
    if (act === "grant") {
      const { rid, uid, tier } = item.dataset;
      if (!uid || !PLAN[tier]) { toast("This request is missing a person or a plan.", "error"); return; }
      if (!(await confirmIt("Grant " + PLAN[tier] + "?", "Their plan becomes " + PLAN[tier] + " straight away, and they get a notice in the Deck.", { submitText: "Grant" }))) return;
      btn.disabled = true;
      await setDoc(doc(db, "users", uid), { tier, tierGrantedAt: serverTimestamp() }, { merge: true });
      try { await addDoc(collection(db, "users", uid, "notifications"), { text: "Your plan was upgraded to " + PLAN[tier] + ".", kind: "plan", ts: Date.now(), read: false }); } catch (_) {}
      await updateDoc(doc(db, "upgradeRequests", rid), { status: "granted", grantedAt: serverTimestamp() });
      const u = S.users.find((x) => x.uid === uid); if (u) u.tier = tier;
      S.inbox.upgrades = S.inbox.upgrades.filter((r) => r.id !== rid);
      toast("Granted " + PLAN[tier], "success"); paintInbox(); paintPeople(); return;
    }
    if (act === "dismiss") {
      await updateDoc(doc(db, "upgradeRequests", item.dataset.rid), { status: "dismissed" });
      S.inbox.upgrades = S.inbox.upgrades.filter((r) => r.id !== item.dataset.rid); paintInbox(); return;
    }
    if (act === "wbtest") {
      btn.disabled = true;
      try { const r = await api("/api/admin/winback", { method: "POST", body: { op: "preview" } }); toast("Test sent to " + ((r && r.to) || "your address"), "success"); }
      finally { btn.disabled = false; }
      return;
    }
    if (act === "delacct") {
      const uid = item.dataset.del, who = item.dataset.email || uid;
      if (!(await confirmIt("Delete " + who + "?", "This permanently deletes the account and everything stored with it, as they asked. It cannot be undone.", { submitText: "Delete account", danger: true }))) return;
      btn.disabled = true;
      await api("/api/admin/deletions", { method: "POST", body: { uid } });
      S.inbox.deletions = S.inbox.deletions.filter((x) => x.uid !== uid);
      S.users = S.users.filter((x) => x.uid !== uid);
      toast("Deleted " + who, "success"); paintInbox(); paintTop(); paintPeople(); return;
    }
    if (act === "fbdel") {
      if (!(await confirmIt("Delete this feedback?", "It is removed for good.", { danger: true }))) return;
      await deleteDoc(doc(db, "feedback", item.dataset.fb));
      S.inbox.feedback = S.inbox.feedback.filter((x) => x.id !== item.dataset.fb); paintInbox(); return;
    }
    if (act === "errclear") {
      if (!(await confirmIt("Clear every logged error?", "All " + S.inbox.errors.length + " are deleted for good.", { danger: true }))) return;
      btn.disabled = true;
      await Promise.all(S.inbox.errors.map((x) => deleteDoc(doc(db, "errors", x.id)).catch(() => {})));
      S.inbox.errors = []; paintInbox(); return;
    }
    if (act === "annon" || act === "annoff") {
      const text = S.el.querySelector("#ownAnnText").value.trim(), type = S.el.querySelector("#ownAnnType").value === "warn" ? "warn" : "info";
      const active = act === "annon";
      if (active && !text) { toast("Write the notice first.", "error"); return; }
      const me = (S.ctx && S.ctx.user && S.ctx.user.email) || "";
      await setDoc(doc(db, "announcements", "current"), { text, type, active, updatedBy: me, updatedAt: serverTimestamp() }, { merge: true });
      S.ann = { ...S.ann, text, type, active };
      const live = document.getElementById("announcement");
      if (live) { if (active) { live.textContent = text; live.classList.toggle("banner-info", type !== "warn"); live.hidden = false; } else live.hidden = true; }
      toast(active ? "The banner is showing to everyone." : "Banner turned off.", "success"); paintSite(); return;
    }
    if (act === "banadd") {
      const v = S.el.querySelector("#ownBanIn").value.trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) { toast("Enter an email address.", "error"); return; }
      if (S.banned.includes(v)) { toast("Already banned.", "info"); return; }
      await toggleBan(v); return;
    }
  } catch (err) { btn.disabled = false; toast((err && err.message) || "That didn't work.", "error"); }
}

async function toggleBan(email) {
  email = String(email || "").toLowerCase().trim(); if (!email) return;
  const banning = !S.banned.includes(email);
  const me = String((S.ctx && S.ctx.user && S.ctx.user.email) || "").toLowerCase();
  const target = S.users.find((u) => String(u.email || "").toLowerCase() === email);
  if (banning && (email === me || isOwnerRow(target))) { toast("An owner account can't be banned.", "error"); return; }
  if (banning && !(await confirmIt("Ban " + email + "?", "They can no longer sign in. Their account and data are kept; unban any time.", { submitText: "Ban", danger: true }))) return;
  const next = banning ? S.banned.concat(email) : S.banned.filter((x) => x !== email);
  try {
    await setDoc(doc(db, "settings", "whitelist"), { banned: next, enforce: false, updatedBy: me, updatedAt: serverTimestamp() }, { merge: true });
    S.banned = next;
    toast(banning ? "Banned " + email : "Unbanned " + email, banning ? "warn" : "success");
    paintPeople(); paintSite();
  } catch (err) { toast("Couldn't save the ban list: " + ((err && err.message) || err), "error"); }
}

// The table as shown (filter and search applied). Cells that start like a formula are quoted.
function exportCsv() {
  const now = Date.now();
  const rows = peopleRows(S.users, { filter: S.filter, q: S.q, banned: S.banned, now });
  const cell = (v) => `"${String(v ?? "").replace(/^(?=[=+@\t\r]|-(?!\d+(?:\.\d+)?$))/, "'").replace(/"/g, '""')}"`;
  const lines = [["email", "name", "joined", "last_seen", "days_used", "plan", "verified", "banned"]].concat(rows.map(({ u, p, owner, banned }) =>
    [u.email, u.name, p.joined ? new Date(p.joined).toISOString() : "", p.last ? new Date(p.last).toISOString() : "", p.days, owner ? "owner" : u.tier || "free", p.verified ? "yes" : "no", banned ? "yes" : "no"]));
  const url = URL.createObjectURL(new Blob([lines.map((r) => r.map(cell).join(",")).join("\n")], { type: "text/csv" }));
  const a = document.createElement("a"); a.href = url; a.download = "darknode-people.csv"; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

