// Monitors scene (Deck D4): schedule server-side security checks that keep running when
// nobody has the Deck open, and route their alerts to Slack / Teams / Discord / a signed
// webhook. Talks to the MonitorDO through deck/monitor-client.js. The first check type is
// certificate expiry (real CT-log lookups graded by the posture engine); more are added
// server-side as worker-safe engines are extracted.
//
// On the Free plan the scene shows the one-domain watch (certificate, registration, email/DNS
// and website checks, alerts by email to the account's own address) in the caller's own workspace, with a
// switch to turn it off. The Worker enforces the limits (worker/free-watch.js); this only hides
// what the plan does not include.
import { monitorApi as api, monitoringAvailable, WATCH_TYPES, watchMonitor } from "./monitor-client.js";

const S = { ctx: null, el: null, data: null, adding: false, busy: false, seq: 0 }; // seq: a reply for a previous mount/workspace is dropped
const E = (s) => (S.ctx && S.ctx.esc ? S.ctx.esc(s) : String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])));
const toast = (m, t) => { try { S.ctx && S.ctx.toast && S.ctx.toast(m, t); } catch (_) {} };
const ago = (ts) => { if (!ts) return "never"; const s = Math.floor((Date.now() - ts) / 1000); if (s < 60) return s + "s ago"; if (s < 3600) return Math.floor(s / 60) + "m ago"; if (s < 86400) return Math.floor(s / 3600) + "h ago"; return Math.floor(s / 86400) + "d ago"; };
// 1440 minutes reads as "1d", 90 as "90m"
export const every = (ms) => { const m = Math.round((ms || 0) / 60000); return m && m % 1440 === 0 ? m / 1440 + "d" : m && m % 60 === 0 ? m / 60 + "h" : m + "m"; };
const CHANNELS =[["email", "Email (your account address)"], ["slack", "Slack"], ["teams", "Microsoft Teams"], ["discord", "Discord"], ["webhook", "Signed webhook"]];
const isFree = () => !!(S.ctx && S.ctx.tier === "free");
// the Free watch lives in the caller's own workspace, so on Free every request goes there
const monitorApi = (body) => api(body, { personal: isFree() });
// The Free watch as the Worker counts it (free-watch.js freeAllowed): monitors of a watch type,
// alerting by email only, on exactly one domain; the earliest-created one's domain is the watch.
function freeWatch(mons) {
  const fits = mons.filter((m) => WATCH_TYPES.includes(m.type) && ((m.config && m.config.domains) || []).length === 1 && (m.channels || []).every((c) => c.type === "email"))
    .sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0) || String(a.id).localeCompare(String(b.id)));
  if (!fits.length) return null;
  const domain = hostOf(fits[0].config.domains[0]) || fits[0].config.domains[0];
  const list = fits.filter((m) => (hostOf(m.config.domains[0]) || m.config.domains[0]) === domain);
  const mail = list.flatMap((m) => m.channels || []).find((c) => c.type === "email" && c.to);
  const missing = WATCH_TYPES.filter((t) => !list.some((m) => m.type === t));
  return { domain, list, missing, paused: list.every((m) => m.paused), to: mail ? mail.to : "" };
}
const WATCH_PART = { "cert-expiry": "certificate expiry", "email-posture": "email/DNS records (SPF, DMARC, MX, CAA)", "domain-expiry": "domain registration", "web-posture": "website security (HTTPS, headers, exposed files)" };
// "Certificate expiry, domain registration and ..." for the checks this watch holds
function watchList(fw) {
  const parts = WATCH_TYPES.filter((t) => fw.list.some((m) => m.type === t)).map((t) => WATCH_PART[t]);
  const s = parts.length > 1 ? parts.slice(0, -1).join(", ") + " and " + parts[parts.length - 1] : parts[0] || "";
  return s.charAt(0).toUpperCase() + s.slice(1);
}
const chanText = (chs) => !chs || !chs.length ? "no alert channel"
  : chs.map((c) => c.type === "email" ? "email" + (c.to ? " to " + c.to : "") : ((CHANNELS.find(([v]) => v === c.type) || [])[1] || c.type)).join(", ");

function injectStyle() {
  if (document.getElementById("mon-css")) return;
  const st = document.createElement("style"); st.id = "mon-css";
  st.textContent = `
.mon-sub{color:#5a6680;font-size:12.5px;margin:-2px 0 14px;line-height:1.5}
.mon-row{border:1px solid rgba(23,33,56,.12);border-radius:10px;padding:12px 14px;margin:0 0 9px}
.mon-top{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.mon-name{font-weight:650;font-size:13.5px;color:#141c2e}
.mon-meta{color:#5a6680;font-size:12px}
.mon-pill{font-size:10.5px;font-weight:700;border-radius:20px;padding:1px 8px;background:rgba(23,33,56,.07);color:#45506a}
.mon-pill.paused{background:rgba(245,146,11,.14);color:#9a5a00}
.mon-actions{margin-left:auto;display:flex;gap:6px}
.mon-btn{appearance:none;border:1px solid rgba(23,33,56,.16);background:#fff;border-radius:7px;font:inherit;font-size:12px;font-weight:600;color:#2a3450;padding:4px 10px;cursor:pointer}
.mon-btn:hover{border-color:var(--dk-acc,#2552c6);color:var(--dk-acc,#2552c6)}
.mon-btn.danger:hover{border-color:#c62828;color:#c62828}
.mon-btn.pri{background:var(--dk-acc,#2552c6);border-color:var(--dk-acc,#2552c6);color:#fff}
.mon-form{border:1px dashed rgba(37,82,198,.4);border-radius:10px;padding:14px;margin:0 0 16px;background:rgba(37,82,198,.03)}
.mon-form h3{margin:0 0 10px;font-size:13.5px}
.mon-field{margin:0 0 10px}
.mon-field label{display:block;font-size:12px;font-weight:600;color:#2a3450;margin:0 0 3px}
.mon-field .hint{font-size:11.5px;color:#5a6680;margin:3px 0 0}
.mon-field input,.mon-field textarea,.mon-field select{width:100%;font:inherit;font-size:13px;border:1px solid rgba(23,33,56,.18);border-radius:7px;padding:7px 9px;box-sizing:border-box}
.mon-field textarea{min-height:52px;resize:vertical}
.mon-chrow{display:flex;gap:8px;flex-wrap:wrap}.mon-chrow select{flex:0 1 240px}.mon-chrow input{flex:1 1 200px}
.mon-panel{margin:18px 0 0}
.mon-panel h2{font-size:14px;margin:0 0 8px}
.mon-log{font-size:12px;color:#45506a;border-top:1px dashed rgba(23,33,56,.1);padding:5px 0}
.mon-log b{color:#141c2e;font-weight:650}
.mon-off{font-size:12.5px;color:#7a4a00;background:rgba(245,146,11,.1);border-radius:8px;padding:11px 13px;line-height:1.5}
.mon-watch{display:flex;align-items:center;gap:10px 16px;flex-wrap:wrap;border:1px solid rgba(23,33,56,.12);border-radius:10px;padding:12px 14px;margin:0 0 14px;font-size:12.5px;line-height:1.55;color:#45506a}
.mon-watch b{color:#141c2e;font-weight:650}
.mon-watch .tx{flex:1 1 320px;min-width:0}
.mon-watch .mon-actions{margin-left:0}
`;
  document.head.appendChild(st);
}

export function mountMonitors(el, ctx) {
  injectStyle();
  S.ctx = ctx || S.ctx; S.el = el; S.adding = false;
  el.innerHTML = `
    <div class="dk-ovhead"><div><h1>Monitors</h1><p>Scheduled security checks that run on the server and keep running when the Deck is closed. Only real changes raise an alert, ${isFree() ? "sent by email to your account address" : "sent to your account email, Slack, Teams, Discord or a signed webhook"}.</p></div></div>
    <div class="dk-ovp" id="monBody"><div class="dk-loading"><span class="sp"></span>Loading monitors…</div></div>`;
  load();
}

// repaint on graph sync is irrelevant here (monitors live server-side); kept for the
// scene contract so the router can call it harmlessly.
export function repaintMonitors() {}

async function load() {
  const box = S.el && S.el.querySelector("#monBody"); if (!box) return;
  const my = ++S.seq;
  if (!monitoringAvailable()) { box.innerHTML = `<div class="mon-off">Monitoring is not available on this build — it needs the cloud proxy. Nothing to configure yet.</div>`; return; }
  // guest / Test Mode: monitors run on the server for an account and email it, so offer sign-up
  if (S.ctx && S.ctx.noAccount) {
    box.innerHTML = `<div class="mon-watch"><div class="tx"><b>Monitors need a free account</b><br>They run on Darknode's servers and email the account that set them up. A free account watches one domain: its certificate, registration, email/DNS records and website, checked once a day.</div>
      <span class="mon-actions"><button class="mon-btn pri" id="monSignup">Create a free account</button></span></div>`;
    box.querySelector("#monSignup").onclick = () => S.ctx.signup && S.ctx.signup();
    return;
  }
  try {
    const data = await monitorApi({ op: "list" });
    if (my !== S.seq) return;
    S.data = data;
    paint();
  } catch (e) {
    if (my !== S.seq) return;
    box.innerHTML = `<div class="mon-off">${E(e.message || String(e))}</div>`;
  }
}

function paint() {
  const box = S.el && S.el.querySelector("#monBody"); if (!box || !S.data) return;
  const mons = S.data.monitors || [];
  const monHtml = mons.length ? mons.map((m) => {
    const dom = (m.config && m.config.domains) || [];
    return `<div class="mon-row" data-id="${E(m.id)}">
      <div class="mon-top">
        <span class="mon-name">${E(m.name)}</span>
        <span class="mon-pill">${E(m.type)}</span>
        ${m.paused ? '<span class="mon-pill paused">Paused</span>' : ""}
        ${!m.paused && m.planHeld ? '<span class="mon-pill paused" title="The plan of the person who set this up no longer includes monitoring. Pause and resume it from an account on Pro to restart it.">Held: plan</span>' : ""}
        <span class="mon-meta">${dom.length ? E(dom.slice(0, 3).join(", ")) + (dom.length > 3 ? ` +${dom.length - 3}` : "") + " · " : m.config && m.config.epssFloor != null ? "KEV or EPSS ≥ " + E(m.config.epssFloor) + " · " : ""}every ${every(m.intervalMs)} · last run ${E(ago(m.lastRunAt))} · ${m.lastResultCount || 0} open · alerts: ${E(chanText(m.channels))}</span>
        <span class="mon-actions">
          <button class="mon-btn" data-act="run">Run now</button>
          <button class="mon-btn" data-act="pause">${m.paused ? "Resume" : "Pause"}</button>
          <button class="mon-btn danger" data-act="del">Delete</button>
        </span>
      </div>
    </div>`;
  }).join("") : `<div class="dk-nempty">No monitors yet. Add a certificate, domain registration or website watch to hear about a problem before your visitors do.</div>`;

  const free = isFree(), fw = free ? freeWatch(mons) : null;
  const watchHtml = !free ? "" : fw
    ? `<div class="mon-watch"><div class="tx"><b>Free plan watch: ${E(fw.domain)}${fw.paused ? " (turned off)" : ""}</b><br>${fw.paused
        ? "Turned off: nothing is checked and no alerts are sent until you turn it back on."
        : `${E(watchList(fw))}, checked once a day. Alerts go by email to ${fw.to ? E(fw.to) : "your account address"}, at most 5 emails a day.`}</div>
        <span class="mon-actions">${fw.missing.length && !fw.paused ? '<button class="mon-btn pri" id="monWatchMore">Add the other checks</button>' : ""}<button class="mon-btn${fw.paused ? " pri" : ""}" id="monWatchToggle">${fw.paused ? "Turn on" : "Turn off"}</button><button class="mon-btn" id="monPlans">See Plans</button></span></div>`
    : `<div class="mon-watch"><div class="tx"><b>Free plan: watch one domain</b><br>Its certificate, registration, email/DNS records and website, checked once a day, with alerts by email to your account address. Run a domain check on the Overview and choose Watch this domain, or add a monitor below.</div>
        <span class="mon-actions"><button class="mon-btn" id="monPlans">See Plans</button></span></div>`;

  box.innerHTML = `
    ${watchHtml}
    <p class="mon-sub">${mons.length.toLocaleString()} monitor${mons.length === 1 ? "" : "s"}. Monitors run on the server's own schedule; alerts fire only when something changes.${free ? " More domains, known-exploited CVE watches and Slack, Teams or webhook alerts are part of Pro." : ""}</p>
    <div style="margin:0 0 14px;display:flex;gap:8px;flex-wrap:wrap"><button class="mon-btn pri" id="monAdd">Add certificate monitor</button>${free ? "" : '<button class="mon-btn" id="monAddKev">Add KEV/EPSS watch</button>'}<button class="mon-btn" id="monAddMail">Add email &amp; DNS watch</button><button class="mon-btn" id="monAddReg">Add domain registration watch</button><button class="mon-btn" id="monAddWeb">Add website watch</button></div>
    <div id="monFormSlot"></div>
    ${monHtml}
    ${logPanel("Recent runs", (S.data.history || []).slice(0, 8), (h) => `<b>${E((S.data.monitors.find((m) => m.id === h.id) || {}).name || h.id)}</b> — ${h.error ? ("error: " + E(h.error)) : `${h.found} open, ${h.added} new, ${h.changed} changed, ${h.alerted} alerted${h.skipped ? `, ${h.skipped} could not be checked` : ""}${h.graphError ? ", not synced to Findings: " + E(h.graphError) : ""}`} · ${E(ago(h.at))}`)}
    ${logPanel("Delivery log", (S.data.deliveries || []).slice(0, 8), (d) => `<b>${E(d.type)}</b>${d.to ? " to " + E(d.to) : ""} ${d.ok ? "delivered" : "failed"} (${d.status})${d.error ? " — " + E(d.error) : ""} · ${E(ago(d.at))}`)}`;

  box.querySelector("#monAdd").onclick = () => { const was = S.adding && S.kind === "cert-expiry"; S.kind = "cert-expiry"; S.adding = !was; renderForm(); };
  const kevBtn = box.querySelector("#monAddKev"), plansBtn = box.querySelector("#monPlans"), watchBtn = box.querySelector("#monWatchToggle");
  if (plansBtn) plansBtn.onclick = () => { if (S.ctx && S.ctx.go) S.ctx.go("plans"); };
  if (watchBtn) watchBtn.onclick = () => toggleWatch(fw);
  const moreBtn = box.querySelector("#monWatchMore");
  if (moreBtn) moreBtn.onclick = () => addWatchChecks(fw);
  if (kevBtn) kevBtn.onclick = () => { const was = S.adding && S.kind === "kev-epss"; S.kind = "kev-epss"; S.adding = !was; renderForm(); };
  for (const [id, kind] of [["#monAddMail", "email-posture"], ["#monAddReg", "domain-expiry"], ["#monAddWeb", "web-posture"]]) {
    box.querySelector(id).onclick = () => { const was = S.adding && S.kind === kind; S.kind = kind; S.adding = !was; renderForm(); };
  }
  if (S.adding) renderForm();
  box.querySelectorAll(".mon-row").forEach((row) => row.querySelector(".mon-actions").onclick = (e) => {
    const b = e.target.closest("[data-act]"); if (!b) return;
    const id = row.dataset.id, act = b.dataset.act;
    if (act === "run") act_run(id);
    else if (act === "pause") act_pause(id, row);
    else if (act === "del") act_del(id, row);
  });
}

function logPanel(title, rows, fmt) {
  if (!rows.length) return "";
  return `<div class="mon-panel"><h2>${E(title)}</h2>${rows.map((r) => `<div class="mon-log">${fmt(r)}</div>`).join("")}</div>`;
}

function renderForm() {
  const slot = S.el && S.el.querySelector("#monFormSlot"); if (!slot) return;
  if (!S.adding) { slot.innerHTML = ""; return; }
  const kev = S.kind === "kev-epss", mail = S.kind === "email-posture", reg = S.kind === "domain-expiry", web = S.kind === "web-posture", free = isFree();
  const one = free ? " The Free plan watches one domain." : "";
  const domPh = free ? "example.com" : "one per line or comma-separated";
  const domField = (hint) => `<div class="mon-field"><label for="mfDomains">${free ? "Domain" : "Domains"}</label><textarea id="mfDomains" placeholder="${domPh}" spellcheck="false"></textarea><p class="hint">${hint}${one}</p></div>`;
  const specific = reg
    ? domField("Domains to watch, e.g. example.com. The registry's RDAP record is read once per check: an alert goes out before the registration expires (30 days by default), when a transfer to another registrar is pending, and when the transfer lock is turned off. A subdomain is checked by its registered domain.") + `
    <div class="mon-field"><label for="mfWarn">Warn when expiring within (days)</label><input id="mfWarn" type="number" min="1" max="365" placeholder="30"></div>`
    : web
    ? domField("Sites to watch, e.g. example.com. Each check loads the home page over HTTPS and HTTP, the same requests any visitor can make. It asks for /.git/HEAD and /.env only on domains you have verified under Settings, Data. Only the headers are kept, never page content. After the first check, any header that disappears or gets weaker raises an alert.")
    : mail
    ? `<div class="mon-field"><label for="mfDomains">${free ? "Domain" : "Domains"}</label><textarea id="mfDomains" placeholder="${domPh}" spellcheck="false"></textarea><p class="hint">Domains to watch, e.g. example.com. SPF, DMARC, MX and CAA are read over public DNS-over-HTTPS; after the first run, any record that is removed or weakened raises an alert.${one}</p></div>`
    : kev
    ? `<div class="mon-field"><label for="mfEpss">EPSS alert floor (0–1)</label><input id="mfEpss" type="number" min="0" max="1" step="0.05" placeholder="0.5"><p class="hint">A CVE in your graph alerts when it is in the CISA KEV catalogue, or its EPSS exploit-prediction score is at or above this floor. Nothing is sent anywhere; the match runs against our saved copy of both lists, which is refreshed with each Darknode release.</p></div>`
    : `<div class="mon-field"><label for="mfDomains">${free ? "Domain" : "Domains"}</label><textarea id="mfDomains" placeholder="${domPh}" spellcheck="false"></textarea><p class="hint">Hostnames to watch, e.g. test.darknode.ai. Certificate transparency logs are checked; nothing is sent to the domains.${one}</p></div>
    <div class="mon-field"><label for="mfWarn">Warn when expiring within (days)</label><input id="mfWarn" type="number" min="1" max="365" placeholder="21"></div>`;
  // Free: email alerts only. Above Free a monitor may also have no channel (listed in the Deck only), as before.
  const chans = free ? CHANNELS.slice(0, 1) : CHANNELS.concat([["none", "None (Deck only)"]]);
  const EMAIL_HINT = "Alerts go to your account's verified email address, at most 5 alert emails a day.";
  const HOOK_HINT = "Slack, Teams and Discord use their own incoming-webhook URL. For a signed webhook you can add a shared secret below.";
  slot.innerHTML = `<div class="mon-form">
    <h3>${kev ? "New KEV / EPSS watch" : mail ? "New email &amp; DNS watch" : reg ? "New domain registration watch" : web ? "New website watch" : "New certificate-expiry monitor"}</h3>
    <div class="mon-field"><label for="mfName">Name</label><input id="mfName" placeholder="${kev ? "Known-exploited vulnerabilities" : mail ? "Email and DNS records" : reg ? "Domain registration" : web ? "Website security" : "Public certificates"}" autocomplete="off"></div>
    ${specific}
    <div class="mon-field"><label for="mfInt">Check interval (minutes)</label><input id="mfInt" type="number" min="${free ? 1440 : 15}" max="10080" placeholder="1440">${free ? '<p class="hint">The Free plan checks once a day (1440 minutes).</p>' : ""}</div>
    <div class="mon-field"><label for="mfChType">Alert channel</label>
      <div class="mon-chrow"><select id="mfChType">${chans.map(([v, l]) => `<option value="${v}">${l}</option>`).join("")}</select><input id="mfChUrl" placeholder="incoming webhook URL" aria-label="Incoming webhook URL" autocomplete="off" spellcheck="false" hidden></div>
      <p class="hint" id="mfChHint">${EMAIL_HINT}</p>
    </div>
    <div class="mon-field" id="mfSecretRow" hidden><label for="mfChSecret">Webhook signing secret (signed webhook only)</label><input id="mfChSecret" placeholder="leave blank unless using a signed webhook" autocomplete="off"></div>
    <div style="display:flex;gap:8px"><button class="mon-btn pri" id="mfSave">Save monitor</button><button class="mon-btn" id="mfTest">Test channel</button><button class="mon-btn" id="mfCancel">Cancel</button></div>
  </div>`;
  const $ = (s) => slot.querySelector(s);
  $("#mfCancel").onclick = () => { S.adding = false; renderForm(); };
  $("#mfSave").onclick = () => saveMonitor(slot);
  $("#mfTest").onclick = () => testChannel(slot);
  // the URL and the signing secret only apply to a webhook channel
  $("#mfChType").onchange = () => {
    const t = $("#mfChType").value, hook = t !== "email" && t !== "none";
    $("#mfChUrl").hidden = !hook; $("#mfSecretRow").hidden = t !== "webhook";
    $("#mfChHint").textContent = t === "email" ? EMAIL_HINT : t === "none" ? "No alerts are sent; runs and changes are listed on this page." : HOOK_HINT;
    $("#mfTest").hidden = t === "none";
  };
}

export function hostOf(x) {
  let h = String(x || "").trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, "").replace(/[/?#].*$/, "").replace(/^[^@]*@/, "").replace(/:\d+$/, "").replace(/^\*\./, "").replace(/\.$/, "");
  return /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(h) ? h : "";
}

function readForm(slot) {
  const $ = (s) => slot.querySelector(s);
  const chUrl = ($("#mfChUrl").value || "").trim();
  const chType = $("#mfChType").value;
  const chSecret = ($("#mfChSecret").value || "").trim();
  // an email channel carries no address: the Worker uses the signed-in account's verified one
  const channels = chType === "email" ? [{ type: "email" }] : chType === "none" ? [] : [{ type: chType, url: chUrl, ...(chType === "webhook" && chSecret ? { secret: chSecret } : {}) }];
  const intervalMs = Math.max(isFree() ? 1440 : 15, Math.min(10080, Number($("#mfInt").value) || 1440)) * 60000;
  if (S.kind === "kev-epss") {
    // an empty field is Number("") = 0, which would alert on every CVE with any EPSS score
    const floorEl = $("#mfEpss"), floorTxt = floorEl ? floorEl.value.trim() : "", floorRaw = floorTxt ? Number(floorTxt) : NaN;
    const epssFloor = Number.isFinite(floorRaw) ? Math.max(0, Math.min(1, floorRaw)) : 0.5;
    return { name: ($("#mfName").value || "").trim() || "KEV / EPSS watch", type: "kev-epss", config: { epssFloor }, intervalMs, channels };
  }
  // A pasted URL ("https://site.com/path"), host:port or *.wildcard is reduced to its hostname;
  // the CT lookup finds nothing for anything else and the monitor would sit at "0 open".
  const raw = ($("#mfDomains").value || "").split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
  const domains = [], bad = [];
  for (const x of raw) { const h = hostOf(x); if (h) { if (!domains.includes(h)) domains.push(h); } else bad.push(x); }
  if (S.kind === "email-posture") return { bad, name: ($("#mfName").value || "").trim() || "Email and DNS watch", type: "email-posture", config: { domains }, intervalMs, channels };
  if (S.kind === "web-posture") return { bad, name: ($("#mfName").value || "").trim() || "Website watch", type: "web-posture", config: { domains }, intervalMs, channels };
  if (S.kind === "domain-expiry") return { bad, name: ($("#mfName").value || "").trim() || "Domain registration watch", type: "domain-expiry", config: { domains, warnDays: Math.max(1, Math.min(365, Number($("#mfWarn").value) || 30)) }, intervalMs, channels };
  return {
    bad,
    name: ($("#mfName").value || "").trim() || "Certificate monitor",
    type: "cert-expiry",
    config: { domains, warnDays: Math.max(1, Math.min(365, Number($("#mfWarn").value) || 21)) },
    intervalMs,
    channels,
  };
}

async function saveMonitor(slot) {
  if (S.busy) return;
  const mon = readForm(slot);
  if (mon.bad && mon.bad.length) { toast("Not a domain name: " + mon.bad.slice(0, 3).join(", ") + (mon.bad.length > 3 ? " and " + (mon.bad.length - 3) + " more" : "") + ". Use hostnames such as test.darknode.ai.", "warn"); return; }
  delete mon.bad;
  if (mon.type !== "kev-epss" && !mon.config.domains.length) { toast("Add at least one domain.", "warn"); return; }
  if (isFree() && mon.config.domains && mon.config.domains.length > 1) { toast("The Free plan watches one domain. Keep one domain, or request an upgrade under Plans to watch more.", "warn"); return; }
  if (mon.channels[0] && mon.channels[0].type !== "email" && mon.channels[0].type && !mon.channels[0].url) { toast("Add the incoming webhook URL for this channel.", "warn"); return; }
  S.busy = true;
  try { await monitorApi({ op: "upsert", monitor: mon }); toast("Monitor saved.", "ok"); S.adding = false; await load(); }
  catch (e) { toast(e.message || "Could not save.", "error"); }
  finally { S.busy = false; }
}

async function testChannel(slot) {
  const mon = readForm(slot);
  if (!mon.channels.length || (mon.channels[0].type !== "email" && !mon.channels[0].url)) { toast("Add a channel URL to test.", "warn"); return; }
  const deckUrl = location.origin + location.pathname + "#monitors";
  const mail = mon.channels[0].type === "email";
  try {
    const r = await monitorApi({ op: "test", channel: mon.channels[0], deckUrl });
    toast(r.ok ? (mail ? "Test email sent to " + (r.to || "your account address") + "." : "Test alert sent.")
      : "Delivery failed" + (r.error ? ": " + r.error : r.status ? " (HTTP " + r.status + ")" : "") + (mail ? "" : ". Check the URL."), r.ok ? "ok" : "error");
    if (mail) load(); // the delivery log shows the attempt
  }
  catch (e) { toast(e.message || "Test failed.", "error"); }
}

// Turn the Free watch off or on: pause or resume every monitor in it.
// A watch set up before a check type existed gets the missing ones, same domain, same email alerts.
async function addWatchChecks(fw) {
  if (!fw || S.busy || !fw.missing.length) return;
  S.busy = true;
  try {
    for (const t of fw.missing) await monitorApi({ op: "upsert", monitor: watchMonitor(t, fw.domain) });
    toast("Added to the watch on " + fw.domain + ". The first check runs within a few minutes.", "ok");
  } catch (e) { toast(e.message || "Could not add the checks.", "error"); }
  finally { S.busy = false; await load(); }
}

async function toggleWatch(fw) {
  if (!fw || S.busy) return;
  const paused = !fw.paused;
  S.busy = true;
  try {
    for (const m of fw.list) if (!!m.paused !== paused) await monitorApi({ op: "pause", id: m.id, paused });
    toast(paused ? "Watch on " + fw.domain + " turned off. No alerts are sent until you turn it on." : "Watch on " + fw.domain + " turned on.", "ok");
  } catch (e) { toast(e.message || "Could not update the watch.", "error"); }
  finally { S.busy = false; await load(); }
}

async function act_run(id) {
  toast("Running monitor…");
  try { await monitorApi({ op: "run", id, deckUrl: location.origin + location.pathname + "#monitors" }); await load(); toast("Run complete.", "ok"); }
  catch (e) { toast(e.message || "Run failed.", "error"); }
}
async function act_pause(id, row) {
  // Toggle against the authoritative record, not rendered markup — reading row.innerHTML
  // inverted the state for any markup change or a monitor whose text contained "Paused".
  const mon = ((S.data && S.data.monitors) || []).find((m) => m.id === id);
  const paused = !(mon && mon.paused);
  try { await monitorApi({ op: "pause", id, paused }); await load(); }
  catch (e) { toast(e.message || "Could not update.", "error"); }
}
async function act_del(id, row) {
  const name = (row.querySelector(".mon-name") || {}).textContent || "this monitor";
  // Fail closed: if the confirm modal is unavailable, do NOT delete (the old `: true`
  // fallback deleted with no confirmation). No native dialogs per the UI rules.
  if (!window.dnConfirm) { toast("Confirmation unavailable — monitor not deleted.", "error"); return; }
  const ok = await window.dnConfirm("Delete " + name + "? This stops its scheduled checks.");
  if (!ok) return;
  try { await monitorApi({ op: "delete", id }); await load(); toast("Monitor deleted.", "ok"); }
  catch (e) { toast(e.message || "Could not delete.", "error"); }
}
