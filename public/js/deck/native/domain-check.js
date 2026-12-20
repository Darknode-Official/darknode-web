// Copyright (c) 2026 Darknode-Official. All rights reserved.
// Native Domain Check: live transport, header, email-auth, certificate and disclosure
// checks. Personal = one domain; Enterprise = a saved portfolio graded side by side
// (mode "portfolio"). Graded by check/domain-check.js, the same engine as the Deck home
// and the public /check page, so a domain has one grade everywhere it is shown.

import { runDomainCheck, GROUPS, domainCheckFindings, domainCheckHeld } from "/js/check/domain-check.js";
import { cleanDomain, validDomain } from "/js/dataprotect/posture-collect.js?v=20261029e";
import { attachSinkButton } from "/js/core/sink.js";
import { esc, toast, GRADE_C, recordRun, readList, writeList, pool, download } from "./ui.js";
import { parseDomains } from "/js/dataprotect/tls-engine.js?v=20261029e";
import { supplierCap, spoofState, SPOOF, supplierCsv, rankSuppliers } from "../supplier-check.js?v=1";

const ST = { pass: ["#2f9e56", "Pass"], warn: ["#b58100", "Warn"], fail: ["#b00020", "Fail"], info: ["#2f7d9e", "Info"], na: ["#8a93a6", "N/A"] };
const level = (res) => (res.grade === "A" || res.grade === "B" ? "good" : res.grade === "C" || res.score == null ? "warn" : "bad"); // N/A (nothing assessable) is not a D or F

const GROUP_LABEL = Object.fromEntries(GROUPS.map((g) => [g.id, g.label]));
const SHOWN = new Set(["pass", "warn", "fail"]); // error / pending / na are shown as N/A and not graded

// A check/domain-check.js result, shaped for this tab's report and the portfolio table.
export function toReport(r) {
  const categories = GROUPS.map((g) => {
    const cs = r.checks.filter((c) => c.group === g.id), graded = cs.filter((c) => c.points != null);
    const possible = graded.reduce((n, c) => n + c.weight, 0), earned = graded.reduce((n, c) => n + c.points, 0);
    return { label: g.label, score: possible ? Math.round((100 * earned) / possible) : null,
      checks: cs.map((c) => ({ name: c.label, status: SHOWN.has(c.status) ? c.status : "na", detail: c.detail || "", advice: c.fix || "" })) };
  }).filter((g) => g.checks.length);
  const topActions = ["fail", "warn"].flatMap((st) => r.checks.filter((c) => c.status === st))
    .map((c) => ({ name: c.label, category: GROUP_LABEL[c.group] || c.group, advice: c.fix || "" }));
  const n = r.counts || {};
  return { domain: r.domain, grade: r.grade, score: r.score, counts: { pass: n.pass || 0, warn: n.warn || 0, fail: n.fail || 0 }, categories, topActions, raw: r };
}

async function grade(domain) {
  return toReport(await runDomainCheck(domain));
}

function reportHTML(res, { personal, supplier }) {
  const gc = GRADE_C[res.grade] || "#667085";
  const cats = res.categories.map((cat) => {
    const sc = cat.score == null ? "not assessed" : cat.score + " / 100";
    const col = cat.score == null ? "var(--ns-mut)" : cat.score >= 80 ? "#2f9e56" : cat.score >= 50 ? "#b58100" : "#b00020";
    return `<div class="ns-cat"><h3>${esc(cat.label)}<span class="s" style="color:${col}">${sc}</span></h3>${cat.checks.map((c) => `
      <div class="ns-check ${c.status}"><span class="ns-pill" style="background:${(ST[c.status] || ST.na)[0]}">${(ST[c.status] || ST.na)[1]}</span>
      <div><div class="n">${esc(c.name)}</div><div class="d">${esc(c.detail)}</div>${c.advice && c.status !== "pass" ? `<div class="a">${esc(c.advice)}</div>` : ""}</div></div>`).join("")}</div>`;
  }).join("");
  const fixes = res.topActions.length
    ? `<ol style="margin:6px 0 0;padding-left:20px">${res.topActions.map((a) => `<li style="margin:5px 0"><b>${esc(a.name)}</b> <span style="color:var(--ns-mut)">(${esc(a.category)})</span>. ${esc(a.advice || "")}</li>`).join("")}</ol>`
    : `<p style="color:#2f9e56;font-weight:700;margin:6px 0 0">Nothing failing or warning. ${personal ? "Your" : "This"} domain has a strong external posture.</p>`;
  return `
  <div class="ns-card">
    <div class="ns-score">
      <div class="ns-ring" style="--g:${gc};--p:${res.score == null ? 0 : res.score}"><div class="in">${esc(res.grade)}</div></div>
      <div style="flex:1;min-width:220px">
        <div style="font-size:18px;font-weight:800">${esc(res.domain)}</div>
        <div style="color:var(--ns-mut);font-size:13px">Score ${res.score == null ? "n/a" : res.score + " / 100"} &middot; ${res.counts.fail} failing &middot; ${res.counts.warn} warnings &middot; ${res.counts.pass} passing</div>
        <div class="ns-row" data-act></div>
      </div>
    </div>
    ${supplier ? spoofLine(res) : ""}<h2 style="font-size:15px;margin:16px 0 0">${personal ? "What to fix first" : supplier ? "What to ask them to fix" : "Priority remediation"}</h2>${fixes}
    <div class="ns-note">Reads only publicly observable signals (HTTP headers, DNS, certificate transparency, security.txt). An external indicator, not a penetration test or audit.</div>
  </div>${cats}`;
}

function wireReport(box, res, { sink = true } = {}) {
  const act = box.querySelector("[data-act]");
  const j = document.createElement("button"); j.className = "ns-btn ghost sm"; j.textContent = "Export JSON";
  j.onclick = () => download("domain-check-" + res.domain + ".json", JSON.stringify(res.raw, null, 2));
  act.appendChild(j);
  if (!sink) return; // a supplier's problems are theirs to fix, not findings in your workspace
  // same source and finding ids as the home's check, so a re-check merges instead of duplicating
  attachSinkButton(act, () => ({ findings: domainCheckFindings(res.raw), held: domainCheckHeld(res.raw) }), "domaincheck", { dataset: "domaincheck " + res.domain });
}

const SPOOF_C = { blocked: "#2f9e56", weak: "#b58100", open: "#b00020", unknown: "#8a93a6" };
const spoofPill = (raw) => { const k = spoofState(raw); return `<span class="ns-pill" style="background:${SPOOF_C[k]}" title="${esc(SPOOF[k].note)}">${esc(SPOOF[k].label)}</span>`; };
function spoofLine(res) {
  const k = spoofState(res.raw);
  return `<p style="margin:14px 0 0"><b>Forged mail from ${esc(res.domain)}:</b> ${spoofPill(res.raw)} ${esc(SPOOF[k].note)}${k === "blocked" ? "" : " Confirm any change of bank details with this supplier by phone, on a number you already have."}</p>`;
}

export function mount(el, { space, mode, tier }) {
  if (mode === "suppliers") return mountSuppliers(el, space, tier);
  const personal = mode !== "portfolio";
  if (personal) {
    el.innerHTML = `
      <div class="ns-card"><h2>Check your domain</h2>
        <p class="ns-sub">Grades the website and email setup of a domain you own: HTTPS, security headers, SPF / DKIM / DMARC, certificate health and a security contact. Takes about 10 seconds.</p>
        <div class="ns-form"><input class="ns-in" id="nsDcIn" aria-label="Domain to check" placeholder="yourdomain.com" autocomplete="off" spellcheck="false"><button class="ns-btn" id="nsDcGo">Check domain</button></div>
        <p class="ns-help">Only public signals are read. Nothing intrusive is sent to the site.</p></div>
      <div id="nsDcOut"></div>`;
    const inp = el.querySelector("#nsDcIn"), btn = el.querySelector("#nsDcGo"), out = el.querySelector("#nsDcOut");
    const run = async () => {
      if (btn.disabled) return; // a check is running: Enter or a deep link must not start a second one that races it
      const d = cleanDomain(inp.value.trim().replace(/^\*\./, "")); // *.example.com, as copied from a certificate, is checked as example.com (as in the portfolio)
      if (!validDomain(d)) { toast("Enter a domain like yourdomain.com"); return; }
      btn.disabled = true; out.innerHTML = `<div class="ns-card"><span class="ns-spin"></span>Running live checks against <b>${esc(d)}</b>...</div>`;
      let why = "";
      const res = await grade(d).catch((e) => { why = (e && e.message) || ""; return null; });
      btn.disabled = false;
      if (!res) { out.innerHTML = `<div class="ns-card"><b>Could not reach ${esc(d)}.</b><p class="ns-help">${esc(why || "It did not answer over HTTP or HTTPS.")} Check the spelling and try again.</p></div>`; return; }
      out.innerHTML = reportHTML(res, { personal: true }); wireReport(out, res);
      recordRun(space, { tool: "domain", target: d, summary: "Grade " + res.grade + " (" + res.counts.fail + " failing)", level: level(res), score: res.score, grade: res.grade, fail: res.counts.fail, warn: res.counts.warn });
    };
    btn.onclick = run; inp.onkeydown = (e) => { if (e.key === "Enter") run(); };
    return { run: (d) => { if (btn.disabled) return; inp.value = d; run(); } }; // busy: the box must keep showing the domain being checked
  }

  el.innerHTML = `
    <div class="ns-card"><h2>Domain portfolio<span class="r" id="nsPfCount"></span></h2>
      <p class="ns-sub">Grade every public domain the organization owns in one pass and rank them by risk. The list is saved in this browser so you can re-run it.</p>
      <textarea class="ns-ta" id="nsPfIn" aria-label="Domains to grade" style="min-height:96px" placeholder="One domain per line" spellcheck="false"></textarea>
      <div class="ns-row"><button class="ns-btn" id="nsPfGo">Grade portfolio</button><button class="ns-btn ghost" id="nsPfCsv" disabled>Export CSV</button><button class="ns-btn ghost" id="nsPfLoad" hidden></button><span class="ns-help" id="nsPfSt" style="margin:0"></span></div>
      <p class="ns-help">Up to 50 domains, 3 at a time. Only public signals are read.</p></div>
    <div id="nsPfOut"></div><div id="nsPfDet"></div>`;
  const ta = el.querySelector("#nsPfIn"), go = el.querySelector("#nsPfGo"), csv = el.querySelector("#nsPfCsv"), st = el.querySelector("#nsPfSt"), out = el.querySelector("#nsPfOut"), det = el.querySelector("#nsPfDet");
  const cnt = () => { const n = parseDomains(ta.value).length; el.querySelector("#nsPfCount").textContent = n ? n + " domain" + (n === 1 ? "" : "s") : ""; };
  ta.oninput = cnt; cnt();
  // the box starts empty on every load; the saved portfolio comes back only on request
  const load = el.querySelector("#nsPfLoad");
  const loadPaint = () => { const n = readList(space, "domains").length; load.hidden = !n || !!ta.value.trim(); load.textContent = "Load saved list (" + n + ")"; };
  load.onclick = () => { ta.value = readList(space, "domains").join("\n"); cnt(); loadPaint(); };
  ta.addEventListener("input", loadPaint); loadPaint();
  let results = [];
  const table = () => {
    const rows = results.filter(Boolean).slice().sort((a, b) => (a.res ? a.res.score ?? 101 : -1) - (b.res ? b.res.score ?? 101 : -1));
    out.innerHTML = `<div class="ns-card"><h2>Ranked by risk<span class="r">worst first</span></h2><div class="ns-scroll"><table class="ns-tbl">
      <thead><tr><th>Grade</th><th>Domain</th><th>Score</th><th>Failing</th><th>Warnings</th><th>Top issue</th><th></th></tr></thead><tbody>
      ${rows.map((r) => r.res ? `<tr><td><span class="ns-grade" style="background:${GRADE_C[r.res.grade] || "#667085"}">${esc(r.res.grade)}</span></td><td><b>${esc(r.domain)}</b></td><td>${r.res.score ?? "n/a"}</td><td style="color:#b00020;font-weight:700">${r.res.counts.fail}</td><td style="color:#b58100;font-weight:700">${r.res.counts.warn}</td><td>${esc(r.res.topActions[0] ? r.res.topActions[0].name : "None")}</td><td><button class="ns-btn ghost sm" data-d="${esc(r.domain)}">Details</button></td></tr>`
        : `<tr><td><span class="ns-grade" style="background:#8a93a6">?</span></td><td><b>${esc(r.domain)}</b></td><td colspan="5" style="color:var(--ns-mut)">${r.pending ? '<span class="ns-spin"></span>Checking...' : esc(r.why || "Unreachable over HTTP and HTTPS")}</td></tr>`).join("")}
      </tbody></table></div></div>`;
    out.querySelectorAll("[data-d]").forEach((b) => b.onclick = () => {
      const r = results.find((x) => x && x.domain === b.dataset.d); if (!r || !r.res) return;
      det.innerHTML = reportHTML(r.res, { personal: false }); wireReport(det, r.res); det.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  };
  go.onclick = async () => {
    // same normalisation as the single check (www. dropped), so a pasted www.x.com grades x.com
    const all = [...new Set(parseDomains(ta.value).map(cleanDomain).filter(validDomain))], list = all.slice(0, 50); // www.com is "com" once www. is dropped: not a domain to grade
    if (!list.length) { toast("Add at least one domain"); return; }
    const junk = [...new Set(ta.value.split(/[\n,;]+/).map((t) => t.trim()).filter((t) => t && !parseDomains(t).map(cleanDomain).some(validDomain)))];
    const skipped = (all.length > 50 ? "Checking the first 50; " + (all.length - 50) + " more are over the limit. " : "") + (junk.length ? "Skipped " + junk.length + " that " + (junk.length === 1 ? "is" : "are") + " not a domain name: " + junk.slice(0, 5).join(", ") + (junk.length > 5 ? ", ..." : "") + ". " : "");
    writeList(space, "domains", all); det.innerHTML = ""; // the whole list stays saved, not just the part checked
    go.disabled = true; csv.disabled = true;
    results = list.map((domain) => ({ domain, pending: true })); table();
    let done = 0;
    await pool(list, 3, (d) => grade(d), (res, i) => {
      results[i] = res && !res.error ? { domain: list[i], res } : { domain: list[i], res: null, why: res && res.error }; done++; st.textContent = skipped + done + " / " + list.length + " checked"; table();
    });
    go.disabled = false; csv.disabled = false;
    const graded = results.filter((r) => r.res), scored = graded.filter((r) => r.res.score != null), bad = graded.filter((r) => level(r.res) === "bad").length;
    const avg = scored.length ? Math.round(scored.reduce((a, r) => a + r.res.score, 0) / scored.length) : null; // an N/A score is left out, not counted as 0
    recordRun(space, { tool: "portfolio", target: list.length + " domains", summary: (avg == null ? (graded.length ? "No domain could be scored" : "No domain reachable") : "Average score " + avg) + ", " + bad + " graded D or F", level: bad ? "bad" : graded.some((r) => level(r.res) === "warn") ? "warn" : "good", score: avg, counts: { domains: list.length, bad } });
    for (const r of graded) recordRun(space, { tool: "domain", target: r.domain, summary: "Grade " + r.res.grade + " (" + r.res.counts.fail + " failing)", level: level(r.res), score: r.res.score, grade: r.res.grade, fail: r.res.counts.fail, warn: r.res.counts.warn });
  };
  csv.onclick = () => {
    const q = (v) => { let s = String(v == null ? "" : v); if (/^[=+@\t\r-]/.test(s) && !/^-\d+(\.\d+)?$/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; }; // a cell a spreadsheet would run as a formula is kept as text
    const lines = [["domain", "grade", "score", "failing", "warnings", "top_issue"].join(",")].concat(results.filter(Boolean).map((r) => r.res
      ? [r.domain, r.res.grade, r.res.score, r.res.counts.fail, r.res.counts.warn, r.res.topActions[0] ? r.res.topActions[0].name : ""].map(q).join(",")
      : [r.domain, "", "", "", "", "unreachable"].map(q).join(",")));
    download("domain-portfolio.csv", lines.join("\n"), "text/csv");
  };
}

// Suppliers (Personal space): the same grade for the domains of companies you pay or share
// data with, led by whether mail from them can be forged. Up to supplierCap(tier) per run.
// Kept apart from your own domains: recorded as one "suppliers" run, never as "domain" runs,
// and their problems are not saved as your findings.
function mountSuppliers(el, space, tier) {
  const cap = supplierCap(tier), free = cap < 25;
  el.innerHTML = `
    <div class="ns-card"><h2>Supplier check<span class="r" id="nsSpCount"></span></h2>
      <p class="ns-sub">Grade the domains of the companies you pay or share data with. Fake invoices and changed bank details usually arrive as mail that only looks like it comes from a supplier, so each one shows whether its domain blocks forged mail.</p>
      <textarea class="ns-ta" id="nsSpIn" aria-label="Supplier domains to check" style="min-height:96px" placeholder="One supplier domain per line" spellcheck="false"></textarea>
      <div class="ns-row"><button class="ns-btn" id="nsSpGo">Check suppliers</button><button class="ns-btn ghost" id="nsSpCsv" disabled>Export CSV</button><button class="ns-btn ghost" id="nsSpLoad" hidden></button><span class="ns-help" id="nsSpSt" style="margin:0"></span></div>
      <p class="ns-help">${free ? "The Free plan checks up to " + cap + " suppliers per run." : "Up to " + cap + " suppliers per run."} Only public signals are read; nothing is sent to the supplier.</p></div>
    <div id="nsSpOut"></div><div id="nsSpDet"></div>`;
  const $ = (id) => el.querySelector("#" + id);
  const ta = $("nsSpIn"), go = $("nsSpGo"), csv = $("nsSpCsv"), st = $("nsSpSt"), out = $("nsSpOut"), det = $("nsSpDet"), load = $("nsSpLoad");
  const cnt = () => { const n = parseDomains(ta.value).length; $("nsSpCount").textContent = n ? n + " domain" + (n === 1 ? "" : "s") : ""; };
  const loadPaint = () => { const n = readList(space, "suppliers").length; load.hidden = !n || !!ta.value.trim(); load.textContent = "Load saved list (" + n + ")"; };
  ta.oninput = () => { cnt(); loadPaint(); }; cnt(); loadPaint();
  load.onclick = () => { ta.value = readList(space, "suppliers").join("\n"); cnt(); loadPaint(); };
  let results = [];
  const table = () => {
    out.innerHTML = `<div class="ns-card"><h2>Suppliers<span class="r">forgeable mail first</span></h2><div class="ns-scroll"><table class="ns-tbl">
      <thead><tr><th>Grade</th><th>Supplier</th><th>Forged mail</th><th>Score</th><th>Failing</th><th>Top issue</th><th></th></tr></thead><tbody>
      ${rankSuppliers(results).map((r) => r.res ? `<tr><td><span class="ns-grade" style="background:${GRADE_C[r.res.grade] || "#667085"}">${esc(r.res.grade)}</span></td><td><b>${esc(r.domain)}</b></td><td>${spoofPill(r.res.raw)}</td><td>${r.res.score ?? "n/a"}</td><td style="color:#b00020;font-weight:700">${r.res.counts.fail}</td><td>${esc(r.res.topActions[0] ? r.res.topActions[0].name : "None")}</td><td><button class="ns-btn ghost sm" data-d="${esc(r.domain)}">Details</button></td></tr>`
        : `<tr><td><span class="ns-grade" style="background:#8a93a6">?</span></td><td><b>${esc(r.domain)}</b></td><td colspan="5" style="color:var(--ns-mut)">${r.pending ? '<span class="ns-spin"></span>Checking...' : esc(r.why || "Unreachable over HTTP and HTTPS")}</td></tr>`).join("")}
      </tbody></table></div></div>`;
    out.querySelectorAll("[data-d]").forEach((b) => b.onclick = () => {
      const r = results.find((x) => x && x.domain === b.dataset.d); if (!r || !r.res) return;
      det.innerHTML = reportHTML(r.res, { personal: false, supplier: true }); wireReport(det, r.res, { sink: false }); det.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  };
  go.onclick = async () => {
    if (go.disabled) return;
    const all = [...new Set(parseDomains(ta.value).map(cleanDomain).filter(validDomain))], list = all.slice(0, cap);
    if (!list.length) { toast("Add at least one supplier domain"); return; }
    const over = all.length - list.length;
    const skipped = over ? "Checking the first " + cap + "; " + over + " more " + (over === 1 ? "is" : "are") + " over the limit" + (free ? " (request an upgrade under Plans to check more)" : "") + ". " : "";
    const junk = [...new Set(ta.value.split(/[\n,;]+/).map((t) => t.trim()).filter((t) => t && !parseDomains(t).map(cleanDomain).some(validDomain)))];
    const skippedAll = skipped + (junk.length ? "Skipped " + junk.length + " that " + (junk.length === 1 ? "is" : "are") + " not a domain name: " + junk.slice(0, 5).join(", ") + (junk.length > 5 ? ", ..." : "") + ". " : "");
    writeList(space, "suppliers", all); det.innerHTML = "";
    go.disabled = true; csv.disabled = true;
    results = list.map((domain) => ({ domain, pending: true })); table();
    let done = 0;
    await pool(list, 3, (d) => grade(d), (res, i) => {
      results[i] = res && !res.error ? { domain: list[i], res } : { domain: list[i], res: null, why: res && res.error }; done++; st.textContent = skippedAll + done + " / " + list.length + " checked"; table();
    });
    go.disabled = false; csv.disabled = false;
    const graded = results.filter((r) => r.res), forge = graded.filter((r) => spoofState(r.res.raw) === "open").length, bad = graded.filter((r) => level(r.res) === "bad").length;
    recordRun(space, { tool: "suppliers", target: list.length + " supplier" + (list.length === 1 ? "" : "s"), summary: (graded.length ? forge + " can be forged in mail, " + bad + " graded D or F" : "No supplier reachable"), level: forge || bad ? "bad" : graded.length === list.length && graded.every((r) => level(r.res) === "good") ? "good" : "warn", counts: { suppliers: list.length, forge, bad } });
  };
  csv.onclick = () => download("supplier-check.csv", supplierCsv(results), "text/csv");
}
