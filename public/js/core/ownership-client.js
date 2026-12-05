// Proof of ownership, browser side. The tools that send many requests to a target (API Fuzzer,
// the wordlist half of Subdomain Enum) ask the Worker (worker/ownership.js) before they start.
// The user's own computer (localhost, 127.x, ::1) needs no proof. Anything else needs a DNS TXT
// record or a file on the site; ownershipPanel() shows both and checks again on request.
import { esc } from "/js/shared.js";

const proxyBase = () => { try { return String(window.DARKNODE_PROXY_URL || "").replace(/\/api\/chat$/, ""); } catch (_) { return ""; } };

export function isLoopback(raw) {
  let h = String(raw || "").trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").replace(/[/\\?#].*$/, "").replace(/^[^@]*@/, "");
  if (h[0] === "[") h = (h.match(/^\[([^\]]+)\]/) || [, h])[1];
  else if ((h.match(/:/g) || []).length === 1) h = h.replace(/:\d*$/, "");
  h = h.toLowerCase().replace(/\.$/, "").replace(/^::ffff:/, "");
  return h === "localhost" || h.endsWith(".localhost") || h === "::1" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h);
}

async function call(path, body) {
  const base = proxyBase();
  if (!base) throw new Error("Domain verification needs the cloud proxy, which this build has not configured.");
  const { auth } = await import("/js/firebase.js?v=20261021a");
  const user = (auth && auth.currentUser) || null;
  if (!user) throw new Error("Sign in to verify a domain you own.");
  const r = await fetch(base + "/api/ownership/" + path, {
    method: body ? "POST" : "GET",
    headers: { Authorization: "Bearer " + (await user.getIdToken()), ...(body ? { "Content-Type": "application/json" } : {}) },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  let j = {}; try { j = await r.json(); } catch (_) {}
  if (!r.ok && !("allow" in j) && !("ok" in j)) throw new Error(j.error || ("Verification request failed (" + r.status + ")"));
  return j;
}

// May this tool send many requests to `target`? -> { allow, scope?, domain?, reason?, howTo? }
export async function checkTarget(target) {
  if (isLoopback(target)) return { allow: true, scope: "this-machine" };
  try { return await call("check", { target: String(target || "") }); }
  catch (e) { return { allow: false, reason: e.message }; }
}
export const verifyDomain = (domain) => call("verify", { domain });
export const listVerified = () => call("list");
export const removeVerified = (domain) => call("remove", { domain });
// The account's scan log: checks made through the fetch proxy, newest first (worker/scan-log.js).
export const scanLog = () => call("scanlog");

// Render the refusal with both ways to prove ownership and a "Check again" button.
// onVerified() runs once the proof is found.
export function ownershipPanel(el, res, onVerified) {
  const h = res && res.howTo;
  const row = (label, value) => '<div style="margin:6px 0"><div style="color:var(--mut);font-size:.75rem;margin-bottom:2px">' + label + '</div>' +
    '<div style="display:flex;gap:8px;align-items:center"><code style="flex:1;min-width:0;font-family:var(--mono,monospace);font-size:.78rem;word-break:break-all;padding:4px 6px;border:1px solid var(--line);border-radius:6px">' + esc(value) + '</code>' +
    '<button type="button" class="btn sm ghost" data-own-copy="' + esc(value) + '">Copy</button></div></div>';
  el.innerHTML = '<div class="own-panel" role="alert" style="border:1px solid var(--line);border-left:3px solid var(--warn);border-radius:8px;padding:12px 14px;margin:10px 0">' +
    '<div style="font-weight:600;margin-bottom:4px">Prove you own this first</div>' +
    '<p style="margin:0 0 8px;color:var(--mut);font-size:.82rem">' + esc(res && res.reason || "This target is not verified.") +
    ' This tool sends many requests, so it only runs against your own computer or a domain you have proven you control.</p>' +
    (h ? '<div style="font-size:.82rem;font-weight:600;margin-top:6px">Option 1: DNS record (covers every subdomain)</div>' + row("Type", "TXT") + row("Name", h.dns.name) + row("Value", h.dns.value) +
      '<div style="font-size:.82rem;font-weight:600;margin-top:10px">Option 2: file on the site (this host only)</div>' + row("URL", h.file.url) + row("Content", h.file.content) +
      '<div style="display:flex;gap:8px;align-items:center;margin-top:10px"><button type="button" class="btn sm" data-own-verify>Check again</button>' +
      '<span data-own-status style="font-size:.8rem;color:var(--mut)">DNS changes can take a few minutes to show up.</span></div>' : "") +
    '</div>';
  el.querySelectorAll("[data-own-copy]").forEach((b) => b.addEventListener("click", () => {
    try { navigator.clipboard.writeText(b.getAttribute("data-own-copy")); b.textContent = "Copied"; setTimeout(() => { b.textContent = "Copy"; }, 1200); } catch (_) {}
  }));
  const btn = el.querySelector("[data-own-verify]"), status = el.querySelector("[data-own-status]");
  if (btn && h) btn.addEventListener("click", async () => {
    btn.disabled = true; status.textContent = "Looking for the record or file...";
    try {
      const v = await verifyDomain(h.domain);
      if (v.ok) { status.textContent = "Verified by " + (v.method === "dns" ? "DNS record" : "file") + "."; el.innerHTML = ""; if (onVerified) onVerified(v); return; }
      status.textContent = v.reason || "Not found yet.";
    } catch (e) { status.textContent = e.message; }
    btn.disabled = false;
  });
}
