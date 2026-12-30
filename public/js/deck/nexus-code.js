// Settings > Nexus CLI: a one-time code that signs Nexus in on this person's computer as
// this account (worker/cli-login.js). The code works once, for five minutes, and is shown
// only here; a new one cancels the last.
import { api } from "/js/core/api.js";

export const group4 = (code) => String(code).replace(/(.{4})(?=.)/g, "$1-");
const loginLine = (code) => "/login " + group4(code);

export const nexusCardHtml = (icon, signedIn) => `<div class="dk-ovp" id="dkNexus">
  <h2>${icon} Nexus CLI</h2>
  <div class="dk-setrow">
    <div class="m"><div class="t">Sign in to Nexus</div><div class="s">${signedIn
      ? "Connects Nexus on your computer to this account, so <code>darknode mcp</code> offers the tools in your plan. Create a code, then paste the line into Nexus. It works once, for 5 minutes."
      : "You need an account to connect Nexus. Nexus itself also works without signing in."}</div></div>
    ${signedIn ? '<button class="dk-settog" id="dkNxNew">Create code</button>' : ""}
  </div>
  <div class="dk-setrow" id="dkNxRow" hidden>
    <div class="m"><div class="t"><code id="dkNxLine" style="font-size:14px;user-select:all"></code></div><div class="s" id="dkNxSt" role="status"></div></div>
    <button class="dk-settog" id="dkNxCopy">Copy</button>
  </div>
</div>`;

export function wireNexusCard(el, { toast, call = api, now = Date.now, tick = setInterval, untick = clearInterval, copy = (t) => navigator.clipboard.writeText(t) }) {
  const btn = el.querySelector("#dkNxNew"); if (!btn) return;
  const row = el.querySelector("#dkNxRow"), line = el.querySelector("#dkNxLine"), st = el.querySelector("#dkNxSt"), cp = el.querySelector("#dkNxCopy");
  let timer = null;
  const clear = (msg) => { if (timer !== null) untick(timer); timer = null; line.textContent = ""; cp.hidden = true; st.textContent = msg; };
  btn.onclick = async () => {
    btn.disabled = true; btn.textContent = "Creating";
    try {
      const r = await call("/api/account/cli-code", { method: "POST", body: {}, failed: "Could not create a code" });
      const end = now() + r.expiresIn * 1000;
      clear(""); row.hidden = false; cp.hidden = false;
      line.textContent = loginLine(r.code);
      const paint = () => {
        const s = Math.ceil((end - now()) / 1000);
        if (s <= 0 || !line.isConnected) return clear("That code has expired. Create a new one.");
        st.textContent = "Treat it like a password. Expires in " + Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0") + ".";
      };
      paint(); timer = tick(paint, 1000);
    } catch (e) { row.hidden = false; clear(String((e && e.message) || "Could not create a code")); }
    finally { btn.disabled = false; btn.textContent = "Create code"; }
  };
  cp.onclick = async () => { try { await copy(line.textContent); toast("Copied. Paste it into Nexus."); } catch (_) { toast("Copy failed. Select the line and copy it.", "error"); } };
}
