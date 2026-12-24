// Asks the Worker to send the verification and password reset emails (worker/auth-email.js),
// whose links open on darknode.ai. If it can't be reached or refuses, Firebase sends its own.
import { auth } from "/js/firebase.js?v=20261021a";
import { sendEmailVerification, sendPasswordResetEmail } from "https://www.gstatic.com/firebasejs/12.17.0/firebase-auth.js";

const proxyBase = () => { try { return String(window.DARKNODE_PROXY_URL || "").replace(/\/api\/chat$/, ""); } catch (_) { return ""; } };

async function ask(path, headers, body) {
  try {
    const r = await fetch(proxyBase() + path, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body), signal: AbortSignal.timeout(12000) });
    return r.ok && (await r.json()).ok === true;
  } catch (_) { return false; }
}

export async function sendVerification(user) {
  let token = ""; try { token = await user.getIdToken(); } catch (_) {}
  if (token && await ask("/api/account/verify-email", { Authorization: "Bearer " + token }, {})) return;
  await sendEmailVerification(user);
}

// acs: Firebase's action code settings, used only when Firebase sends the email.
export async function sendReset(email, acs) {
  if (await ask("/api/account/reset-password", {}, { email })) return;
  await sendPasswordResetEmail(auth, email, acs);
}
