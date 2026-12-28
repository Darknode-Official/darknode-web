// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
//
// Emails the owner when the day's Claude or Gemini spending nears its cap (spend.js). Goes to
// every verified account with the admin claim, like upgrade-alert.js. Throws when it could not
// send, so the caller tries again on a later message.
import { FROM, googleToken, resend } from "./digest.js";
import { listAuthAccounts } from "./admin-users.js";
import { ownerRow } from "./upgrade-alert.js";

const usd = (micros) => "$" + (micros / 1e6).toFixed(2);

export function buildSpendAlert({ family, spent, cap, day }) {
  const name = family === "claude" ? "Claude" : "Gemini", setting = family === "claude" ? "CLAUDE_DAILY_USD" : "GEMINI_DAILY_USD";
  const pct = Math.floor((spent / cap) * 100);
  const subject = name + " spending is at " + pct + "% of today's limit";
  const lines = [
    "Darknode has used about " + usd(spent) + " of the " + usd(cap) + " daily limit for " + name + " (" + day + ", UTC).",
    "At the limit, " + name + " stops for everyone until midnight UTC and users see a message saying so. A long question can be refused a little earlier, when it might not fit in what is left.",
    "To raise the limit, change " + setting + " in worker/wrangler.toml and deploy the Worker.",
    "This is an estimate from the token counts " + (family === "claude" ? "Anthropic" : "Google") + " reports. Your bill there is the exact figure.",
  ];
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${subject}</title></head><body style="margin:0;padding:28px;background:#f7f7f4;font:15px/1.55 -apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1d1c1a">${lines.map((l) => `<p style="max-width:560px;margin:0 0 14px">${l}</p>`).join("")}</body></html>`;
  return { subject, html, text: lines.join("\n\n") };
}

export async function sendSpendAlert(env, info) {
  if (!(env.FIREBASE_SA && env.RESEND_KEY && env.FIREBASE_PROJECT_ID)) throw new Error("email is not configured");
  const { users } = await listAuthAccounts(env, await googleToken(env), fetch, 800, ownerRow);
  const to = users.filter((u) => u.admin && u.email && u.emailVerified && !u.disabled).map((u) => u.email);
  if (!to.length) throw new Error("no verified admin account");
  await resend(env, "/emails", { from: FROM, to, ...buildSpendAlert(info) });
}
