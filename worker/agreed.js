// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
//
// What may go to Google's free Gemini service, enforced here because old clients don't ask.
// A tool or integration result is passed on only with the "user agreed" marker,
// toolResult.gemini === true, which the website sends since v2026.12.29 and the desktop app since
// 2.56.2. Desktop apps up to 2.56.1 sent results, file contents included, and a Security Graph
// summary inside the system prompt, without asking.

// The desktop home chat sends plain messages; its results are known by their first line.
const APP_RESULT = /^Tool result for (\S+):\n/;
// Old clients put the summary last in their system prompt. Now it is an attachment the user adds.
const GRAPH = /\n\n## Current Security Context\n[\s\S]*$/;

function heldName(m) {
  const r = m.toolResult;
  if (r && r.gemini === true) return "";
  if (r) return r.ok === false ? "" : String(r.name || "tool").slice(0, 60); // a refusal or an error holds no data
  const x = m.role === "user" && APP_RESULT.exec(String(m.content || ""));
  return x ? x[1].slice(0, 60) : "";
}

export const agreedOnly = (messages) => (Array.isArray(messages) ? messages : []).filter(Boolean).map((m) => {
  if (m.role === "system") return { ...m, content: String(m.content || "").replace(GRAPH, "") };
  const name = heldName(m);
  return name ? { role: m.role, content: "The " + name + " result was not shared with this model, because this version of Darknode does not ask the user before sending results to Google. Do not run it again. Tell the user to update the Darknode desktop app to 2.56.2 or later, or to reload the website." } : m;
});
