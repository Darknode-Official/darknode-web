// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
//
// Shown next to every box that sends text to Gemini. Darknode's Gemini key is on Google's free
// tier, whose terms let Google use what is sent and let reviewers read it
// (ai.google.dev/gemini-api/terms, "Unpaid Services"). Once the key's project is on a paid plan
// this stops being true: remove this file, its uses, and the same wording in legal.js, docs.js
// and landing.js.
export const GEMINI_NOTICE = "Google may use what you send to Gemini to improve its products, and its reviewers may read it. Don't enter passwords, customer data or anything confidential.";

// Results from connected integrations reach Gemini only when the user agreed to that for the
// lookup (webai.js askPermission marks it). One fetched while another model was chosen is held back.
export const forGemini = (m) => (m.toolResult && m.toolResult.ok && !m.toolResult.gemini)
  ? { role: m.role, content: "The result of an earlier " + m.toolResult.providerName + " lookup was not shared with this model." } : m;
