// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
//
// Where Darknode's Gemini key may be used. It is on Google's free tier, and Google's terms allow
// only paid use for people in the European Economic Area, the UK and Switzerland
// (ai.google.dev/gemini-api/terms, "Use Restrictions"). Every path that uses the key asks here
// first; nothing else on the site is affected. Once the key's project is on a paid plan, empty
// the list and remove the same wording from legal.js, docs.js, landing.js and core/ai-notice.js.
//
// The country is the one Cloudflare gives the connection's address. It is not stored. A VPN
// changes it, and an address with no known country is let through.
const BLOCKED = new Set((
  "AT BE BG HR CY CZ DK EE FI FR DE GR HU IE IT LV LT LU MT NL PL PT RO SK SI ES SE " + // EU
  "AX GF GP MF MQ RE YT " + // parts of Finland and France with their own codes
  "IS LI NO " + // the rest of the EEA
  "GB CH").split(" "));

export const geminiBlocked = (request) => BLOCKED.has(String((request.cf && request.cf.country) || "").toUpperCase());

// Kept under 200 characters: the assistant cuts longer errors.
export const REGION_MESSAGE = "Gemini and Smart mode are not available in the EEA, the UK or Switzerland, because Darknode uses Google's free Gemini service. Tools that don't use AI work as usual.";
