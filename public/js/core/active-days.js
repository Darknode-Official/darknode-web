// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
// Which days an account opened the Deck: the dates (UTC, no times) of the last 60 days it
// was used, kept on users/{uid} as recentDays, plus an all-time activeDays count. It is the
// only way to tell a person who came back from one who signed up once, since lastSeen is a
// single timestamp that every visit overwrites. PURE: deck/launch.js does the write.

export const KEEP_DAYS = 60;
export const dayOf = (ms) => new Date(ms).toISOString().slice(0, 10);

// markDay(recent, now) -> { days, changed }. days: the sorted, de-duplicated dates inside the
// last KEEP_DAYS, today included; changed: false when today was already recorded (no write).
export function markDay(recent, now = Date.now()) {
  const today = dayOf(now), floor = dayOf(now - (KEEP_DAYS - 1) * 864e5);
  const valid = (Array.isArray(recent) ? recent : []).filter((d) => typeof d === "string" && /^\d{4}-\d{2}-\d{2}$/.test(d) && d >= floor && d <= today);
  const days = [...new Set(valid)].sort();
  if (days.includes(today)) return { days, changed: false };
  days.push(today);
  return { days, changed: true };
}
