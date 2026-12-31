// How old a saved threat feed is. The files under /data/feeds are refreshed with each
// release (docs/RELEASE.md), not on a schedule, so every view that uses one shows its real
// "updated" date, and warns once it is more than a week old.
const MAX_DAYS = 7;

// { day: "2026-12-30", days: 3, old: false }. A missing or unreadable date counts as old.
export function feedAge(updated, now = Date.now()) {
  const t = Date.parse(updated || "");
  if (!Number.isFinite(t)) return { day: "", days: null, old: true };
  return { day: new Date(t).toISOString().slice(0, 10), days: Math.max(0, Math.floor((now - t) / 864e5)), old: now - t > MAX_DAYS * 864e5 };
}

// "" while the feed is recent, else "103 days old, so newer entries may be missing".
export function feedWarnText(updated, now) {
  const a = feedAge(updated, now);
  return !a.old ? "" : a.days === null ? "date unknown, so newer entries may be missing" : a.days + " days old, so newer entries may be missing";
}

// The same as HTML, with a leading space. Holds no text from the feed itself.
export function feedWarn(updated, now) {
  const w = feedWarnText(updated, now);
  return w ? ` <b class="dn-feed-old" style="color:var(--warn,#8a6314)">${w[0].toUpperCase() + w.slice(1)}.</b>` : "";
}

// Puts `text` in an element, followed by the warning when the feed is old.
export function setFeedText(el, text, updated) {
  el.textContent = text;
  el.insertAdjacentHTML("beforeend", feedWarn(updated));
}
