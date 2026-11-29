// Owner page retention numbers (deck/owner-stats.js) and the per-day activity record
// (core/active-days.js) that feeds them.
import { test, group, assert } from "../harness.mjs";
import { markDay, dayOf, KEEP_DAYS } from "../../public/js/core/active-days.js";
import { personOf, retention, peopleRows, weekStart, tsMs, ago, winbackStats } from "../../public/js/deck/owner-stats.js";

const NOW = Date.parse("2026-11-29T12:00:00Z");   // a Sunday
const D = 864e5;
const iso = (ms) => new Date(ms).toISOString();

group("core/active-days: markDay", () => {
  test("adds today once and reports the change", () => {
    const a = markDay([], NOW);
    assert.deepEqual(a, { days: ["2026-11-29"], changed: true });
    const b = markDay(a.days, NOW + 3600e3);
    assert.equal(b.changed, false);
    assert.deepEqual(b.days, ["2026-11-29"]);
  });
  test("drops junk, duplicates, future dates and days older than the window", () => {
    const old = dayOf(NOW - KEEP_DAYS * D);
    const { days } = markDay(["2026-11-20", "2026-11-20", "bad", 5, null, "2027-01-01", old, "2026-11-01"], NOW);
    assert.deepEqual(days, ["2026-11-01", "2026-11-20", "2026-11-29"]);
  });
  test("a non-array is treated as no history", () => {
    assert.deepEqual(markDay(undefined, NOW).days, ["2026-11-29"]);
    assert.deepEqual(markDay("2026-11-29", NOW).days, ["2026-11-29"]);
  });
  test("the window never exceeds KEEP_DAYS dates", () => {
    const all = Array.from({ length: 90 }, (_, i) => dayOf(NOW - i * D));
    const { days } = markDay(all, NOW);
    assert.equal(days.length, KEEP_DAYS);
    assert.equal(days[days.length - 1], "2026-11-29");
  });
});

group("deck/owner-stats: one person", () => {
  test("tsMs reads Timestamps, seconds, ms and strings", () => {
    assert.equal(tsMs({ toMillis: () => 5 }), 5);
    assert.equal(tsMs({ toDate: () => new Date(7) }), 7);
    assert.equal(tsMs(1700000000), 1700000000000);
    assert.equal(tsMs(1700000000000), 1700000000000);
    assert.equal(tsMs("2026-11-29T00:00:00Z"), Date.parse("2026-11-29T00:00:00Z"));
    assert.equal(tsMs(null), 0);
    assert.equal(tsMs("nope"), 0);
  });
  test("a one-visit sign-up has not returned", () => {
    const p = personOf({ createdAt: NOW - 3 * D, lastSeen: NOW - 3 * D + 600e3 }, NOW);
    assert.equal(p.days, 1);
    assert.equal(p.returned, false);
    assert.equal(p.active7, true);
  });
  test("a lastSeen a day or more after joining counts as a return (accounts older than day tracking)", () => {
    const p = personOf({ createdAt: NOW - 20 * D, lastSeen: NOW - 10 * D }, NOW);
    assert.equal(p.returned, true);
    assert.equal(p.active7, false);
  });
  test("recentDays and activeDays give the day count and the last visit", () => {
    const p = personOf({ createdAt: NOW - 30 * D, recentDays: ["2026-11-02", "2026-11-28"], activeDays: 6 }, NOW);
    assert.equal(p.days, 6);
    assert.equal(p.last, Date.parse("2026-11-28T00:00:00Z"));
    assert.equal(p.returned, true);
  });
  test("Auth-only and unverified rows", () => {
    const p = personOf({ authOnly: true, emailVerified: false, createdAt: iso(NOW - D), lastLoginAt: iso(NOW - D) }, NOW);
    assert.equal(p.verified, false);
    assert.equal(p.opened, false);
  });
});

group("deck/owner-stats: retention", () => {
  const users = [
    { uid: "o", admin: true, createdAt: NOW - 90 * D, lastSeen: NOW },
    { uid: "a", createdAt: NOW - 2 * D, lastSeen: NOW - 2 * D },                                   // once, this week
    { uid: "b", createdAt: NOW - 40 * D, recentDays: ["2026-11-27", "2026-11-29"], activeDays: 9, lastSeen: NOW - 3600e3 }, // regular
    { uid: "c", createdAt: NOW - 40 * D, lastSeen: NOW - 30 * D },                                 // came back, then left
    { uid: "d", authOnly: true, emailVerified: false, createdAt: NOW - D, lastLoginAt: NOW - D },  // never verified
  ];
  const r = retention(users, NOW);
  test("the owner is left out of every number", () => {
    assert.equal(r.total, 4);
    assert.equal(r.active1, 1);
  });
  test("totals and funnel", () => {
    assert.equal(r.new7, 2);
    assert.equal(r.returned, 2);
    assert.equal(r.active7, 3);
    assert.deepEqual(r.funnel.map((f) => f.n), [4, 3, 3, 2, 1]);
  });
  test("weekly cohorts start on Monday UTC, newest first", () => {
    assert.equal(r.cohorts.length, 8);
    assert.equal(new Date(r.cohorts[0].start).getUTCDay(), 1);
    assert.equal(r.cohorts[0].start, weekStart(NOW));
    assert.equal(r.cohorts[0].signups, 2);                // a and d joined this week
    const six = r.cohorts.find((c) => c.start <= NOW - 40 * D && NOW - 40 * D < c.start + 7 * D);
    assert.equal(six.signups, 2);
    assert.equal(six.returned, 2);
    assert.equal(six.active7, 1);
  });
  test("an empty list is all zeros", () => {
    const z = retention([], NOW);
    assert.equal(z.total, 0);
    assert.ok(z.funnel.every((f) => f.n === 0));
  });
});

group("deck/owner-stats: users table", () => {
  const users = [
    { uid: "o", admin: true, email: "owner@x.test", lastSeen: NOW },
    { uid: "a", email: "Ann@x.test", createdAt: NOW - 2 * D, lastSeen: NOW - 2 * D },
    { uid: "b", email: "bob@x.test", name: "Robert", createdAt: NOW - 40 * D, lastSeen: NOW - 30 * D },
    { uid: "d", email: "dee@x.test", authOnly: true, emailVerified: false, createdAt: NOW - D },
  ];
  const ids = (rows) => rows.map((r) => r.u.uid);
  test("most recently seen first", () => assert.deepEqual(ids(peopleRows(users, { now: NOW })), ["o", "d", "a", "b"]));
  test("filters", () => {
    assert.deepEqual(ids(peopleRows(users, { filter: "active", now: NOW })), ["o", "d", "a"]);
    assert.deepEqual(ids(peopleRows(users, { filter: "once", now: NOW })), ["d", "a"]);
    assert.deepEqual(ids(peopleRows(users, { filter: "unverified", now: NOW })), ["d"]);
    assert.deepEqual(ids(peopleRows(users, { filter: "banned", banned: ["ann@x.test"], now: NOW })), ["a"]);
  });
  test("search matches email or name, any case", () => {
    assert.deepEqual(ids(peopleRows(users, { q: "ROBERT", now: NOW })), ["b"]);
    assert.deepEqual(ids(peopleRows(users, { q: "ann@", now: NOW })), ["a"]);
  });
  test("ago", () => {
    assert.equal(ago(0, NOW), "never");
    assert.equal(ago(NOW - 30e3, NOW), "just now");
    assert.equal(ago(NOW - 5 * 3600e3, NOW), "5 h ago");
    assert.equal(ago(NOW - 3 * D, NOW), "3 d ago");
  });
});

group("owner-stats/winbackStats", () => {
  test("counts sends, opt-outs and who came back after the email", () => {
    const sentAt = NOW - 5 * D;
    const users = [{ uid: "a", createdAt: NOW - 20 * D, lastSeen: NOW - D }, { uid: "b", createdAt: NOW - 20 * D, lastSeen: NOW - 19 * D }];
    const r = winbackStats(users, [{ uid: "a", sentAt }, { uid: "b", sentAt, off: true }, { uid: "gone", sentAt }, { uid: "c", off: true }], NOW);
    assert.deepEqual(r, { sent: 3, off: 2, cameBack: 1 });
  });
});
