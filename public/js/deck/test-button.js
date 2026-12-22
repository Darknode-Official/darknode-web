// The "Send test" button on the email cards in Settings (weekly digest, monthly summary).
// The server allows one test per 10 minutes and reports what is left of that as testWait (ms),
// so the button stays off until another test can really be sent, including after Settings is
// reopened or the email is switched off and on.
const WAIT = 10 * 60000; // used only if the server's reply does not carry testWait

// send() posts the test, load() reads the setting again. -> { set(ready, testWait) }
export function testButton(tb, st, { send, load, now = Date.now, later = setTimeout }) {
  let ready = false, sending = false, until = 0, seq = 0;
  const paint = () => {
    const waiting = until > now();
    tb.disabled = !ready || sending || waiting;
    tb.textContent = sending ? "Sending" : ready && waiting ? "Sent" : "Send test";
  };
  const hold = (ms, done) => {
    const my = ++seq; // a newer wait replaces this one
    until = ms > 0 ? now() + ms : 0;
    paint();
    if (until) later(() => { if (my !== seq) return; until = 0; paint(); if (done) done(); }, ms);
  };
  tb.onclick = () => {
    if (tb.disabled) return;
    sending = true; paint();
    return send().then((r) => {
      sending = false; hold(r && r.testWait > 0 ? r.testWait : WAIT);
      st.textContent = "Test sent to " + r.to + ". Check your inbox (and spam folder).";
    }).catch((e) => {
      sending = false; paint();
      st.textContent = String((e && e.message) || "Could not send the test.");
      // Sent from another tab or device: ask how long is left.
      if (e && e.status === 429) return load().then((d) => hold((d && d.testWait) || 0)).catch(() => {});
    });
  };
  return {
    // After loading or saving the setting. testWait is left out when only `ready` changed.
    set(isReady, testWait) {
      ready = !!isReady;
      if (testWait === undefined) return paint();
      const before = st.textContent;
      hold(testWait, () => { if (st.textContent === note) st.textContent = before; });
      const note = "A test was sent a few minutes ago. You can send another at " + new Date(until).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }) + ".";
      if (ready && testWait > 0) st.textContent = note;
    },
  };
}
