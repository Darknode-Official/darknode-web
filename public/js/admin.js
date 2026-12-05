// Owner helpers shared with auth.js. The owner's page itself is the Deck's Owner scene
// (deck/owner.js, at /owner); the old console Admin page is archived in
// github.com/Darknode-Official/unused-stuff (owner-console/).
import { db } from "/js/firebase.js?v=20261021a";
import { doc, getDoc } from "https://www.gstatic.com/firebasejs/12.17.0/firebase-firestore.js";

// Read the access-control doc (stored at settings/whitelist for history). It carries a
// `banned` list; auth.js denies only those emails. Everyone else is allowed. The legacy
// `emails`/`enforce` allow-list fields are left untouched but are no longer enforced.
export async function getWhitelist() {
  try { const s = await getDoc(doc(db, "settings", "whitelist")); return s.exists() ? s.data() : { emails: [], enforce: false, banned: [] }; }
  catch (_) { return { emails: [], enforce: false, banned: [] }; }
}

// The Deck launcher lives in its own module so every signed-in user can load it.
import { openDeck, closeDeck } from "/js/deck/launch.js?v=20261030d";
export { openDeck, closeDeck };

// An old /admin link opened as a page (not through the Deck, which routes it to /owner).
export function renderAdmin(main) {
  main.innerHTML = '<div class="panel" style="margin:24px"><h2 class="pg-h2">The owner page has moved</h2><p class="muted">It is in the Deck now, under Owner.</p><p><a class="btn" href="/owner" target="_top">Open the Owner page</a></p></div>';
}
