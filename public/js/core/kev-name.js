// One display name for a KEV entry. CISA often repeats the vendor in the product field
// ("Acronis" / "Acronis Backup", "Grafana" / "Grafana"); say it once. Shared by the Deck home
// and the weekly digest email (worker/digest.js).
export function kevName(vendor, product) {
  const v = String(vendor || "").trim(), p = String(product || "").trim();
  if (!v || !p) return v || p;
  const lv = v.toLowerCase(), lp = p.toLowerCase();
  // Whole words only: "Go" / "Google Chrome" keeps both.
  const starts = lp === lv || (lp.startsWith(lv) && !/[\p{L}\p{N}]/u.test(p.slice(v.length)[0]));
  return starts ? p : v + " " + p;
}
