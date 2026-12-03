/*
 * advisories.js - single source of truth for the RedInc. Security research page.
 *
 * PUBLISH POLICY (read before editing):
 *   A report stays under coordinated-disclosure embargo until the VENDOR
 *   publishes the advisory. Flip `published` to true only after that
 *   publication. The GHSA/CVE identifiers, the advisory link and the
 *   technical summary are rendered ONLY for published entries.
 *
 *   For an embargoed entry, `embargo` controls how much is shown:
 *     "class-only" -> project + CWE + severity + status, never the route/sink (default)
 *     "count-only" -> nothing but the aggregate counter
 *
 *   `status` is the honest, current state in the maintainer's queue.
 *   `reported` is the day the report was filed with the vendor.
 */
window.ADVISORIES = [
  {
    project: "corazawaf/coraza",
    title: "urlencoded body processor folds case-variant ARGS keys (interpretation conflict)",
    publicTitle: "Request body parser interpretation conflict (WAF rule evasion)",
    cwe: "CWE-436",
    severity: "Medium",
    ecosystem: "Go",
    status: "Reported - in maintainer triage",
    reported: "2026-10-14",
    published: false,
    embargo: "class-only",
    ghsa: "GHSA-5jw3-qm44-qcxx",
    cve: null,
    credit: "JMak-Security",
    summary:
      "The urlencoded body processor stores parsed arguments with Map.Set (replace) while the JSON and multipart processors use Add (append). Two case-variant keys collide onto one case-insensitive ARGS entry, so a WAF rule can lose the attacker-controlled value that the backend still parses. Inspection bypass; the sibling processor was patched previously, this one was missed."
  },
  {
    project: "chartbrew/chartbrew",
    title: "Missing ownership check on DELETE /user/:id/pin/:pin_id (IDOR)",
    publicTitle: "Dashboard pins lacked user and team ownership checks",
    cwe: "CWE-639",
    severity: "Moderate",
    ecosystem: "npm",
    status: "Published - fixed in v6.0.0",
    reported: "2026-10-14",
    published: true,
    embargo: null,
    ghsa: "GHSA-gf8x-5g8r-8292",
    cve: null,
    credit: "JMak-Security, r20z19",
    summary:
      "A route guarded only by verifyToken ignores both the :id path segment and the authenticated principal, and the controller deletes by pin id with no user_id scope, so any signed-in user could delete another user's pinned dashboard. The adjacent /team/:id/members response also let a team owner read other members' pin identifiers and learn whether a project existed outside their team. Reproduced with a five-test vitest + supertest proof against a real MySQL instance. Reported in parallel by two researchers; the vendor merged the reports into this single advisory, which credits both. Patched in v6.0.0 by scoping the delete to user_id."
  }
];
