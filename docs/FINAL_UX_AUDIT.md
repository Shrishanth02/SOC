# Final UX Audit (Task 10)

_Spectranox Security Operations · 2026-06-12_

A consolidated review of the platform's user experience after this roadmap's
fixes, with remaining recommendations. Scope: navigation, consistency, empty
states, actionability, feedback, and shared-hosting honesty.

## Method
Reviewed every primary view (`views/**`), traced each interactive control to its
backend, and checked for: dead controls, missing empty/loading states, unclear
results, and inconsistent affordances. Findings are split into **Fixed this
session** and **Recommendations**.

## Fixed this session (verified)
| Area | Issue | Resolution |
|---|---|---|
| **Alerts** | Acknowledge button was a silent no-op (PATCHed invalid `status='ack'`) | Real `ack` endpoint; open→triaged, counters move, audited. `ALERT_ACTION_AUDIT.md` |
| **Alerts** | "Create case" button fataled (`substr(null)`) | Null-safe + `{from_alert}` resolution; redirects to the case |
| **Audit Log** | Time-range dropdown did nothing (backend ignored it) | Server-side `window`/`from`/`to`; selector now filters |
| **Time ranges** | Inconsistent options across Hunt/Audit/Network | Unified 1h→180d + **Custom Range**. `TIME_RANGE_STANDARDIZATION.md` |
| **Detections** | MITRE tactic/technique shown as raw JSON arrays; tactic filter broken; no edit/delete | Readable labels, fixed filter, Edit/Delete actions |
| **Data Lake** | No pre-search guidance; backend driver unexplained | Pre-search state + MySQL-fallback explainer; richer no-match state |
| **Threat Map** | Overlapping/!misplaced markers | Rebuilt on world SVG with de-overlapped markers. `THREAT_MAP_AUDIT.md` |
| **Styling** | Purged Tailwind build missing utilities (pings/spinners/badges) | Re-appended supplemental utilities to `app.css` |
| **Branding** | Tagline "Unified SOC" inconsistent with positioning | "Security Operations" (product name unchanged). `BRANDING_UPDATE.md` |

## Empty-state coverage (audit)
Strong, actionable empty states confirmed/added:
- **Endpoints** — explains EDR vs. web sensor, "How to add an endpoint →".
- **Attack Surface** — "Import an Nmap scan / Shodan / Censys…".
- **Data Lake** — pre-search guidance + fresh-deploy note (added this session).
- **Correlation / UEBA** — "No attack chains" / "No entity scores" correctly
  reflect the dormant-worker state (documented as expected in
  `PLATFORM_HEALTH_REVIEW.md`).

**Recommendation:** add a small inline "analytics warming up — schedule the
worker cron" hint on the Correlation/UEBA empty states so operators connect the
empty view to the one required action. (Deferred — copy-only, low priority.)

## Consistency review
- **Filters:** dropdown styling is consistent (`bg-slate-800 border-slate-700`).
  Time selectors now share one option set.
- **Status badges:** consistent color language (rose=critical/isolated,
  amber=warn/stale, emerald=ok/online, slate=neutral).
- **Actions:** destructive actions (Isolate, Block IP) confirm before firing;
  permission failures surface a clear message (403 → "requires responder/…").
- **Feedback:** async actions alert on queue/success; errors return JSON `{ok:…}`.

## Remaining recommendations (non-blocking)
1. **Correlation/UEBA empty-state hint** (copy) — link the empty view to the cron
   action. _Low effort._
2. **Loading skeletons** — several tables jump from empty→full without a spinner;
   add lightweight skeleton rows. _Cosmetic._
3. ~~**Audit page field mapping** — the template references fields
   (`actor_email`, `target_type`, `outcome`, `ip`, `metadata`, `hmac`) that
   differ from the API columns.~~ **✅ FIXED** — the audit SELECT now aliases
   columns to the template names and decodes `meta` JSON; all columns render and
   the detail panel pretty-prints. Verified against ~206 live rows.
4. **Reports period picker** — uses a `prompt()`; could become the standard
   dropdown for consistency. _Minor._
5. **Custom-Range upper bound in Hunt** — Hunt honors the lower bound (hours);
   true from–to bounding awaits an engine tweak. _Documented._

## Accessibility / responsiveness
- Layout is responsive (grid breakpoints `md:` used throughout).
- **Recommendation:** add `aria-label`s to icon-only action buttons (ack/iso/
  collect) for screen-reader parity. _Low effort, deferred._

## Mandatory artifacts
- **Impact Analysis:** consolidates UX state; the high-impact dead/broken controls
  are already fixed and verified. Remaining items are cosmetic/non-blocking.
- **Compatibility Report:** audit/doc only — no change in this task.
- **Regression Risk:** none.
- **Migration Notes:** none.
- **Rollback:** n/a (recommendations only).
