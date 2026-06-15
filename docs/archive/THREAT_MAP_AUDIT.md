# Threat Map Audit

_Spectranox SOC · `views/geomap.php`, `api/v1/geo.php`, `core/Geo.php` · 2026-06-11_

## 1. GeoIP enrichment pipeline
`api/v1/geo.php` queries the tenant's **HIGH/CRITICAL** events over the **last 30
days**, groups by `src_ip` (top 40 by volume), and resolves each IP via
`geo_lookup()`:
1. **ipwho.is** (HTTPS, IPv6-capable, no key) →
2. **ip-api.com** (HTTP fallback) →
3. cached to `storage/cache/geo.json` (so repeat lookups are instant and within
   provider rate limits).
Returns `{points[], countries[], total_ips}`.

## 2. Latitude/longitude generation
Coordinates come from the provider response (`latitude/longitude`). Outcomes:
- **Public IP resolved** → real lat/lon.
- **Private/internal IP** → `country='Private/Internal'`, **lat=0, lon=0**.
- **Unresolved** → `country='Unknown'`, **lat=0, lon=0**.

## 3. Rendering logic
Equirectangular (plate-carrée) projection: `x=(lon+180)/360`, `y=(90-lat)/180`,
dot size = `√(event count)`. Markers overlay an SVG map; countries bar-chart and
a sources table accompany it.

## 4. Threat clustering logic
Events are **aggregated per source IP** server-side (`GROUP BY src_ip`, count =
event volume). There is no location-level clustering.

## 5. Private-IP handling
`geo_lookup()` validates with `FILTER_FLAG_NO_PRIV_RANGE | NO_RES_RANGE`; private/
reserved ranges short-circuit to `Private/Internal (0,0)` **without** a network
call.

## 6. Missing-location fallbacks
Provider failure → `Unknown (0,0)`.

---

## Verification results (before fix)

| Criterion | Before | After fix |
|---|---|---|
| Real attacker locations display | ❌ **Broken** | ✅ Fixed |
| Private/internal IPs handled gracefully | ⚠️ Partial | ✅ Fixed |
| No markers at (0,0) unless valid | ✅ (client filtered) | ✅ Reinforced |
| Duplicate events aggregated | ✅ per-IP | ✅ + de-overlapped |
| Threat map UI production quality | ❌ **Broken** | ✅ Fixed |

### Issues found
- **TM-1 (Critical, render):** the map showed **only a grid — no world
  continents** (`world-equirect.svg` existed but wasn't used), and the markers
  used Tailwind classes (`animate-ping`, `ring-2`, `bg-rose-400`,
  `-translate-x-1/2`) that are **absent from the purged `app.css`** → markers
  rendered **invisible / faint**. (The uploaded version had also wiped the
  supplemental CSS utilities I'd added previously.)
- **TM-2 (Medium, clustering):** multiple attacker IPs resolving to the **same
  ISP centroid** (e.g. 3 Hyderabad IPs at ≈17.38, 78.45) **stacked into one
  marker**, hiding distinct attackers.
- **TM-3 (Low, visibility):** private/internal and unresolved sources were
  filtered out of **both** the map *and* the sources table, so they disappeared
  entirely instead of being surfaced as "internal/private".

### (0,0) handling — verified correct
No spurious markers at the Gulf-of-Guinea null island: the client only plots
points where `lat||lon ≠ 0`. Confirmed live — all 5 current sources resolve to
valid India coordinates, **0 zero-coordinate markers**.

---

## Fixes applied (`views/geomap.php`, `public/assets/css/app.css`)
1. **Real world map restored:** `world-equirect.svg` (Natural-Earth land, same
   plate-carrée transform as the dots) as the map background + faint graticule.
2. **Self-contained markers:** dots now use **inline CSS** (`position:absolute`,
   `transform:translate(-50%,-50%)`, inline red fill + glow + a local
   `@keyframes spxGeoPing`) — **no dependency on the purged Tailwind build**, so
   they always render. Live indicator likewise inlined.
3. **De-overlap (TM-2):** `mapPoints()` fans coincident coordinates out in a
   small ring (±1.1°) so every attacker is visible; real lat/lon preserved in the
   tooltip/table.
4. **Private/internal surfaced (TM-3):** the **map** plots only located points;
   the **sources table** still lists *all* sources (incl. private/unknown), and
   the header shows an "_N internal/private_" count.
5. **CSS utilities restored** in `app.css` (`animate-ping/spin`, `bg-emerald-400`,
   `ring-2`, `w-2.5/3.5`, `inline-flex`, `gap-1.5`, …) so Fleet/Hunt/Alerts dots
   and spinners render too. (geomap no longer relies on these, for resilience.)

**Result:** continents render with red pulsing attacker markers (5 distinct dots
over India), private/internal sources are listed without polluting the map, and
the UI is production-quality. No architectural change; no data or API change.
