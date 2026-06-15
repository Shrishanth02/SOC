# Branding Update (Task 2)

_Spectranox SOC · 2026-06-12_

## Change
Tagline rebrand: **"Spectranox Unified SOC" → "Spectranox Security Operations".**

The product **name** ("Spectranox") is unchanged everywhere; only the **tagline**
("Unified SOC") was updated to "Security Operations".

## Global search result
A case-insensitive search for `Unified SOC` across `views/`, `core/`, `modules/`,
`api/`, `config/` found exactly **2** occurrences — both the visible tagline:

| File | Before | After |
|---|---|---|
| `views/layouts/app.php:44` (sidebar) | `Unified SOC` | `Security Operations` |
| `views/layouts/auth.php:18` (login) | `Unified SOC Platform` | `Security Operations` |

## Other branding surfaces — reviewed, no change required
| Surface | Brand string | Note |
|---|---|---|
| Browser titles | `<pageTitle> · Spectranox` (`$brandName`) | product name only; no "Unified SOC" |
| Sidebar/header logo | `$brandName` = `brand.product_name ?? 'Spectranox'` | per-tenant overridable (MSSP); unchanged |
| PDF exports | `new Pdf('Spectranox', …)` | product name only |
| CSV exports | column data only, no brand header | n/a |
| Email | `MAIL_FROM_NAME='Spectranox'` | product name only |
| Compliance exports | use the Reports PDF (product name) | n/a |

> `$brandName` remains tenant-overridable, so MSSP white-label branding is
> preserved. The rebrand applies to the default Spectranox tagline only.

## Impact / Compatibility / Regression
- **Impact:** cosmetic tagline text in sidebar + login. No functional change.
- **Compatibility:** ✅ fully backward compatible; per-tenant branding untouched.
- **Regression risk:** none (static text in two templates; both lint clean).
- **Migration:** none.
- **Rollback:** restore `views/layouts/app.php.bak3` and
  `views/layouts/auth.php.bak2` (or revert the two strings).
