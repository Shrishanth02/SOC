# Spectranox SOC — Hostinger Deployment Guide

Step-by-step deployment on Hostinger shared/business/cloud hosting.
Tested with PHP 8.1 / 8.2 / 8.3.

## Prerequisites

- A Hostinger plan that supports **PHP 8.1+** and **MySQL/MariaDB**.
- An `hPanel` MySQL database (we'll create it below).
- Optionally: a subdomain like `soc.yourdomain.com` (recommended over a folder).

---

## Step 1 — Create the MySQL database

1. hPanel → **Databases → MySQL Databases**
2. **Create new** — give it a name (e.g. `spectranox`)
3. Note down: **DB name, DB username, DB password, DB host** (often `localhost`, sometimes `mysql.hostinger.com`)

---

## Step 2 — Upload the files

### Option A — File Manager (easiest)

1. Upload `spectranox-soc.zip` to your domain's `public_html` folder via hPanel → **File Manager**
2. Right-click the zip → **Extract** → into `public_html` (or a subfolder like `public_html/soc`)
3. Delete the zip when done

### Option B — FTP/SFTP

```bash
unzip spectranox-soc.zip
scp -r ./* youruser@yourdomain.com:public_html/
```

### Option C — Git (if your plan supports SSH)

```bash
ssh youruser@yourdomain.com
cd public_html
git clone https://github.com/your-org/spectranox.git .
```

---

## Step 3 — Run the web installer

Browse to **`https://yourdomain.com/install.php`** (or `https://yourdomain.com/soc/install.php` if you used a subfolder).

Fill in:

| Field | Value |
|---|---|
| DB Host | What hPanel showed you (usually `localhost`) |
| DB Port | `3306` |
| DB Name | The database name from Step 1 |
| DB User | The DB user from Step 1 |
| DB Password | The DB password from Step 1 |
| Public URL | `https://yourdomain.com` (or with `/soc` if subfolder) |
| Admin Username | what you want to log in as |
| Admin Password | min 8 chars, store it somewhere safe |
| Slack webhook | optional |
| Anthropic API key | optional (powers the AI copilot) |

Click **Install**. The installer will:

1. Create the DB tables
2. Seed default tenant + your admin user
3. Load 14 built-in detection rules
4. Load 4 built-in playbooks
5. Generate a **tenant API key** — copy this immediately, it's shown only once
6. Print your **cron URL** — copy this too

---

## Step 4 — DELETE the installer (security)

After installation succeeds, **delete `install.php`** via File Manager. Anyone hitting this URL after install could otherwise re-install and wipe your config.

---

## Step 5 — Set up the cron worker

hPanel → **Advanced → Cron Jobs → Create a New Cron Job**

| Field | Value |
|---|---|
| Type | **Custom** |
| Minute | `*/1` (every minute) |
| Hour, Day, Month, Weekday | `*` |
| Command | `wget -q -O - "https://yourdomain.com/cron.php?token=YOUR_CRON_SECRET"` |

The `YOUR_CRON_SECRET` was printed by the installer (and lives in `.env`).

What the cron does each minute:
- Runs correlation engine (multi-stage detections)
- Executes queued playbook runs
- Expires old EDR commands
- Hourly: rebuilds UEBA baselines, refreshes intel feeds
- Daily 02:10: enforces retention (deletes events older than `RETENTION_EVENTS` days)

---

## Step 6 — First login

Open `https://yourdomain.com/login` → log in with your admin credentials.

You should see the dashboard with **0 events**, **0 alerts**. That's normal — no client has reported anything yet.

---

## Step 7 — Deploy the sensor to a client site

See **[CLIENT-INTEGRATION.md](CLIENT-INTEGRATION.md)** for the full guide. Two-line summary:

1. Upload `agents/spectranox_sensor.php` to the client site.
2. In the client site's `.htaccess`, add:
   ```
   php_value auto_prepend_file "/full/path/to/spectranox_sensor.php"
   SetEnv SPECTRA_SOC_URL "https://yourdomain.com/api/v1/events"
   SetEnv SPECTRA_API_KEY "<the-api-key-from-installer>"
   ```

Every request that hits the client site is now analyzed and reported.

---

## Hostinger-specific gotchas

| Issue | Fix |
|---|---|
| 500 error on first visit | Check `storage/` exists and is writable (`chmod 755 storage` and `chmod 755 storage/logs storage/sessions storage/cache`) |
| Cron doesn't run | hPanel cron jobs may take a few minutes to activate; check **Cron Jobs → View Cron Job Log** |
| White screen + no error | Hostinger hides PHP errors by default. Temporarily set `APP_DEBUG=true` in `.env`, reproduce, then turn it off |
| `pdo_mysql not loaded` | hPanel → **Websites → Manage → PHP Configuration → PHP Extensions** — make sure `pdo_mysql` is checked |
| Sessions don't persist | Check `storage/sessions/` is writable. Or change `SESSION_DRIVER=file` to use Hostinger's default by removing the override |
| `.htaccess` redirects loop | Disable `ENFORCE_HTTPS=true` in `.env` if your domain is HTTP-only |
| File upload size | Hostinger usually allows 32MB. If your evidence files are bigger, contact support |

---

## Upgrading

When a new version is released:

1. Back up your `.env` and `storage/` directory.
2. Upload the new files (overwrite the old).
3. Visit `https://yourdomain.com/install.php?force=<token-from-install.lock>` — installer detects existing install and does an "upgrade migration" only.

---

## Performance & limits on shared hosting

Hostinger shared plans typically allow:
- Up to ~20-50 PHP processes concurrently
- ~1,000 cron jobs per day per account
- 2-5GB database
- 100GB+ disk

**Realistic limits for Spectranox on shared hosting:**

| Tier | Recommended max |
|---|---|
| Hostinger Single | ~50,000 events/day, 1-5 client sites |
| Hostinger Premium | ~250,000 events/day, 10-20 client sites |
| Hostinger Business | ~1M events/day, 50+ client sites |
| Hostinger Cloud | 5M+ events/day, ~200 client sites |

Beyond that → move to a VPS with Docker, OpenSearch, Redis. See `README.md` "scaling to enterprise" section.
