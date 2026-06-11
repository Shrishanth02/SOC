# Spectranox SOC — Installation Guide

## Option A — Docker Compose (fastest)

```bash
cp .env.example .env
docker compose up -d --build
docker compose exec app php cli/keygen.php
docker compose exec app php cli/migrate.php
docker compose exec app php cli/seed.php   # prints admin password + API key — save them
```

Browse to <http://localhost:8080>.

## Option B — Native (shared PHP hosting or VPS)

Requirements: PHP 8.1+, MySQL 8 / MariaDB 10.5+, Apache with mod_rewrite (or Nginx).

```bash
# 1. Upload files into your web root
# 2. Create database
mysql -u root -p -e "CREATE DATABASE spectranox CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
  CREATE USER 'spectranox'@'%' IDENTIFIED BY 'CHANGE_ME';
  GRANT ALL ON spectranox.* TO 'spectranox'@'%';"

# 3. Configure
cp .env.example .env
$EDITOR .env      # set DB creds, APP_URL, ANTHROPIC_API_KEY (optional), etc.
php cli/keygen.php
php cli/migrate.php
php cli/seed.php

# 4. Permissions
chown -R www-data:www-data storage
chmod -R 750 storage

# 5. Cron worker
echo "* * * * * cd $(pwd) && /usr/bin/php cli/worker.php >> storage/logs/worker.log 2>&1" \
  | crontab -u www-data -
```

## Nginx vhost (sample)

```nginx
server {
    listen 443 ssl http2;
    server_name soc.example.com;
    root /var/www/spectranox;

    ssl_certificate     /etc/ssl/certs/soc.crt;
    ssl_certificate_key /etc/ssl/private/soc.key;

    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }

    location ~ \.php$ {
        fastcgi_pass unix:/run/php/php8.2-fpm.sock;
        fastcgi_index index.php;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        include fastcgi_params;
    }

    location ~ /\.(env|git) { deny all; }
    location ~ ^/(core|config|modules|storage|cli|detections|playbooks|agents) { deny all; }
}
```

## Hardening checklist

- [ ] `.env` permissions `0600`, owner = web user
- [ ] `APP_DEBUG=false`, `ENFORCE_HTTPS=true`
- [ ] TLS cert from a real CA (Let's Encrypt is fine)
- [ ] CSP report endpoint configured
- [ ] DB user has only `SELECT/INSERT/UPDATE/DELETE` on the spectranox DB
- [ ] `storage/` outside the public URL path (already protected by .htaccess + nginx config)
- [ ] Backups: nightly `mysqldump` of the DB + `storage/evidence/`
- [ ] Cron worker monitored (alert if no run in > 5 min)
- [ ] First admin password rotated immediately after seed

## Connecting your existing web app (sensor)

Add to the `.htaccess` (or php.ini) of the site you want to monitor:

```
php_value auto_prepend_file "/path/to/spectranox/agents/spectranox_sensor.php"
SetEnv SPECTRA_SOC_URL "https://soc.example.com/api/v1/events"
SetEnv SPECTRA_API_KEY "<prefix>.<secret>"
SetEnv SPECTRA_MODE   "detect"
```

Every request hitting that site is now analyzed and reported.

## Connecting endpoints (EDR)

On each Linux host:

```bash
cd agents/endpoint
sudo bash install.sh
# answer the prompts (SOC URL and API key)
```

On Windows: convert to Windows Service via `nssm`:

```powershell
nssm install Spectranox "C:\Python311\python.exe" "C:\spectranox\agent.py"
nssm set Spectranox AppEnvironmentExtra SPECTRA_SOC_URL=https://soc.example.com SPECTRA_API_KEY=...
nssm start Spectranox
```
