# Spectranox SOC — single-container deployment
FROM php:8.2-apache

RUN apt-get update && apt-get install -y --no-install-recommends \
        unzip libonig-dev libcurl4-openssl-dev libssl-dev cron \
    && docker-php-ext-install pdo pdo_mysql mbstring \
    && a2enmod rewrite headers expires deflate \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /var/www/html
COPY . /var/www/html

RUN mkdir -p storage/logs storage/sessions storage/exports storage/evidence storage/cache \
    && chown -R www-data:www-data storage \
    && chmod -R 750 storage \
    && echo '* * * * * www-data cd /var/www/html && /usr/local/bin/php cli/worker.php >> /var/www/html/storage/logs/worker.log 2>&1' > /etc/cron.d/spectranox \
    && chmod 0644 /etc/cron.d/spectranox

EXPOSE 80
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://localhost/healthz || exit 1

CMD ["sh","-c","cron && apache2-foreground"]
