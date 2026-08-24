FROM php:8.2-cli

RUN apt-get update && apt-get install -y unzip git \
    && docker-php-ext-install pdo pdo_mysql \
    && rm -rf /var/lib/apt/lists/*

COPY --from=composer:2 /usr/bin/composer /usr/bin/composer

WORKDIR /app
COPY composer.json .
RUN composer install --no-dev --no-interaction --optimize-autoloader

COPY server.php .

EXPOSE 8081
CMD ["php", "server.php"]
