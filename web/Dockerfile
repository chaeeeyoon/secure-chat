FROM php:8.2-apache

RUN apt-get update && apt-get install -y \
        libcurl4-openssl-dev \
        libzip-dev \
        unzip \
    && docker-php-ext-install pdo pdo_mysql curl mysqli \
    && a2enmod headers rewrite \
    && rm -rf /var/lib/apt/lists/*

# Hardened php.ini additions
RUN { \
    echo "expose_php = Off"; \
    echo "display_errors = Off"; \
    echo "log_errors = On"; \
    echo "session.cookie_httponly = 1"; \
    echo "session.cookie_samesite = Lax"; \
    echo "session.use_strict_mode = 1"; \
    echo "upload_max_filesize = 8M"; \
    echo "post_max_size = 10M"; \
    echo "disable_functions = shell_exec,exec,passthru,proc_open,popen,system"; \
    } > /usr/local/etc/php/conf.d/99-hardening.ini

# uploads directory lives outside the web root, owned by www-data
RUN mkdir -p /var/www/uploads && chown -R www-data:www-data /var/www/uploads

WORKDIR /var/www/html
