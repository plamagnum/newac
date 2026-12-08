FROM php:8.3-fpm-alpine

# dom, xml, simplexml, mbstring уже є в офіційному образі; додаємо драйвер MySQL і opcache
RUN docker-php-ext-install pdo_mysql opcache

COPY php.ini /usr/local/etc/php/conf.d/zz-vulnbook.ini

# Змінні оточення з docker-compose мають бути видимі для PHP-FPM
RUN echo "clear_env = no" >> /usr/local/etc/php-fpm.d/www.conf

WORKDIR /var/www/app
