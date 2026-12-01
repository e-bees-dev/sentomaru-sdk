# Imagem de teste do porte PHP (integrations/php): PHP + ext-intl + Composer. Nao e distribuida.
ARG PHP_VERSION=8.3
FROM php:${PHP_VERSION}-cli
RUN apt-get update && apt-get install -y --no-install-recommends libicu-dev git unzip && rm -rf /var/lib/apt/lists/* \
    && docker-php-ext-install -j"$(nproc)" intl
COPY --from=composer:2 /usr/bin/composer /usr/local/bin/composer
WORKDIR /w
