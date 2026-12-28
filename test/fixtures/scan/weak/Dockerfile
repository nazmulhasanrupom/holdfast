# A badly set up server for the scan tests: TLS 1.0, an expired self-signed certificate, redis without
# a password, a public .git folder and .env file. Every secret in it is made up. Only ever started on a
# private test network.
FROM debian:bookworm-slim
RUN apt-get update \
  && apt-get install -y --no-install-recommends nginx-light redis-server openssl \
  && rm -rf /var/lib/apt/lists/* \
  && openssl req -newkey rsa:2048 -nodes -keyout /etc/weak.key -out /tmp/weak.csr -subj /CN=old.weak.test \
  && openssl x509 -req -in /tmp/weak.csr -signkey /etc/weak.key -days -1 -out /etc/weak.crt
RUN mkdir -p /var/www/weak/.git \
  && echo weak > /var/www/weak/index.html \
  && echo 'ref: refs/heads/main' > /var/www/weak/.git/HEAD \
  && printf '%s\n' '[core]' '  repositoryformatversion = 0' '[remote "origin"]' \
    '  url = https://deploy:FAKE-git-pass-8271@git.weak.test/app.git' > /var/www/weak/.git/config \
  && printf '%s\n' 'APP_ENV=production' 'APP_KEY=base64:FAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKEfake123=' \
    'DB_CONNECTION=mysql' 'DB_PASSWORD=FAKE-db-pass-5521' 'AWS_SECRET_ACCESS_KEY=FAKEawsSecretKey0123456789abcdefghijklmn' \
    > /var/www/weak/.env
# The access log goes to "docker logs": time, status and the request line as it came.
RUN printf '%s\n' \
  "log_format scan '\$msec \$status \"\$request\"';" \
  'server {' \
  '  listen 80 default_server;' \
  '  listen 443 ssl default_server;' \
  '  ssl_certificate /etc/weak.crt;' \
  '  ssl_certificate_key /etc/weak.key;' \
  '  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;' \
  "  ssl_ciphers 'DEFAULT:@SECLEVEL=0';" \
  '  root /var/www/weak;' \
  '  access_log /dev/stdout scan;' \
  '}' > /etc/nginx/sites-available/default \
  && sed -i 's/^\(\s*ssl_protocols\|\s*ssl_prefer_server_ciphers\).*//' /etc/nginx/nginx.conf
CMD ["sh", "-c", "redis-server --protected-mode no --bind 0.0.0.0 --save '' --daemonize yes && exec nginx -g 'daemon off;'"]
