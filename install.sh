#!/usr/bin/env bash
set -euo pipefail
[[ $EUID == 0 ]] || { echo '请使用 sudo bash install.sh'; exit 1; }
cd "$(dirname "$0")"
DOMAIN=${1:-}
if [[ ! $DOMAIN =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$ ]]; then
    echo '用法：sudo bash install.sh files.example.com' >&2
    exit 2
fi
export PFB_PUBLIC_URL="https://$DOMAIN"
SHARED_ROOT=${2:-/work/files}
if [[ ! $SHARED_ROOT =~ ^(/[a-zA-Z0-9_.-]+)+$ || ! -d $SHARED_ROOT || $(realpath -- "$SHARED_ROOT") != "$SHARED_ROOT" ]]; then
    echo '共享目录须为已存在的规范绝对路径，使用字母、数字、下划线、点或连字符。' >&2
    exit 2
fi
case "$SHARED_ROOT/" in
    /home/*|/root/*|/run/user/*) echo '请选择 /work 或 /srv 下的专用目录。' >&2; exit 2 ;;
esac
if [[ -f /etc/private-file-browser.env ]]; then
    configured_root=$(sed -n 's/^ROOT_DIR=//p' /etc/private-file-browser.env | tail -n 1)
    if [[ $SHARED_ROOT != "${configured_root:-/work/files}" ]]; then
        echo '共享目录与现有配置不一致，请运行 setup.sh update。' >&2
        exit 2
    fi
fi
apt-get update
apt-get install -y python3-venv acl nginx certbot python3-certbot-nginx
id privatefiles >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin privatefiles
install -d -m 755 /opt/private-file-browser
install -m 644 app.py /opt/private-file-browser/app.py
python3 -m venv /opt/private-file-browser/venv
/opt/private-file-browser/venv/bin/pip install 'Flask>=3.1,<4' 'gunicorn>=23,<24'
parent=$(dirname "$SHARED_ROOT")
while [[ $parent != / ]]; do
    if ! runuser -u privatefiles -- test -x "$parent"; then
        setfacl -m u:privatefiles:--x "$parent"
    fi
    parent=$(dirname "$parent")
done
if [[ ! -f /etc/private-file-browser.env ]]; then
 (umask 077; printf 'ROOT_DIR=%s\nACCESS_KEY=%s\n' "$SHARED_ROOT" "$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')" > /etc/private-file-browser.env)
fi
# 为旧版本配置补齐文件预览策略；已有设置保持不变。
for setting in \
  'HTML_MODE=inline' 'PDF_MODE=inline' 'IMAGE_MODE=inline' \
  'VIDEO_MODE=inline' 'AUDIO_MODE=inline' 'TEXT_MODE=inline' \
  'DEFAULT_MODE=download' 'EDIT_ENABLED=false' 'EDIT_EXTENSIONS=yaml,yml,json,xml,csv,tsv,txt,log,md,ini,conf,toml,py,js,sh,sql,html,htm,css'; do
  name=${setting%%=*}
  grep -qE "^${name}=" /etc/private-file-browser.env || echo "$setting" >> /etc/private-file-browser.env
done
if ! grep -q '^WRITE_KEY=' /etc/private-file-browser.env; then
 (umask 077; printf 'WRITE_KEY=%s\n' "$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')" >> /etc/private-file-browser.env)
fi
# V3 administrator credentials, preserve on upgrade.
if ! grep -q '^ADMIN_PASSWORD_HASH=' /etc/private-file-browser.env; then
  PASSWORD=$(python3 -c 'import secrets;print(secrets.token_urlsafe(24))')
  HASH=$(printf '%s' "$PASSWORD" | /opt/private-file-browser/venv/bin/python -c 'import sys; from werkzeug.security import generate_password_hash; print(generate_password_hash(sys.stdin.read()))')
  printf 'ADMIN_USER=admin\nADMIN_PASSWORD_HASH=%s\n' "$HASH" >> /etc/private-file-browser.env
  echo "初始管理员：admin；初始密码：$PASSWORD（请立即安全保存）"
fi
if ! grep -q '^SESSION_SECRET=' /etc/private-file-browser.env; then
  printf 'SESSION_SECRET=%s\n' "$(python3 -c 'import secrets;print(secrets.token_urlsafe(48))')" >> /etc/private-file-browser.env
fi
if ! grep -q '^LEGACY_ACCESS=' /etc/private-file-browser.env; then
  echo 'LEGACY_ACCESS=false' >> /etc/private-file-browser.env
fi
chmod 600 /etc/private-file-browser.env
# Authorize only the shared root by default; existing subfolders require explicit authorization.
setfacl -m u:privatefiles:rwx "$SHARED_ROOT"
cat > /etc/systemd/system/private-file-browser.service <<EOF
[Unit]
Description=Private File Browser
After=network.target
[Service]
User=privatefiles
Group=privatefiles
WorkingDirectory=/opt/private-file-browser
EnvironmentFile=/etc/private-file-browser.env
Environment=PFB_PUBLIC_URL=$PFB_PUBLIC_URL
Environment=STATE_DIRECTORY=/var/lib/private-file-browser
StateDirectory=private-file-browser
StateDirectoryMode=0700
ExecStart=/opt/private-file-browser/venv/bin/gunicorn --bind 127.0.0.1:18081 --workers 2 --threads 4 --timeout 900 app:app
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=$SHARED_ROOT
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/private-file-browser-cleanup.service <<'EOF'
[Service]
Type=oneshot
User=privatefiles
WorkingDirectory=/opt/private-file-browser
EnvironmentFile=/etc/private-file-browser.env
ExecStart=/opt/private-file-browser/venv/bin/flask --app app expire-trash
NoNewPrivileges=true
EOF
cat > /etc/systemd/system/private-file-browser-cleanup.timer <<'EOF'
[Timer]
OnCalendar=hourly
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now private-file-browser-cleanup.timer
systemctl enable --now private-file-browser
systemctl restart private-file-browser
SITE=/etc/nginx/sites-available/private-file-browser
install -d -m 755 /var/www/private-file-browser-acme
cat > "$SITE" <<NGINX
server {
    listen 80;
    listen [::]:80;
    server_name $DOMAIN;
    access_log off;
    error_log /var/log/nginx/private-file-browser-error.log crit;
    location ^~ /.well-known/acme-challenge/ {
        root /var/www/private-file-browser-acme;
    }
    location / { return 404; }
}
NGINX
ln -sfn "$SITE" /etc/nginx/sites-enabled/private-file-browser
nginx -t
systemctl enable --now nginx
systemctl reload nginx
# Keep file access disabled until HTTPS is available.
if ! certbot certonly --webroot -w /var/www/private-file-browser-acme -d "$DOMAIN" --non-interactive --agree-tos --register-unsafely-without-email --keep-until-expiring; then
    echo '证书申请失败：请检查 DNS A/AAAA、TCP 80 防火墙及域名解析，修复后重新运行。文件浏览器不会通过 HTTP 公开。'
    exit 1
fi
cat >> "$SITE" <<NGINX
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name $DOMAIN;
    ssl_certificate /etc/letsencrypt/live/$DOMAIN/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$DOMAIN/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    access_log off;
    error_log /var/log/nginx/private-file-browser-error.log crit;
    add_header Strict-Transport-Security "max-age=31536000" always;
    location / {
        proxy_pass http://127.0.0.1:18081;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_connect_timeout 60s;
        proxy_read_timeout 900s;
        client_max_body_size 520m;
        client_body_timeout 600s;
        proxy_send_timeout 900s;
        proxy_request_buffering off;
        proxy_buffering off;
    }
}
NGINX
nginx -t
systemctl reload nginx
install -d /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/private-file-browser-reload <<'HOOK'
#!/bin/sh
nginx -t && systemctl reload nginx
HOOK
chmod 755 /etc/letsencrypt/renewal-hooks/deploy/private-file-browser-reload
systemctl enable --now certbot.timer
printf '安装完成。管理员登录：https://%s/_login\n' "$DOMAIN"
