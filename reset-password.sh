#!/bin/bash
set -euo pipefail
[[ $EUID == 0 ]] || exit 1
read -rsp '新密码（至少 12 字符）: ' P; echo
[[ ${#P} -ge 12 ]] || { echo '密码太短'; exit 1; }
H=$(printf '%s' "$P" | /opt/private-file-browser/venv/bin/python -c 'import sys;from werkzeug.security import generate_password_hash;print(generate_password_hash(sys.stdin.read()))')
unset P
sed -i '/^ADMIN_PASSWORD_HASH=/d' /etc/private-file-browser.env
printf 'ADMIN_PASSWORD_HASH=%s\n' "$H" >> /etc/private-file-browser.env
chmod 600 /etc/private-file-browser.env
systemctl restart private-file-browser
