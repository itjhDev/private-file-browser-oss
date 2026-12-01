#!/usr/bin/env bash
set -euo pipefail
mode=${1:-}
domain=${2:-}
if [[ $EUID != 0 || ! $mode =~ ^(install|update)$ || $# -gt 3 ]]; then
    echo '用法：sudo bash setup.sh {install|update} [域名] [共享目录]' >&2
    exit 2
fi
cd "$(dirname "$0")"
config=/etc/private-file-browser.env
root=${3:-}
current_domain=
current_root=/work/files
if [[ $mode == update && -f $config ]]; then
    current_root=$(sed -n 's/^ROOT_DIR=//p' "$config" | tail -n 1)
    current_root=${current_root:-/work/files}
    site=/etc/nginx/sites-available/private-file-browser
    if [[ -f $site ]]; then
        current_domain=$(awk '$1 == "server_name" {sub(/;$/, "", $2); print $2; exit}' "$site")
    fi
fi
if [[ -z $domain ]]; then
    read -r -p "域名${current_domain:+ [$current_domain]}: " domain
    domain=${domain:-$current_domain}
fi
if [[ $mode == install && -z $root ]]; then
    read -r -p "共享目录（已有的绝对路径）[$current_root]: " root
elif [[ $mode == update && -n $root && $root != "$current_root" ]]; then
    echo '更新使用现有共享目录，请省略共享目录参数。' >&2
    exit 2
fi
root=${root:-$current_root}
if [[ $mode == install ]]; then
    if [[ -e $config ]]; then
        echo '检测到现有配置，请使用 update。' >&2
        exit 1
    fi
else
    if [[ ! -f $config ]]; then
        echo '找不到现有配置，请使用 install。' >&2
        exit 1
    fi
    umask 077
    install -d -m 700 /var/backups/private-file-browser
    backup=$(mktemp -d /var/backups/private-file-browser/update-XXXXXXXX)
    for path in "$config" /opt/private-file-browser/app.py \
        /etc/systemd/system/private-file-browser.service \
        /etc/nginx/sites-available/private-file-browser; do
        if [[ -f $path ]]; then cp -a "$path" "$backup/"; fi
    done
    echo "更新前配置和程序已备份到 $backup"
fi
exec bash install.sh "$domain" "$root"
