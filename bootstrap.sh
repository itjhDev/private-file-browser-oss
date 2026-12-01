#!/usr/bin/env bash
set -euo pipefail
if [[ $EUID != 0 ]]; then
    echo '请使用 sudo 运行。' >&2
    exit 2
fi
if [[ $# == 0 ]]; then
    if [[ -e /etc/private-file-browser.env || -L /etc/private-file-browser.env || -e /etc/systemd/system/private-file-browser.service || -d /opt/private-file-browser ]]; then
        set -- update
    else
        set -- install
    fi
fi
if [[ ! $1 =~ ^(install|update)$ ]]; then
    echo '可选参数为 install 或 update。' >&2
    exit 2
fi
echo "Private File Browser：$1"
release_dir=$(mktemp -d)
trap 'rm -rf -- "$release_dir"' EXIT
curl -fsSL --retry 3 https://codeload.github.com/itjhDev/private-file-browser-oss/tar.gz/refs/heads/main -o "$release_dir/source.tar.gz"
tar -xzf "$release_dir/source.tar.gz" --strip-components=1 -C "$release_dir"
bash "$release_dir/setup.sh" "$@"
