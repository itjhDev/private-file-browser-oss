#!/usr/bin/env bash
set -euo pipefail
if [[ $EUID != 0 || ! ${1:-} =~ ^(install|update)$ ]]; then
    echo '请以 root 运行，并指定 install 或 update。' >&2
    exit 2
fi
release_dir=$(mktemp -d)
trap 'rm -rf -- "$release_dir"' EXIT
curl -fsSL --retry 3 https://codeload.github.com/itjhDev/private-file-browser-oss/tar.gz/refs/heads/main -o "$release_dir/source.tar.gz"
tar -xzf "$release_dir/source.tar.gz" --strip-components=1 -C "$release_dir"
bash "$release_dir/setup.sh" "$@"
