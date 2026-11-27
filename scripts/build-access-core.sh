#!/usr/bin/env bash
set -euo pipefail
version=${1:?release tag required}
output=${2:?output directory required}
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 2
repo=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$output"
output=$(cd "$output" && pwd)
work="$output/source-$version"
if [[ ! -d "$work" ]]; then
  git clone --depth 1 --branch "$version" https://github.com/XTLS/Xray-core.git "$work"
fi
if [[ ! -f "$work/app/dispatcher/access_stats.go" ]]; then
  git -C "$work" apply --check "$repo/scripts/access-core/dispatcher.patch"
  git -C "$work" apply "$repo/scripts/access-core/dispatcher.patch"
  cp "$repo/scripts/access-core/access_stats.go" "$repo/scripts/access-core/access_stats_test.go" "$work/app/dispatcher/"
fi
cd "$work"
go test ./app/dispatcher
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$output/xray" ./main
"$output/xray" version
sha256sum "$output/xray"
