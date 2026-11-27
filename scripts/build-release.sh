#!/usr/bin/env bash
set -euo pipefail
version=${1:-v1.0.0}
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Expected vMAJOR.MINOR.PATCH' >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
[[ "$(uname -m)" == x86_64 ]] || { echo 'Only Linux amd64 release builds are supported' >&2; exit 2; }
for tool in cargo rustc go node npm git curl tar python3 cc; do command -v "$tool" >/dev/null; done
python3 - "$version" <<'PY'
import json,sys,tomllib
v=sys.argv[1][1:]
assert tomllib.load(open('Cargo.toml','rb'))['package']['version']==v
assert json.load(open('frontend/package.json'))['version']==v
PY
if [[ ${ALLOW_DIRTY_BUILD:-0} != 1 && -n "$(git status --porcelain)" ]]; then
  echo 'Release build requires a clean commit (ALLOW_DIRTY_BUILD=1 is for local validation only)' >&2
  exit 2
fi
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$root/.build/cargo"}
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
export CARGO_ENCODED_RUSTFLAGS
CARGO_ENCODED_RUSTFLAGS=$(printf '%s\037%s' "--remap-path-prefix=$root=/usr/src/nodepulse" "--remap-path-prefix=$HOME/.cargo/registry=/usr/src/cargo-registry")
work="$root/.build/release"
name="nodepulse-$version-linux-amd64"
stage="$work/$name"
out="$root/dist"
mkdir -p "$work" "$out"
python3 - "$root" "$stage" <<'PY'
import pathlib,shutil,sys
root=pathlib.Path(sys.argv[1]).resolve();p=pathlib.Path(sys.argv[2])
assert p.parent.resolve()==root/'.build/release' and p.name.startswith('nodepulse-v')
assert not p.is_symlink()
if p.exists():shutil.rmtree(p)
p.mkdir()
PY
mkdir -p "$stage/bin" "$stage/scripts" "$stage/licenses"
if [[ ${NODEPULSE_REUSE_NODE_MODULES:-0} != 1 ]]; then
  (cd frontend && npm ci --no-audit --no-fund)
else
  test -d frontend/node_modules
fi
(cd frontend && npm run build)
cargo build --release --locked
install -m0755 "$CARGO_TARGET_DIR/release/nodepulse" "$stage/bin/nodepulse"
(cd access-analytics && CGO_ENABLED=1 go build -trimpath -buildvcs=false -ldflags='-s -w' -o "$stage/bin/nodepulse-access" .)
xray_commit=5ca6f4b7d4dc20a881d4330e498892697627ec0c
xray="$work/xray-source"
if [[ ! -d "$xray/.git" ]]; then
  git clone --depth 1 --branch v26.7.28 https://github.com/XTLS/Xray-core.git "$xray"
fi
[[ "$(git -C "$xray" rev-parse HEAD)" == "$xray_commit" ]] || { echo 'Unexpected Xray source revision' >&2; exit 2; }
if [[ ! -f "$xray/app/dispatcher/access_stats.go" ]]; then
  git -C "$xray" apply --check "$root/scripts/access-core/dispatcher.patch"
  git -C "$xray" apply "$root/scripts/access-core/dispatcher.patch"
fi
cp scripts/access-core/access_stats.go scripts/access-core/access_stats_test.go "$xray/app/dispatcher/"
(cd "$xray" && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$stage/bin/xray" ./main)
cp "$xray/LICENSE" "$stage/licenses/Xray-MPL-2.0.txt"
hy_version=v2.14.0
hy_sha=fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2
hy="$work/hysteria-linux-amd64"
if [[ ! -f "$hy" ]]; then
  curl --fail --show-error --location --retry 3 --connect-timeout 20 --max-time 300 \
    "https://github.com/HyNetworks/hysteria/releases/download/app/$hy_version/hysteria-linux-amd64" -o "$hy"
fi
printf '%s  %s\n' "$hy_sha" "$hy" | sha256sum --check -
install -m0755 "$hy" "$stage/bin/hysteria"
cp scripts/install.sh "$stage/scripts/install.sh"
chmod 0755 "$stage/scripts/install.sh"
cp LICENSE README.md THIRD_PARTY.md "$stage/"
cp -a docs "$stage/docs"
cp licenses/* "$stage/licenses/"
cp access-analytics/internal/accessgeo/LICENSE.ip2region "$stage/licenses/IP2Region.txt"
cp access-analytics/internal/accessanalytics/LICENSE.domain-list-community "$stage/licenses/domain-list-community-MIT.txt"
python3 scripts/collect-notices.py "$stage/licenses" "$xray"
python3 scripts/release-manifest.py "$stage" "$version"
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner -C "$work" -czf "$out/$name.tar.gz" "$name"
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
  --exclude=.git -C "$work" -czf "$out/xray-nodepulse-$version-source.tar.gz" xray-source
git archive --format=tar --prefix="nodepulse-$version-source/" HEAD | gzip -n > "$out/nodepulse-$version-source.tar.gz"
cp scripts/install.sh "$out/install.sh"
(cd "$out" && sha256sum "$name.tar.gz" "xray-nodepulse-$version-source.tar.gz" "nodepulse-$version-source.tar.gz" install.sh > SHA256SUMS)
echo "Release artifacts: $out"
