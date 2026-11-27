#!/usr/bin/env bash
set -euo pipefail

# NodePulse one-command installer (Ubuntu 24.04 x86_64)

DEFAULT_VERSION="v1.0.0"
REPO_SLUG="AaaLoong/nodepulse"

RELEASE_VERSION="$DEFAULT_VERSION"
BUNDLE_PATH=""
DOMAIN=""
EMAIL=""
CERT_PATH=""
KEY_PATH=""
PASSWORD_FILE=""
REGION_LABEL=""
PANEL_PORT="8443"
SUB_PORT="2096"
NO_START=0

CONFIG_PATH="/etc/nodepulse/config.json"
INSTALL_INFO_PATH="/etc/nodepulse/install-info.txt"
DATA_DIR="/var/lib/nodepulse"
XRAY_BIN="/usr/local/bin/xray"
XRAY_CFG="/usr/local/etc/xray/config.json"
XRAY_ASSET_DIR="/usr/local/share/xray"
HY2_BIN="/usr/local/bin/hysteria"
HY2_CFG="/etc/hysteria/config.yaml"
NP_BIN="/usr/local/bin/nodepulse"
NP_ACCESS_BIN="/usr/local/bin/nodepulse-access"
NGINX_SITE_AVAIL="/etc/nginx/sites-available/nodepulse.conf"
NGINX_SITE_EN="/etc/nginx/sites-enabled/nodepulse.conf"
NGINX_CONFD="/etc/nginx/conf.d/nodepulse.conf"
HOOK_PATH="/etc/letsencrypt/renewal-hooks/deploy/10-nodepulse-reload.sh"

TMP_WORK=""

usage() {
  cat <<'EOF'
Usage: install.sh --domain <domain> (--email <email> | --cert <fullchain.pem> --key <privkey.pem>) [options]

Required:
  --domain <domain>          Public FQDN pointing to this server (e.g. node.example.com)

Certificate (choose one mode):
  --email <email>            Issue certificate via certbot standalone (requires DNS + TCP/80)
  --cert <path> --key <path> Use existing TLS fullchain & private key PEM files

Optional:
  --version <vX.Y.Z>         Release tag to download / expect in bundle (default: v1.0.0)
  --bundle <tar.gz>          Install from local release archive (verifies adjacent SHA256SUMS)
  --password-file <path>     Root-readable private (0600/0400) file containing admin password (>=12 chars)
  --panel-port <port>        Nginx TLS port for admin panel (default: 8443)
  --sub-port <port>          Nginx TLS port for subscription gateway (default: 2096)
  --region-label <label>     Initial node display label (default: <domain>)
  --no-start                 Perform full setup & validation without starting systemd services
  -h, --help                 Show this help message
EOF
}

die() {
  echo "[nodepulse-install] ERROR: $*" >&2
  exit 1
}

cleanup() {
  if [[ -n "$TMP_WORK" && -d "$TMP_WORK" ]]; then
    rm -rf "$TMP_WORK"
  fi
}
trap cleanup EXIT

has_control_or_ws() {
  python3 -c 'import sys
s = sys.argv[1]
sys.exit(0 if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in s) else 1)' "$1"
}

validate_domain() {
  local d="$1"
  python3 -c 'import ipaddress, re, sys
d = sys.argv[1]
if not d or len(d) > 253:
    sys.exit(1)
if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in d):
    sys.exit(1)
try:
    ipaddress.ip_address(d)
    sys.exit(1)
except ValueError:
    pass
if "." not in d or d.startswith(".") or d.endswith("."):
    sys.exit(1)
labels = d.split(".")
for lbl in labels:
    if not (1 <= len(lbl) <= 63):
        sys.exit(1)
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", lbl):
        sys.exit(1)
if labels[-1].isdigit():
    sys.exit(1)
sys.exit(0)' "$d"
}

validate_safe_tls_path() {
  local label="$1"
  local raw="$2"
  python3 - "$label" "$raw" <<'PY'
import os, re, sys
label, raw = sys.argv[1], sys.argv[2]
if not raw:
    sys.stderr.write(f"empty {label} path\n")
    sys.exit(1)
if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in raw):
    sys.stderr.write(f"{label} path contains whitespace or control characters\n")
    sys.exit(1)
for bad in (";", "{", "}", "'", '"', "$", "#", "\\"):
    if bad in raw:
        sys.stderr.write(f"{label} path contains disallowed character '{bad}'\n")
        sys.exit(1)
abs_path = os.path.abspath(raw)
real_path = os.path.realpath(abs_path)
if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in real_path) or any(b in real_path for b in (";", "{", "}", "'", '"', "$", "#", "\\")):
    sys.stderr.write(f"resolved {label} realpath contains unsafe characters\n")
    sys.exit(1)
if not re.fullmatch(r"/[A-Za-z0-9._/+-]+", abs_path) or not re.fullmatch(r"/[A-Za-z0-9._/+-]+", real_path):
    sys.stderr.write(f"{label} path must contain only safe POSIX path characters\n")
    sys.exit(1)
if not os.path.isfile(real_path):
    sys.stderr.write(f"{label} target is not a regular file: {real_path}\n")
    sys.exit(1)
print(abs_path)
PY
}

validate_port() {
  local p="$1"
  [[ "$p" =~ ^[0-9]+$ ]] && (( p >= 1 && p <= 65535 ))
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      [[ $# -ge 2 ]] || die "--version requires a value"
      RELEASE_VERSION="$2"
      shift 2
      ;;
    --bundle)
      [[ $# -ge 2 ]] || die "--bundle requires a value"
      BUNDLE_PATH="$2"
      shift 2
      ;;
    --domain)
      [[ $# -ge 2 ]] || die "--domain requires a value"
      DOMAIN="$2"
      shift 2
      ;;
    --email)
      [[ $# -ge 2 ]] || die "--email requires a value"
      EMAIL="$2"
      shift 2
      ;;
    --cert)
      [[ $# -ge 2 ]] || die "--cert requires a value"
      CERT_PATH="$2"
      shift 2
      ;;
    --key)
      [[ $# -ge 2 ]] || die "--key requires a value"
      KEY_PATH="$2"
      shift 2
      ;;
    --password-file)
      [[ $# -ge 2 ]] || die "--password-file requires a value"
      PASSWORD_FILE="$2"
      shift 2
      ;;
    --panel-port)
      [[ $# -ge 2 ]] || die "--panel-port requires a value"
      PANEL_PORT="$2"
      shift 2
      ;;
    --sub-port)
      [[ $# -ge 2 ]] || die "--sub-port requires a value"
      SUB_PORT="$2"
      shift 2
      ;;
    --region-label)
      [[ $# -ge 2 ]] || die "--region-label requires a value"
      REGION_LABEL="$2"
      shift 2
      ;;
    --no-start)
      NO_START=1
      shift
      ;;
    --password|--admin-password|-p)
      die "passing plaintext password on command line is forbidden; use --password-file or omit to auto-generate"
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

# 1. Root, OS, architecture, and systemd checks
[[ "$(id -u)" -eq 0 ]] || die "must run as root"

[[ -r /etc/os-release ]] || die "/etc/os-release missing; Ubuntu 24.04 x86_64 required"
# shellcheck disable=SC1091
. /etc/os-release
if [[ "${ID:-}" != "ubuntu" || "${VERSION_ID:-}" != "24.04" ]]; then
  die "unsupported OS (${ID:-unknown} ${VERSION_ID:-unknown}); first release supports Ubuntu 24.04 x86_64 only"
fi
ARCH="$(uname -m)"
if [[ "$ARCH" != "x86_64" ]]; then
  die "unsupported architecture ($ARCH); first release supports x86_64 (amd64) only"
fi
if [[ "$NO_START" -eq 0 ]]; then
  command -v systemctl >/dev/null 2>&1 || die "systemctl is required"
  [[ -d /run/systemd/system ]] || die "systemd is not running as PID 1 (use --no-start only for container smoke tests)"
fi

# 2. Argument validation
[[ "$RELEASE_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$ ]] || die "invalid --version: $RELEASE_VERSION"
[[ -n "$DOMAIN" ]] || die "--domain is required"
validate_port "$PANEL_PORT" || die "invalid --panel-port: $PANEL_PORT"
validate_port "$SUB_PORT" || die "invalid --sub-port: $SUB_PORT"

if [[ "$PANEL_PORT" == "$SUB_PORT" ]]; then
  die "--panel-port ($PANEL_PORT) and --sub-port ($SUB_PORT) must be distinct"
fi
for reserved in 80 443 3097 9999 10085 18080 45153; do
  if [[ "$PANEL_PORT" == "$reserved" || "$SUB_PORT" == "$reserved" ]]; then
    die "panel-port ($PANEL_PORT) and sub-port ($SUB_PORT) must not collide with reserved ports (80, 443, 3097, 9999, 10085, 18080, 45153)"
  fi
done

if [[ -n "$CERT_PATH" || -n "$KEY_PATH" ]]; then
  [[ -n "$CERT_PATH" && -n "$KEY_PATH" ]] || die "--cert and --key must be provided together"
  [[ -z "$EMAIL" ]] || die "--email cannot be combined with --cert/--key"
  [[ -f "$CERT_PATH" ]] || die "certificate file not found: $CERT_PATH"
  [[ -f "$KEY_PATH" ]] || die "private key file not found: $KEY_PATH"
else
  [[ -n "$EMAIL" ]] || die "either --email (certbot standalone) or --cert + --key must be provided"
  [[ "$EMAIL" == *@*.* ]] || die "invalid --email address"
fi

if command -v python3 >/dev/null 2>&1; then
  validate_domain "$DOMAIN" || die "invalid --domain: $DOMAIN"
  if [[ -n "$EMAIL" ]] && has_control_or_ws "$EMAIL"; then
    die "invalid --email (contains whitespace or control characters)"
  fi
fi

# 3. Refuse existing installation instead of overwriting
EXISTING_PATHS=(
  "$CONFIG_PATH"
  "$INSTALL_INFO_PATH"
  "$DATA_DIR/nodepulse.db"
  "$XRAY_CFG"
  "$HY2_CFG"
  "$NP_BIN"
  "$NP_ACCESS_BIN"
  "$XRAY_BIN"
  "$HY2_BIN"
  "/etc/systemd/system/nodepulse.service"
  "/etc/systemd/system/nodepulse-access.service"
  "/etc/systemd/system/xray.service"
  "/etc/systemd/system/hysteria-server.service"
  "$NGINX_SITE_EN"
  "$NGINX_CONFD"
  "$HOOK_PATH"
)
for p in "${EXISTING_PATHS[@]}"; do
  if [[ -e "$p" || -L "$p" ]]; then
    die "existing NodePulse installation or managed file detected at $p; refusing to overwrite"
  fi
done

if [[ -n "$PASSWORD_FILE" ]]; then
  [[ -e "$PASSWORD_FILE" && ! -L "$PASSWORD_FILE" && -f "$PASSWORD_FILE" ]] || die "--password-file must be an existing regular non-symlink file"
  PW_MODE="$(stat -c '%a' "$PASSWORD_FILE")"
  case "$PW_MODE" in
    600|400) ;;
    *) die "--password-file ($PASSWORD_FILE) permissions must be 0600 or 0400 (got $PW_MODE)" ;;
  esac
fi

if [[ -n "$BUNDLE_PATH" ]]; then
  [[ -f "$BUNDLE_PATH" ]] || die "--bundle archive not found: $BUNDLE_PATH"
  BUNDLE_DIR="$(cd "$(dirname "$BUNDLE_PATH")" && pwd)"
  BUNDLE_SUMS="$BUNDLE_DIR/SHA256SUMS"
  [[ -f "$BUNDLE_SUMS" ]] || die "missing adjacent SHA256SUMS next to bundle ($BUNDLE_SUMS)"
fi

# 4. Check listening port conflicts early (before apt/certbot)
check_port_free() {
  local proto="$1"
  local port="$2"
  if command -v ss >/dev/null 2>&1; then
    local flag="-ltn"
    [[ "$proto" == "udp" ]] && flag="-lun"
    if ss "$flag" | awk 'NR>1 {print $4}' | grep -Eq "(^|:)${port}$"; then
      die "port ${port}/${proto} is already in use"
    fi
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import socket, sys
proto, port = sys.argv[1], int(sys.argv[2])
sock_type = socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM
s = socket.socket(socket.AF_INET, sock_type)
try:
    s.bind(("0.0.0.0", port))
except OSError:
    sys.exit(1)
finally:
    s.close()' "$proto" "$port" || die "port ${port}/${proto} is already in use"
  fi
}

check_port_free tcp 443
check_port_free udp 443
check_port_free tcp "$PANEL_PORT"
check_port_free tcp "$SUB_PORT"
check_port_free tcp 45153
check_port_free tcp 18080
check_port_free tcp 3097
check_port_free tcp 10085
check_port_free tcp 9999
if [[ -n "$EMAIL" ]]; then
  check_port_free tcp 80
fi

# 5. Install required OS dependencies (never upgrade system or flush firewall)
PRE_HAD_NGINX=0
command -v nginx >/dev/null 2>&1 && PRE_HAD_NGINX=1

PKGS=(nginx openssl ca-certificates curl tar python3 libsqlite3-0 iproute2)
if [[ -n "$EMAIL" ]]; then
  PKGS+=(certbot)
fi
MISSING_PKGS=()
for pkg in "${PKGS[@]}"; do
  if [[ "$pkg" == "libsqlite3-0" ]]; then
    if ! dpkg -s libsqlite3-0 >/dev/null 2>&1 && ! dpkg -s libsqlite3-0t64 >/dev/null 2>&1; then
      MISSING_PKGS+=("$pkg")
    fi
  elif ! dpkg -s "$pkg" >/dev/null 2>&1; then
    MISSING_PKGS+=("$pkg")
  fi
done
if (( ${#MISSING_PKGS[@]} > 0 )); then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y --no-install-recommends "${MISSING_PKGS[@]}"
fi

# Re-verify domain & region label & ports now that python3 and ss are guaranteed installed
validate_domain "$DOMAIN" || die "invalid --domain: $DOMAIN"
if [[ -n "$EMAIL" ]] && has_control_or_ws "$EMAIL"; then
  die "invalid --email (contains whitespace or control characters)"
fi
if [[ -n "$REGION_LABEL" ]]; then
  if python3 -c 'import sys; s=sys.argv[1]; sys.exit(0 if any(ord(c)<32 or ord(c)==127 for c in s) else 1)' "$REGION_LABEL"; then
    die "invalid --region-label (contains control characters)"
  fi
else
  REGION_LABEL="$DOMAIN"
fi

# Re-verify port 80 before certbot if iproute2/ss was just installed
if [[ -n "$EMAIL" ]]; then
  if [[ "$PRE_HAD_NGINX" -eq 0 ]]; then
    # Only stop nginx if THIS script just installed it and apt postinst started it
    if [[ -L /etc/nginx/sites-enabled/default ]]; then
      rm -f /etc/nginx/sites-enabled/default
    fi
    if [[ "$NO_START" -eq 0 ]] && systemctl is-active --quiet nginx; then
      systemctl stop nginx
    fi
  fi
  check_port_free tcp 80
fi

# 6. Acquire, verify SHA256SUMS, and safely inspect & extract release archive
umask 077
TMP_WORK="$(mktemp -d /tmp/nodepulse-install.XXXXXX)"
chmod 0700 "$TMP_WORK"

ARCHIVE_FILE=""
SUMS_FILE=""
if [[ -n "$BUNDLE_PATH" ]]; then
  ARCHIVE_FILE="$(cd "$(dirname "$BUNDLE_PATH")" && pwd)/$(basename "$BUNDLE_PATH")"
  SUMS_FILE="$(dirname "$ARCHIVE_FILE")/SHA256SUMS"
else
  ARCHIVE_NAME="nodepulse-${RELEASE_VERSION}-linux-amd64.tar.gz"
  BASE_URL="https://github.com/${REPO_SLUG}/releases/download/${RELEASE_VERSION}"
  ARCHIVE_FILE="$TMP_WORK/$ARCHIVE_NAME"
  SUMS_FILE="$TMP_WORK/SHA256SUMS"
  echo "[nodepulse-install] Downloading ${ARCHIVE_NAME} and SHA256SUMS (${RELEASE_VERSION})..."
  curl -fsSL --proto '=https' --tlsv1.2 -o "$SUMS_FILE" "${BASE_URL}/SHA256SUMS" || die "failed to download SHA256SUMS"
  curl -fsSL --proto '=https' --tlsv1.2 -o "$ARCHIVE_FILE" "${BASE_URL}/${ARCHIVE_NAME}" || die "failed to download ${ARCHIVE_NAME}"
fi

ARCHIVE_BASENAME="$(basename "$ARCHIVE_FILE")"
EXPECTED_SHA="$(awk -v target="$ARCHIVE_BASENAME" '
  {
    gsub(/^\*/, "", $2);
    sub(/^\.\//, "", $2);
    if ($2 == target) { print tolower($1); exit }
  }' "$SUMS_FILE")"
[[ "$EXPECTED_SHA" =~ ^[0-9a-f]{64}$ ]] || die "checksum entry for $ARCHIVE_BASENAME not found in $SUMS_FILE"
ACTUAL_SHA="$(sha256sum "$ARCHIVE_FILE" | awk '{print tolower($1)}')"
[[ "$EXPECTED_SHA" == "$ACTUAL_SHA" ]] || die "SHA256 mismatch for $ARCHIVE_BASENAME (expected $EXPECTED_SHA, got $ACTUAL_SHA)"
echo "[nodepulse-install] Checksum verified: $ARCHIVE_BASENAME ($ACTUAL_SHA)"

EXPECTED_ROOT="nodepulse-${RELEASE_VERSION}-linux-amd64"
UNPACK_DIR="$TMP_WORK/unpack"
mkdir -p "$UNPACK_DIR"

python3 - "$ARCHIVE_FILE" "$UNPACK_DIR" "$EXPECTED_ROOT" <<'PY'
import os, pathlib, shutil, sys, tarfile

archive_path = sys.argv[1]
unpack_dir = pathlib.Path(sys.argv[2]).resolve()
expected_root = sys.argv[3]
required_bins = {f"{expected_root}/bin/{name}" for name in ("nodepulse", "nodepulse-access", "xray", "hysteria")}
seen_bins = set()

with tarfile.open(archive_path, "r:gz") as tf:
    members = tf.getmembers()
    if not members:
        sys.stderr.write("archive is empty\n")
        sys.exit(1)

    for m in members:
        raw_name = m.name
        if not raw_name or raw_name.startswith("/") or "\\" in raw_name or "\x00" in raw_name:
            sys.stderr.write(f"unsafe archive entry path: {raw_name!r}\n")
            sys.exit(1)
        clean = raw_name.rstrip("/")
        if not clean:
            sys.stderr.write(f"empty archive entry path: {raw_name!r}\n")
            sys.exit(1)
        parts = clean.split("/")
        if any(p in ("", ".", "..") for p in parts):
            sys.stderr.write(f"traversal or empty segment in archive entry: {raw_name!r}\n")
            sys.exit(1)
        if parts[0] != expected_root:
            sys.stderr.write(f"unexpected archive root '{parts[0]}' (expected '{expected_root}')\n")
            sys.exit(1)
        if m.issym() or m.islnk() or m.ischr() or m.isblk() or m.isfifo() or m.isdev():
            sys.stderr.write(f"disallowed link or device entry in archive: {raw_name!r}\n")
            sys.exit(1)
        if not (m.isdir() or m.isfile()):
            sys.stderr.write(f"unsupported tar entry type for: {raw_name!r}\n")
            sys.exit(1)
        if m.isfile() and clean in required_bins:
            seen_bins.add(clean)

    missing = sorted(required_bins - seen_bins)
    if missing:
        sys.stderr.write(f"archive missing required binaries: {', '.join(missing)}\n")
        sys.exit(1)

    for m in members:
        clean = m.name.rstrip("/")
        target = (unpack_dir / clean).resolve()
        try:
            target.relative_to(unpack_dir)
        except ValueError:
            sys.stderr.write(f"target escapes unpack directory: {clean}\n")
            sys.exit(1)
        if m.isdir():
            target.mkdir(parents=True, exist_ok=True)
            os.chmod(target, 0o755)
        elif m.isfile():
            target.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(m)
            if src is None:
                sys.stderr.write(f"failed to read file from archive: {clean}\n")
                sys.exit(1)
            with src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
            os.chmod(target, 0o755 if clean.startswith(f"{expected_root}/bin/") else 0o644)
PY

ROOT_DIR="$UNPACK_DIR/$EXPECTED_ROOT"

# 7. Obtain or validate TLS certificate (safe path checks, keypair, domain match, validity, trust chain)
if [[ -n "$EMAIL" ]]; then
  echo "[nodepulse-install] Requesting Let's Encrypt certificate via certbot standalone for $DOMAIN..."
  certbot certonly --standalone --non-interactive --agree-tos --email "$EMAIL" -d "$DOMAIN"
  CERT_PATH="/etc/letsencrypt/live/${DOMAIN}/fullchain.pem"
  KEY_PATH="/etc/letsencrypt/live/${DOMAIN}/privkey.pem"
fi

CERT_PATH="$(validate_safe_tls_path "cert" "$CERT_PATH")"
KEY_PATH="$(validate_safe_tls_path "key" "$KEY_PATH")"

verify_certificate_bundle() {
  local cert="$1"
  local key="$2"
  local domain="$3"
  [[ -f "$cert" && -f "$key" ]] || die "certificate or key file missing"

  local cert_pub key_pub
  cert_pub="$(openssl x509 -in "$cert" -pubkey -noout 2>/dev/null)" || die "invalid X.509 PEM certificate: $cert"
  key_pub="$(openssl pkey -in "$key" -pubout 2>/dev/null)" || die "invalid PEM private key: $key"
  [[ "$cert_pub" == "$key_pub" ]] || die "TLS certificate and private key do not match"

  openssl x509 -in "$cert" -noout -checkend 0 >/dev/null 2>&1 || die "TLS certificate is expired: $cert"

  python3 - "$cert" "$domain" "$TMP_WORK" <<'PY'
import pathlib, re, subprocess, sys

cert_path = pathlib.Path(sys.argv[1])
domain = sys.argv[2].lower()
work = pathlib.Path(sys.argv[3])
raw = cert_path.read_text(encoding="utf-8", errors="replace")
blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", raw, flags=re.S)
if not blocks:
    sys.stderr.write("no PEM certificates found in cert file\n")
    sys.exit(1)

leaf = work / "verify-leaf.pem"
leaf.write_text(blocks[0] + "\n", encoding="utf-8")
cmd = ["openssl", "verify", "-verify_hostname", domain]
if len(blocks) > 1:
    chain = work / "verify-chain.pem"
    chain.write_text("\n".join(blocks[1:]) + "\n", encoding="utf-8")
    cmd.extend(["-untrusted", str(chain)])
cmd.append(str(leaf))
res = subprocess.run(cmd, capture_output=True, text=True)
if res.returncode != 0:
    sys.stderr.write(f"certificate trust/hostname verification failed: {res.stderr.strip()} {res.stdout.strip()}\n")
    sys.exit(1)
PY
}

verify_certificate_bundle "$CERT_PATH" "$KEY_PATH" "$DOMAIN"
echo "[nodepulse-install] Certificate verified for $DOMAIN"

# 8. Install all four binaries and optional assets
mkdir -p /usr/local/bin /usr/local/etc/xray "$XRAY_ASSET_DIR" /etc/hysteria /etc/nodepulse "$DATA_DIR"
chmod 0700 /etc/nodepulse "$DATA_DIR" /etc/hysteria

for b in nodepulse nodepulse-access xray hysteria; do
  install -m 0755 "$ROOT_DIR/bin/$b" "/usr/local/bin/$b"
done

if [[ -d "$ROOT_DIR/assets/xray" ]]; then
  for dat in geoip.dat geosite.dat; do
    if [[ -f "$ROOT_DIR/assets/xray/$dat" ]]; then
      install -m 0644 "$ROOT_DIR/assets/xray/$dat" "$XRAY_ASSET_DIR/$dat"
    fi
  done
fi

# 9. Resolve or generate admin password once (never in argv / ps / stdout)
ADMIN_PASS=""
if [[ -n "$PASSWORD_FILE" ]]; then
  IFS= read -r ADMIN_PASS < "$PASSWORD_FILE" || true
  ADMIN_PASS="${ADMIN_PASS%$'\r'}"
  if (( ${#ADMIN_PASS} < 12 || ${#ADMIN_PASS} > 128 )); then
    die "password in $PASSWORD_FILE must be 12-128 characters"
  fi
else
  ADMIN_PASS="$(python3 -c 'import secrets, string; chars = string.ascii_letters + string.digits; print("".join(secrets.choice(chars) for _ in range(24)))')"
fi

# 10. Run nodepulse init (fresh DB, zero clients, random hidden admin/sub paths, REALITY keys, valid Xray config)
INIT_JSON="$TMP_WORK/init-report.json"
INIT_ARGS=(
  init
  --config "$CONFIG_PATH"
  --domain "$DOMAIN"
  --cert "$CERT_PATH"
  --key "$KEY_PATH"
  --data-dir "$DATA_DIR"
  --xray-bin "$XRAY_BIN"
  --xray-config "$XRAY_CFG"
  --hysteria-bin "$HY2_BIN"
  --hysteria-config "$HY2_CFG"
  --panel-port "$PANEL_PORT"
  --sub-port "$SUB_PORT"
  --region-label "$REGION_LABEL"
)
if [[ -n "$PASSWORD_FILE" ]]; then
  "$NP_BIN" "${INIT_ARGS[@]}" --password-file "$PASSWORD_FILE" > "$INIT_JSON"
else
  printf '%s\n' "$ADMIN_PASS" | "$NP_BIN" "${INIT_ARGS[@]}" --password-stdin > "$INIT_JSON"
fi

ADMIN_BASE_PATH="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["admin_base_path"])' "$INIT_JSON")"
RAW_PREFIX="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["raw_prefix"])' "$INIT_JSON")"
CLASH_PREFIX="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["clash_prefix"])' "$INIT_JSON")"

# Save root-only install-info (0600)
PANEL_URL="https://${DOMAIN}:${PANEL_PORT}${ADMIN_BASE_PATH}/"
(
  umask 077
  printf 'Panel URL: %s\nAdmin Username: admin\nAdmin Password: %s\nDomain: %s\nPanel Port: %s\nSubscription Port: %s\nConfig Path: %s\nData Dir: %s\nTLS Cert: %s\nTLS Key: %s\n' \
    "$PANEL_URL" "$ADMIN_PASS" "$DOMAIN" "$PANEL_PORT" "$SUB_PORT" "$CONFIG_PATH" "$DATA_DIR" "$CERT_PATH" "$KEY_PATH" > "$INSTALL_INFO_PATH"
)
chmod 0600 "$INSTALL_INFO_PATH"
unset ADMIN_PASS

# 11. Configure nginx (panel TLS, subscription TLS, loopback fallback TLS)
HAS_IPV6=0
if python3 -c 'import socket, sys
try:
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.bind(("::1", 0))
    s.close()
    sys.exit(0)
except OSError:
    sys.exit(1)' 2>/dev/null; then
  HAS_IPV6=1
fi

NGINX_HTTP2_ON=""
NGINX_LISTEN_HTTP2=" http2"
NGINX_VER="$(nginx -v 2>&1 | sed -n 's/.*nginx\/\([0-9.]*\).*/\1/p')"
if [[ -n "$NGINX_VER" ]] && dpkg --compare-versions "$NGINX_VER" ge "1.25.1"; then
  NGINX_HTTP2_ON="    http2 on;"
  NGINX_LISTEN_HTTP2=""
fi

LISTEN_PANEL="    listen ${PANEL_PORT} ssl;"
LISTEN_SUB="    listen ${SUB_PORT} ssl;"
if [[ "$HAS_IPV6" -eq 1 ]]; then
  LISTEN_PANEL="${LISTEN_PANEL}"$'\n'"    listen [::]:${PANEL_PORT} ssl;"
  LISTEN_SUB="${LISTEN_SUB}"$'\n'"    listen [::]:${SUB_PORT} ssl;"
fi

mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled
cat > "$NGINX_SITE_AVAIL" <<EOF
server {
${LISTEN_PANEL}
${NGINX_HTTP2_ON}
    server_name ${DOMAIN};

    ssl_certificate "${CERT_PATH}";
    ssl_certificate_key "${KEY_PATH}";
    ssl_protocols TLSv1.2 TLSv1.3;

    location = ${ADMIN_BASE_PATH} {
        proxy_pass http://127.0.0.1:18080;
        proxy_http_version 1.1;
        proxy_set_header Host \$http_host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }

    location ${ADMIN_BASE_PATH}/ {
        proxy_pass http://127.0.0.1:18080;
        proxy_http_version 1.1;
        proxy_set_header Host \$http_host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }

    location / {
        return 404;
    }
}

server {
${LISTEN_SUB}
${NGINX_HTTP2_ON}
    server_name ${DOMAIN};

    ssl_certificate "${CERT_PATH}";
    ssl_certificate_key "${KEY_PATH}";
    ssl_protocols TLSv1.2 TLSv1.3;

    location / {
        proxy_pass http://127.0.0.1:3097;
        proxy_http_version 1.1;
        proxy_set_header Host \$http_host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}

server {
    listen 127.0.0.1:45153 ssl${NGINX_LISTEN_HTTP2};
${NGINX_HTTP2_ON}
    server_name ${DOMAIN};

    ssl_certificate "${CERT_PATH}";
    ssl_certificate_key "${KEY_PATH}";
    ssl_protocols TLSv1.2 TLSv1.3;

    location / {
        default_type text/html;
        return 200 '<!doctype html><html><head><meta charset="utf-8"><title>Welcome</title></head><body><h1>OK</h1></body></html>';
    }
}
EOF
chmod 0644 "$NGINX_SITE_AVAIL"
ln -sf "$NGINX_SITE_AVAIL" "$NGINX_SITE_EN"

# 12. Install generic certbot renewal deploy hook (restarts hysteria-server ONLY if active)
mkdir -p "$(dirname "$HOOK_PATH")"
cat > "$HOOK_PATH" <<'EOF'
#!/usr/bin/env bash
set -u
umask 077

RC=0
DETAIL=""

if systemctl is-active --quiet nginx; then
  if systemctl reload nginx; then
    DETAIL="nginx reloaded"
  else
    RC=1
    DETAIL="nginx reload failed"
  fi
fi

if systemctl is-active --quiet hysteria-server; then
  if systemctl restart hysteria-server; then
    DETAIL="${DETAIL:+$DETAIL; }hysteria-server restarted"
  else
    RC=1
    DETAIL="${DETAIL:+$DETAIL; }hysteria-server restart failed"
  fi
else
  DETAIL="${DETAIL:+$DETAIL; }hysteria-server inactive (not started)"
fi

if [[ -d /var/lib/nodepulse ]]; then
  NOW_TS="$(date +%s)"
  OK_BOOL="true"
  [[ "$RC" -ne 0 ]] && OK_BOOL="false"
  printf '{"hook_path":"%s","executed_at":%s,"exit_code":%s,"ok":%s,"detail":"%s"}\n' \
    "$0" "$NOW_TS" "$RC" "$OK_BOOL" "$DETAIL" > /var/lib/nodepulse/cert-renewal-result.json.tmp 2>/dev/null && \
    mv -f /var/lib/nodepulse/cert-renewal-result.json.tmp /var/lib/nodepulse/cert-renewal-result.json 2>/dev/null || true
fi

exit "$RC"
EOF
chmod 0755 "$HOOK_PATH"

# 13. Install systemd unit files with private UMask=0077
cat > /etc/systemd/system/nodepulse-access.service <<EOF
[Unit]
Description=NodePulse Per-Source Access Analytics Service
After=network.target
Before=nodepulse.service

[Service]
Type=simple
UMask=0077
ExecStart=${NP_ACCESS_BIN} --state-dir ${DATA_DIR}/access-analytics --geo-dir ${DATA_DIR}/access-geo
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/xray.service <<EOF
[Unit]
Description=Xray Service (NodePulse Managed)
After=network.target nss-lookup.target

[Service]
Type=simple
UMask=0077
Environment=XRAY_LOCATION_ASSET=${XRAY_ASSET_DIR}
Environment=XRAY_ACCESS_STATS_DIR=${DATA_DIR}/access-analytics/spool
ExecStart=${XRAY_BIN} run -config ${XRAY_CFG}
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/hysteria-server.service <<EOF
[Unit]
Description=Hysteria2 Server Service (NodePulse Managed)
After=network.target
ConditionPathExists=${HY2_CFG}

[Service]
Type=simple
UMask=0077
ExecStart=${HY2_BIN} server --config ${HY2_CFG}
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/nodepulse.service <<EOF
[Unit]
Description=NodePulse Control Plane & Subscription Gateway
After=network-online.target nginx.service nodepulse-access.service
Wants=network-online.target

[Service]
Type=simple
UMask=0077
ExecStart=${NP_BIN} serve --config ${CONFIG_PATH}
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

chmod 0644 /etc/systemd/system/nodepulse-access.service /etc/systemd/system/xray.service /etc/systemd/system/hysteria-server.service /etc/systemd/system/nodepulse.service

# 14. Validate nginx and xray configurations explicitly
nginx -t
XRAY_LOCATION_ASSET="$XRAY_ASSET_DIR" "$XRAY_BIN" run -test -c "$XRAY_CFG"
[[ ! -e "$HY2_CFG" ]] || die "unexpected Hysteria2 config created with zero clients"

# 15. Service activation (or explicit skip under --no-start)
if [[ "$NO_START" -eq 1 ]]; then
  echo "[nodepulse-install] --no-start specified: skipped systemctl daemon-reload and service starts."
  echo "[nodepulse-install] Verification complete (init, cert/chain, nginx -t, xray run -test, zero-client HY2 stopped)."
else
  systemctl daemon-reload
  systemctl enable --now nodepulse-access.service
  systemctl enable --now xray.service
  systemctl enable --now nodepulse.service
  # Enable boot recovery without starting an intentionally empty HY2 listener.
  systemctl enable hysteria-server.service
  systemctl enable nginx.service
  systemctl restart nginx.service
  for svc in nodepulse-access xray nodepulse nginx; do
    systemctl is-active --quiet "$svc" || die "service failed to start: $svc"
  done
  if systemctl is-active --quiet hysteria-server; then
    die "hysteria-server should remain stopped with zero clients"
  fi
fi

echo "[nodepulse-install] Installation succeeded."
echo "  Panel URL:        ${PANEL_URL}"
echo "  Credentials File: ${INSTALL_INFO_PATH} (mode 0600, root-only)"
echo "  Sub Prefixes:     raw=${RAW_PREFIX} clash=${CLASH_PREFIX}"
echo "  HY2 Status:       stopped (will start automatically after creating an enabled HY2 client)"
