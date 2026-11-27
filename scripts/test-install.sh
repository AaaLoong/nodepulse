#!/usr/bin/env bash
set -euo pipefail

# Focused syntax and early-refusal verification for scripts/install.sh
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INSTALL_SH="$REPO_ROOT/scripts/install.sh"

echo "[test-install] 1. bash syntax check..."
bash -n "$INSTALL_SH"

echo "[test-install] 2. --help exits 0..."
"$INSTALL_SH" --help >/dev/null

expect_fail() {
  local desc="$1"
  shift
  local out rc
  set +e
  out="$("$INSTALL_SH" "$@" 2>&1)"
  rc=$?
  set -e
  if [[ "$rc" -eq 0 ]]; then
    echo "[FAIL] expected failure for '$desc', but exited 0" >&2
    exit 1
  fi
  echo "[PASS] $desc (exit=$rc)"
}

echo "[test-install] 3. Early refusal checks..."
expect_fail "missing arguments"
expect_fail "unknown flag" --unknown-flag
expect_fail "CLI --password rejected" --domain node.example.com --email ops@example.com --password SecretPassword123
expect_fail "CLI --admin-password rejected" --domain node.example.com --email ops@example.com --admin-password SecretPassword123

if [[ "$(id -u)" -ne 0 ]]; then
  expect_fail "non-root execution refused" --domain node.example.com --email ops@example.com
fi

# When running as root on Ubuntu 24.04 x86_64, test deeper early refusal paths too
if [[ "$(id -u)" -eq 0 && -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  if [[ "${ID:-}" == "ubuntu" && "${VERSION_ID:-}" == "24.04" && "$(uname -m)" == "x86_64" ]]; then
    TMPD="$(mktemp -d)"
    trap 'rm -rf "$TMPD"' EXIT

    expect_fail "missing --domain" --email ops@example.com --no-start
    expect_fail "bad domain (IP)" --domain 203.0.113.10 --email ops@example.com --no-start
    expect_fail "bad domain (shell metachar)" --domain 'bad;id.example.com' --email ops@example.com --no-start
    expect_fail "cert without key" --domain node.example.com --cert /nonexistent/fullchain.pem --no-start
    expect_fail "both email and cert/key" --domain node.example.com --email ops@example.com --cert /nonexistent/a --key /nonexistent/b --no-start
    expect_fail "missing local bundle" --domain node.example.com --email ops@example.com --bundle "$TMPD/missing.tar.gz" --no-start

    touch "$TMPD/fake.tar.gz"
    expect_fail "bundle missing adjacent SHA256SUMS" --domain node.example.com --email ops@example.com --bundle "$TMPD/fake.tar.gz" --no-start

    printf '0000000000000000000000000000000000000000000000000000000000000000  fake.tar.gz\n' > "$TMPD/SHA256SUMS"
    touch "$TMPD/cert.pem" "$TMPD/key.pem"
    expect_fail "bundle checksum mismatch" --domain node.example.com --cert "$TMPD/cert.pem" --key "$TMPD/key.pem" --bundle "$TMPD/fake.tar.gz" --no-start

    printf 'StrongPass123456\n' > "$TMPD/pw.txt"
    chmod 0644 "$TMPD/pw.txt"
    expect_fail "insecure password-file permissions (0644)" --domain node.example.com --cert "$TMPD/cert.pem" --key "$TMPD/key.pem" --password-file "$TMPD/pw.txt" --no-start
  fi
fi

echo "[test-install] All installer early-refusal checks passed."
