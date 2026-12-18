#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST_TOML="${ROOT_DIR}/rust/Cargo.toml"
PHP_SYNC="${ROOT_DIR}/php/sync.php"

RUST_VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "${RUST_TOML}" | head -n 1)"
PHP_VERSION="$(sed -n "s/^define('HUMOCO_SYNC_SERVER_VERSION', '\([^']*\)');/\1/p" "${PHP_SYNC}" | head -n 1)"

if [[ -z "${RUST_VERSION}" ]]; then
  echo "ERROR: Could not parse version from ${RUST_TOML}" >&2
  exit 1
fi
if [[ -z "${PHP_VERSION}" ]]; then
  echo "ERROR: Could not parse HUMOCO_SYNC_SERVER_VERSION from ${PHP_SYNC}" >&2
  exit 1
fi
if [[ "${RUST_VERSION}" != "${PHP_VERSION}" ]]; then
  echo "ERROR: human-money-postbox version mismatch: rust/Cargo.toml=${RUST_VERSION} != php/sync.php=${PHP_VERSION}" >&2
  exit 1
fi

echo "OK: human-money-postbox versions synchronized (${RUST_VERSION})"
