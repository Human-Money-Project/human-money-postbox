#!/usr/bin/env bash
# Interactive offline release signer & publisher for human-money-postbox.
# Reuses existing offline Ed25519 keys from human-money-app (default: ~/humoco-keys/release-v1.key.json)
# with strict domain separation (`HUMOCO-POSTBOX-RELEASE-MANIFEST-V1\n`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

REPO="Human-Money-Project/human-money-postbox"
KEYS_DIR="${HUMOCO_KEYS_DIR:-$HOME/humoco-keys}"
MANIFEST_KEY=""
MANIFEST_SEQ=""
SECURITY_RELEASE=0
NOTES_EN=""
NOTES_DE=""
KEEP_DIR=""
AUTO_PUBLISH=1
FORCE_IPV4=1
TAG=""

usage() {
    cat <<'EOF'
Usage: publish-release.sh [tag] [options]

Arguments:
  [tag]                    GitHub release tag (default: v<version> from rust/Cargo.toml)

Options:
  --repo <owner/name>      GitHub repository (default: Human-Money-Project/human-money-postbox)
  --keys-dir <dir>         Directory holding private release keys (default: $HUMOCO_KEYS_DIR or ~/humoco-keys)
  --manifest-key <path>    Encrypted Ed25519 manifest key JSON (default: <keys-dir>/release-v1.key.json)
  --manifest-seq <n>       Explicit monotonic manifest_seq (default: live seq + 1)
  --security               Mark release as security=true (triggers admin alert banner + notification)
  --notes-en <text>        Optional short English release summary
  --notes-de <text>        Optional short German release summary
  --keep-dir <dir>         Keep downloaded and signed artifacts in <dir>
  --no-ipv4                Do not force IPv4 (curl -4) during downloads
  --no-publish             Keep release as signed draft instead of publishing automatically
  -h, --help               Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --repo)
            REPO="${2:-}"
            shift 2
            ;;
        --keys-dir)
            KEYS_DIR="${2:-}"
            shift 2
            ;;
        --manifest-key)
            MANIFEST_KEY="${2:-}"
            shift 2
            ;;
        --manifest-seq)
            MANIFEST_SEQ="${2:-}"
            shift 2
            ;;
        --security)
            SECURITY_RELEASE=1
            shift
            ;;
        --notes-en)
            NOTES_EN="${2:-}"
            shift 2
            ;;
        --notes-de)
            NOTES_DE="${2:-}"
            shift 2
            ;;
        --keep-dir)
            KEEP_DIR="${2:-}"
            shift 2
            ;;
        --no-ipv4)
            FORCE_IPV4=0
            shift
            ;;
        --no-publish)
            AUTO_PUBLISH=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --*)
            echo "ERROR: Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
        *)
            if [[ -n "$TAG" ]]; then
                echo "ERROR: Unexpected positional argument: $1" >&2
                usage >&2
                exit 1
            fi
            TAG="$1"
            shift
            ;;
    esac
done

for cmd in gh node curl; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "ERROR: Required command '${cmd}' not found." >&2
        exit 1
    fi
done

if [[ -z "$TAG" ]]; then
    CARGO_VER="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "${ROOT_DIR}/rust/Cargo.toml" | head -n 1)"
    if [[ -z "$CARGO_VER" ]]; then
        echo "ERROR: Could not detect version in rust/Cargo.toml; pass [tag] explicitly." >&2
        exit 1
    fi
    TAG="v${CARGO_VER}"
fi

if [[ -z "$MANIFEST_KEY" ]]; then
    MANIFEST_KEY="${KEYS_DIR}/release-v1.key.json"
fi
if [[ ! -f "$MANIFEST_KEY" ]]; then
    echo "ERROR: Manifest key file not found: ${MANIFEST_KEY}" >&2
    exit 1
fi

if [[ -z "${HUMOCO_RELEASE_KEY_PASSPHRASE:-}" ]]; then
    read -rsp "Enter passphrase for ${MANIFEST_KEY}: " HUMOCO_RELEASE_KEY_PASSPHRASE
    echo
fi
if [[ -z "${HUMOCO_RELEASE_KEY_PASSPHRASE}" ]]; then
    echo "ERROR: Passphrase cannot be empty." >&2
    exit 1
fi
export HUMOCO_RELEASE_KEY_PASSPHRASE

# Verify decryption upfront before downloading release assets.
node --input-type=module -e "
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
const mod = await import(pathToFileURL(process.argv[2]).href);
const keyData = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
mod.decryptPrivateKey(keyData, process.env.HUMOCO_RELEASE_KEY_PASSPHRASE);
" "$MANIFEST_KEY" "${SCRIPT_DIR}/postbox-release-manifest.mjs"

CURL_OPTS=(-fsSL --proto '=https' --tlsv1.2 --max-time 30)
if [[ "$FORCE_IPV4" -eq 1 ]]; then
    CURL_OPTS=(-4 "${CURL_OPTS[@]}")
fi

WORK_DIR=""
if [[ -n "$KEEP_DIR" ]]; then
    mkdir -p "$KEEP_DIR"
    WORK_DIR="$KEEP_DIR"
else
    WORK_DIR="$(mktemp -d)"
    trap 'rm -rf "$WORK_DIR"' EXIT
fi

# Determine live manifest_seq to prevent accidental rollback.
PREV_SEQ=0
LIVE_MANIFEST="${WORK_DIR}/live-manifest.json"
LIVE_URL="https://github.com/${REPO}/releases/latest/download/postbox-release-manifest.json"
if curl "${CURL_OPTS[@]}" "$LIVE_URL" -o "$LIVE_MANIFEST" 2>/dev/null; then
    PREV_SEQ="$(node "${SCRIPT_DIR}/postbox-release-manifest.mjs" inspect-seq --manifest "$LIVE_MANIFEST")"
    echo "Current live manifest_seq: ${PREV_SEQ}"
else
    echo "No previous live postbox-release-manifest.json found (starting at manifest_seq=1)."
fi
rm -f "$LIVE_MANIFEST"

if [[ -z "$MANIFEST_SEQ" ]]; then
    MANIFEST_SEQ=$((PREV_SEQ + 1))
else
    if ! [[ "$MANIFEST_SEQ" =~ ^[1-9][0-9]*$ ]]; then
        echo "ERROR: --manifest-seq must be a positive integer." >&2
        exit 1
    fi
    if [[ "$MANIFEST_SEQ" -le "$PREV_SEQ" ]]; then
        echo "ERROR: --manifest-seq (${MANIFEST_SEQ}) must be greater than live seq (${PREV_SEQ})." >&2
        exit 1
    fi
fi

echo "Downloading draft release assets for ${REPO} ${TAG}..."
gh release download "$TAG" --repo "$REPO" --dir "$WORK_DIR" --clobber

DRAFT_JSON="${WORK_DIR}/postbox-release-manifest.draft.json"
if [[ ! -f "$DRAFT_JSON" ]]; then
    echo "ERROR: Draft manifest not found at ${DRAFT_JSON}." >&2
    exit 1
fi

MANIFEST_OUT="${WORK_DIR}/postbox-release-manifest.json"
SUMS_OUT="${WORK_DIR}/SHA256SUMS"

SIGN_ARGS=(
    sign-manifest
    --key "$MANIFEST_KEY"
    --input "$DRAFT_JSON"
    --out "$MANIFEST_OUT"
    --artifacts-dir "$WORK_DIR"
    --sums-out "$SUMS_OUT"
    --manifest-seq "$MANIFEST_SEQ"
    --passphrase-env HUMOCO_RELEASE_KEY_PASSPHRASE
)
if [[ "$SECURITY_RELEASE" -eq 1 ]]; then
    SIGN_ARGS+=(--security)
fi
if [[ -n "$NOTES_EN" ]]; then
    SIGN_ARGS+=(--notes-en "$NOTES_EN")
fi
if [[ -n "$NOTES_DE" ]]; then
    SIGN_ARGS+=(--notes-de "$NOTES_DE")
fi

node "${SCRIPT_DIR}/postbox-release-manifest.mjs" "${SIGN_ARGS[@]}"

PUBKEY="$(node -e "const fs = require('node:fs'); const k = JSON.parse(fs.readFileSync(process.argv[1], 'utf8')); if (!k.public_key_hex) process.exit(1); console.log(k.public_key_hex);" "$MANIFEST_KEY")"
node "${SCRIPT_DIR}/postbox-release-manifest.mjs" verify-manifest \
    --manifest "$MANIFEST_OUT" \
    --pubkey "$PUBKEY" \
    --backup-pubkey "$PUBKEY"

echo "Uploading signed postbox-release-manifest.json and SHA256SUMS to ${TAG}..."
gh release upload "$TAG" --repo "$REPO" "$MANIFEST_OUT" "$SUMS_OUT" --clobber

echo "Removing draft manifest asset from ${TAG}..."
gh release delete-asset "$TAG" postbox-release-manifest.draft.json --repo "$REPO" --yes || true

if [[ "$AUTO_PUBLISH" -eq 1 ]]; then
    echo "Publishing release ${TAG}..."
    gh release edit "$TAG" --repo "$REPO" --draft=false
    echo "Published ${REPO} ${TAG} (manifest_seq=${MANIFEST_SEQ})."
    echo "Tip: Mirror ${MANIFEST_OUT} to https://manifest.menschlich-miteinander.org/postbox-release-manifest.json."
else
    echo "Release ${TAG} remains a signed draft (--no-publish)."
fi
