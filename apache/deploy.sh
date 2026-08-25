#!/usr/bin/env bash
#
# cosmic-cert-manager — Apache httpd certificate rotation deploy script (agentless).
#
# Same contract, exit codes and safety properties as deploy-scripts/nginx/deploy.sh — only the
# CONFIG-TEST and RELOAD steps differ, because they are the only server-specific parts. The
# service runs this script over SSH on a target host AFTER it has SFTP-uploaded the freshly
# issued full-chain + private key into a private staging directory. The script installs the new
# material into the paths Apache reads, validates the configuration, and triggers a graceful
# reload. It NEVER contacts a CA and NEVER receives key bytes on the command line — the bytes
# arrive only as the uploaded staging files (Principle VI / FR-005).
#
# Contract — environment variables provided by the deployer (SshScriptTarget):
#   CERT_FILE    staged NEW full-chain PEM (uploaded, mode 0600)        [required]
#   KEY_FILE     staged NEW private-key PEM (uploaded, mode 0600)       [required]
#   CERT_PATH    destination Apache reads as `SSLCertificateFile`       [required]
#   KEY_PATH     destination Apache reads as `SSLCertificateKeyFile`    [required]
#   DOMAIN       primary domain (logging only)                          [optional]
#   RELOAD_CMD   reload override; default `<apachectl> -k graceful`     [optional]
#   STAGING_DIR  the staging dir holding CERT_FILE/KEY_FILE             [optional, deployer cleans up]
#
# Exit codes: 0 ok · 1 missing inputs · 2 cert/key mismatch · 3 apache config invalid · 4 reload failed.
# Idempotent and fail-closed: on any pre-reload error Apache is left untouched on its previous
# cert; if the new config fails validation the just-written files are rolled back before failing.
#
# On the chain: Apache 2.4.8+ reads the full chain from SSLCertificateFile, so the uploaded
# fullchain PEM goes there unchanged. Older builds need the intermediates in a separate
# SSLCertificateChainFile — that vhost layout is the operator's concern, not this script's.

set -euo pipefail

log()  { echo "[certmgr-apache] $*"; }
fail() { echo "[certmgr-apache] ERROR: $*" >&2; }

: "${CERT_FILE:?CERT_FILE is required}"
: "${KEY_FILE:?KEY_FILE is required}"
: "${CERT_PATH:?CERT_PATH is required}"
: "${KEY_PATH:?KEY_PATH is required}"
DOMAIN="${DOMAIN:-unknown}"

# ── 0. Resolve the control binary ONCE so validate and reload cannot disagree ─────────────────────
# apachectl on RHEL/Amazon Linux/SUSE, apache2ctl on Debian/Ubuntu, bare httpd as a last resort.
APACHECTL=""
for candidate in apachectl apache2ctl; do
    if command -v "$candidate" >/dev/null 2>&1; then APACHECTL="$candidate"; break; fi
done
if [ -z "$APACHECTL" ] && command -v httpd >/dev/null 2>&1; then APACHECTL="httpd"; fi
if [ -z "$APACHECTL" ]; then
    fail "no apachectl, apache2ctl or httpd on PATH — cannot validate or reload"
    exit 1
fi

# `configtest` is the apachectl/apache2ctl spelling; bare httpd only understands -t.
if [ "$APACHECTL" = "httpd" ]; then TEST_CMD="httpd -t"; else TEST_CMD="$APACHECTL configtest"; fi
RELOAD_CMD="${RELOAD_CMD:-$APACHECTL -k graceful}"

# ── 1. Sanity: the staged files exist and are non-empty ──────────────────────────────────────────
if [ ! -s "$CERT_FILE" ]; then fail "staged certificate missing or empty: $CERT_FILE"; exit 1; fi
if [ ! -s "$KEY_FILE"  ]; then fail "staged private key missing or empty: $KEY_FILE";  exit 1; fi

# ── 2. Safety gate: the NEW key must match the NEW cert BEFORE we touch the live files ───────────
# Compare the public key derived from the leaf certificate with the public key derived from the
# private key. A mismatch here means a bad pair — abort while Apache still serves the previous
# cert. An openssl parse failure leaves the variable empty, which the -z test also rejects.
cert_pub="$(openssl x509 -in "$CERT_FILE" -noout -pubkey 2>/dev/null | openssl sha256 2>/dev/null || true)"
key_pub="$(openssl pkey  -in "$KEY_FILE"  -pubout      2>/dev/null | openssl sha256 2>/dev/null || true)"
if [ -z "$cert_pub" ] || [ "$cert_pub" != "$key_pub" ]; then
    fail "certificate and private key do not match — aborting (apache left on previous cert)"
    exit 2
fi

mkdir -p "$(dirname "$CERT_PATH")" "$(dirname "$KEY_PATH")"

# ── 3. Atomic install (rename is atomic on the same filesystem, so Apache never reads a partial
#       file) with a one-generation backup so we can roll back if the config test fails ───────────
install_atomic() {
    local src="$1" dst="$2" mode="$3" tmp
    tmp="$(mktemp "${dst}.certmgr.XXXXXX")"
    cp "$src" "$tmp"
    chmod "$mode" "$tmp"
    [ -f "$dst" ] && cp -p "$dst" "${dst}.certmgr-prev"
    mv -f "$tmp" "$dst"
}

rollback() {
    [ -f "${KEY_PATH}.certmgr-prev"  ] && mv -f "${KEY_PATH}.certmgr-prev"  "$KEY_PATH"  || true
    [ -f "${CERT_PATH}.certmgr-prev" ] && mv -f "${CERT_PATH}.certmgr-prev" "$CERT_PATH" || true
}

# Key first (0600), then cert (0644) — order chosen so a crash never leaves a new cert without its key.
install_atomic "$KEY_FILE"  "$KEY_PATH"  600
install_atomic "$CERT_FILE" "$CERT_PATH" 644

# ── 4. Validate the Apache configuration with the new material; roll back on failure ─────────────
if ! eval "$TEST_CMD" >/dev/null 2>&1; then
    fail "\"$TEST_CMD\" failed with the new certificate — rolling back"
    rollback
    exit 3
fi

# ── 5. Graceful reload (SIGUSR1: workers finish in-flight requests, then pick up the new cert) ───
if ! eval "$RELOAD_CMD"; then
    fail "reload command failed (\"$RELOAD_CMD\") — rolling back"
    rollback
    exit 4
fi

# ── 6. Success: discard the backups ──────────────────────────────────────────────────────────────
rm -f "${CERT_PATH}.certmgr-prev" "${KEY_PATH}.certmgr-prev" 2>/dev/null || true

log "CERTMGR-APACHE-DEPLOY-OK domain=$DOMAIN cert=$CERT_PATH"
