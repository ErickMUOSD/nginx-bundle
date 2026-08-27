#!/usr/bin/env bash
#
# cosmic-cert-manager — Caddy certificate rotation deploy script (agentless).
#
# Same contract, exit codes and safety properties as deploy-scripts/nginx/deploy.sh — the
# CONFIG-TEST and RELOAD steps differ, plus one thing neither nginx nor Apache needs (see
# "Caddy runs unprivileged" below). The service runs this script over SSH on a target host
# AFTER it has SFTP-uploaded the freshly issued full-chain + private key into a private staging
# directory. It NEVER contacts a CA and NEVER receives key bytes on the command line — the bytes
# arrive only as the uploaded staging files (Principle VI / FR-005).
#
# This is for a Caddy site that serves an EXTERNALLY issued certificate, i.e. one whose site
# block pins the files explicitly:
#
#     example.com {
#         tls /etc/ssl/caddy/site.crt /etc/ssl/caddy/site.key
#     }
#
# A site left on Caddy's automatic HTTPS manages its own certificate and must NOT be rotated
# from here — the two would fight over the same endpoint.
#
# Contract — environment variables provided by the deployer (SshScriptTarget):
#   CERT_FILE    staged NEW full-chain PEM (uploaded, mode 0600)        [required]
#   KEY_FILE     staged NEW private-key PEM (uploaded, mode 0600)       [required]
#   CERT_PATH    destination named first in the site's `tls` directive  [required]
#   KEY_PATH     destination named second in the site's `tls` directive [required]
#   DOMAIN       primary domain (logging only)                          [optional]
#   RELOAD_CMD   reload override; default `caddy reload --config ...`   [optional]
#   STAGING_DIR  the staging dir holding CERT_FILE/KEY_FILE             [optional, deployer cleans up]
#
# Caddy-specific, all optional with safe defaults:
#   CADDY_CONFIG path to the Caddyfile or JSON config; default /etc/caddy/Caddyfile
#   CERT_MODE    mode for the installed certificate; default 0644
#   KEY_MODE     mode for the installed private key;  default 0600
#   KEY_GROUP    group to own the installed key (e.g. `caddy`); default unset
#
# Caddy runs unprivileged. nginx and Apache read their certificates as root during startup and
# reload, so a 0600 key owned by the deploy user works. Caddy under systemd typically runs as
# the `caddy` user for its whole life and re-reads the files on reload AS THAT USER — a 0600 key
# owned by someone else is unreadable and the reload fails. Either run the deploy as the caddy
# user, or set KEY_GROUP=caddy and KEY_MODE=0640.
#
# Exit codes: 0 ok · 1 missing inputs · 2 cert/key mismatch · 3 caddy config invalid · 4 reload failed.
# Idempotent and fail-closed: on any pre-reload error Caddy is left untouched on its previous
# cert; if the new config fails validation the just-written files are rolled back before failing.

set -euo pipefail

log()  { echo "[certmgr-caddy] $*"; }
fail() { echo "[certmgr-caddy] ERROR: $*" >&2; }

: "${CERT_FILE:?CERT_FILE is required}"
: "${KEY_FILE:?KEY_FILE is required}"
: "${CERT_PATH:?CERT_PATH is required}"
: "${KEY_PATH:?KEY_PATH is required}"
DOMAIN="${DOMAIN:-unknown}"
CADDY_CONFIG="${CADDY_CONFIG:-/etc/caddy/Caddyfile}"
CERT_MODE="${CERT_MODE:-0644}"

# The deployer's ABI carries only the seven contract variables, so these cannot be injected
# per-rotation from the platform — the working default has to be derived HERE. A packaged Caddy
# runs as the `caddy` user, so when that group exists the key is installed group-readable for
# it; otherwise the private default stands. Both stay overridable for a hand-rolled install.
KEY_GROUP="${KEY_GROUP:-}"
if [ -z "$KEY_GROUP" ] && getent group caddy >/dev/null 2>&1; then KEY_GROUP="caddy"; fi
if [ -n "${KEY_MODE:-}" ]; then :; elif [ -n "$KEY_GROUP" ]; then KEY_MODE=0640; else KEY_MODE=0600; fi

# ── 0. Resolve the binary and the config adapter ONCE ─────────────────────────────────────────────
if ! command -v caddy >/dev/null 2>&1; then
    fail "no caddy binary on PATH — cannot validate or reload"
    exit 1
fi
if [ ! -s "$CADDY_CONFIG" ]; then
    fail "caddy config not found or empty: $CADDY_CONFIG (set CADDY_CONFIG)"
    exit 1
fi

# A .json config is native; anything else is a Caddyfile and needs the adapter named explicitly,
# otherwise `caddy validate` refuses to guess.
ADAPTER_ARGS=""
case "$CADDY_CONFIG" in
    *.json) ADAPTER_ARGS="" ;;
    *)      ADAPTER_ARGS="--adapter caddyfile" ;;
esac
RELOAD_CMD="${RELOAD_CMD:-caddy reload --config '$CADDY_CONFIG' $ADAPTER_ARGS --force} "

# ── 1. Sanity: the staged files exist and are non-empty ──────────────────────────────────────────
if [ ! -s "$CERT_FILE" ]; then fail "staged certificate missing or empty: $CERT_FILE"; exit 1; fi
if [ ! -s "$KEY_FILE"  ]; then fail "staged private key missing or empty: $KEY_FILE";  exit 1; fi

# ── 2. Safety gate: the NEW key must match the NEW cert BEFORE we touch the live files ───────────
# Compare the public key derived from the leaf certificate with the public key derived from the
# private key. A mismatch here means a bad pair — abort while Caddy still serves the previous
# cert. An openssl parse failure leaves the variable empty, which the -z test also rejects.
cert_pub="$(openssl x509 -in "$CERT_FILE" -noout -pubkey 2>/dev/null | openssl sha256 2>/dev/null || true)"
key_pub="$(openssl pkey  -in "$KEY_FILE"  -pubout      2>/dev/null | openssl sha256 2>/dev/null || true)"
if [ -z "$cert_pub" ] || [ "$cert_pub" != "$key_pub" ]; then
    fail "certificate and private key do not match — aborting (caddy left on previous cert)"
    exit 2
fi

mkdir -p "$(dirname "$CERT_PATH")" "$(dirname "$KEY_PATH")"

# ── 3. Atomic install (rename is atomic on the same filesystem, so Caddy never reads a partial
#       file) with a one-generation backup so we can roll back if validation fails ────────────────
install_atomic() {
    local src="$1" dst="$2" mode="$3" tmp
    tmp="$(mktemp "${dst}.certmgr.XXXXXX")"
    cp "$src" "$tmp"
    chmod "$mode" "$tmp"
    # Group ownership is set on the TEMP file so the destination is never briefly unreadable
    # by the caddy user mid-rotation.
    if [ -n "$KEY_GROUP" ] && [ "$dst" = "$KEY_PATH" ]; then
        chgrp "$KEY_GROUP" "$tmp"
    fi
    [ -f "$dst" ] && cp -p "$dst" "${dst}.certmgr-prev"
    mv -f "$tmp" "$dst"
}

rollback() {
    [ -f "${KEY_PATH}.certmgr-prev"  ] && mv -f "${KEY_PATH}.certmgr-prev"  "$KEY_PATH"  || true
    [ -f "${CERT_PATH}.certmgr-prev" ] && mv -f "${CERT_PATH}.certmgr-prev" "$CERT_PATH" || true
}

# Key first, then cert — order chosen so a crash never leaves a new cert without its key.
install_atomic "$KEY_FILE"  "$KEY_PATH"  "$KEY_MODE"
install_atomic "$CERT_FILE" "$CERT_PATH" "$CERT_MODE"

# ── 4. Validate the Caddy configuration with the new material; roll back on failure ──────────────
# shellcheck disable=SC2086  # ADAPTER_ARGS is deliberately word-split (empty or two words)
if ! caddy validate --config "$CADDY_CONFIG" $ADAPTER_ARGS >/dev/null 2>&1; then
    fail "caddy validate failed with the new certificate — rolling back"
    rollback
    exit 3
fi

# ── 5. Graceful reload (Caddy swaps the config with zero downtime and no dropped connections) ────
# `caddy reload` talks to the admin endpoint (localhost:2019 by default). If the config sets
# `admin off`, this fails — point RELOAD_CMD at `systemctl reload caddy` instead.
if ! eval "$RELOAD_CMD"; then
    fail "reload command failed (\"$RELOAD_CMD\") — rolling back"
    rollback
    exit 4
fi

# ── 6. Success: discard the backups ──────────────────────────────────────────────────────────────
rm -f "${CERT_PATH}.certmgr-prev" "${KEY_PATH}.certmgr-prev" 2>/dev/null || true

log "CERTMGR-CADDY-DEPLOY-OK domain=$DOMAIN cert=$CERT_PATH"
