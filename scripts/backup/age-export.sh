#!/usr/bin/env bash
# Encrypt a directory (or file) with age post-quantum hybrid recipients
# (ML-KEM-768 + X25519, age >= 1.3) and write <name>-<UTC stamp>.tar.age to DEST.
# Needs only the PUBLIC recipients file. The identity never touches this host.
#
# Usage: age-export.sh SOURCE DEST [RECIPIENTS_FILE]
#   RECIPIENTS_FILE defaults to $AGE_RECIPIENTS or /etc/age-backup/recipients.txt
set -euo pipefail
umask 077

src=${1:?usage: age-export.sh SOURCE DEST [RECIPIENTS_FILE]}
dest=${2:?usage: age-export.sh SOURCE DEST [RECIPIENTS_FILE]}
rcpt=${3:-${AGE_RECIPIENTS:-/etc/age-backup/recipients.txt}}

die() { echo "age-export: $*" >&2; exit 1; }

command -v age >/dev/null || die "age not found"
ver=$(age --version | sed 's/^v//')
[ "$(printf '%s\n1.3.0\n' "$ver" | sort -V | head -1)" = "1.3.0" ] || die "age $ver < 1.3.0 (no post-quantum support)"
[ -e "$src" ] || die "source $src missing"
[ -r "$rcpt" ] || die "recipients file $rcpt unreadable"
# Refuse classical-only or malformed recipients: every non-comment line must be age1pq1...
if grep -vE '^\s*(#|$)' "$rcpt" | grep -qvE '^age1pq1[a-z0-9]+$'; then
  die "recipients file has a non-post-quantum entry (every line must be age1pq1...)"
fi
grep -qE '^age1pq1' "$rcpt" || die "recipients file has no recipient"
mkdir -p "$dest"; dest=$(cd "$dest" && pwd)

name=$(basename "$(readlink -f "$src")")
out="$dest/${name}-$(date -u +%Y%m%dT%H%M%SZ).tar.age"
tmp="$out.partial"
trap 'rm -f "$tmp"' EXIT

tar -C "$(dirname "$(readlink -f "$src")")" -cf - "$name" | age -R "$rcpt" -o "$tmp"
mv "$tmp" "$out"
( cd "$dest" && sha256sum "$(basename "$out")" > "$out.sha256" )
echo "$out"
