#!/usr/bin/env bash
# Decrypt an archive made by age-export.sh. Run on a trusted workstation, never on the
# backup host. Usage: age-restore.sh ARCHIVE.tar.age IDENTITY_FILE TARGET_DIR
# Fetch the identity from Vault into a 0600 file (see docs/pqc/age-offsite-backups.md); never pass it in argv.
set -euo pipefail
umask 077
arc=${1:?usage: age-restore.sh ARCHIVE IDENTITY_FILE TARGET_DIR}
id=${2:?}; tgt=${3:?}
[ -r "$id" ] || { echo "identity unreadable" >&2; exit 1; }
if [ -f "$arc.sha256" ]; then ( cd "$(dirname "$arc")" && sha256sum -c "$(basename "$arc").sha256" ); fi
mkdir -p "$tgt"
age -d -i "$id" "$arc" | tar -C "$tgt" -xf -
