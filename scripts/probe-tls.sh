#!/usr/bin/env bash
# Read-only TLS probe: prints key type, signature, issuer, expiry and negotiated
# group for each host:port. Usage: scripts/probe-tls.sh es01.lab.thewortmans.org:9200 ...
set -u
for hp in "$@"; do
  host=${hp%:*}
  out=$(timeout 10 openssl s_client -connect "$hp" -servername "$host" -showcerts </dev/null 2>/dev/null) \
    || { echo "$hp UNREACHABLE"; continue; }
  leaf=$(printf '%s\n' "$out" | openssl x509 2>/dev/null)
  keytype=$(printf '%s\n' "$leaf" | openssl x509 -noout -text | awk -F': ' '/Public Key Algorithm/{a=$2} /Public-Key:/{b=$2} /ASN1 OID/{c=$2} END{print a" "b" "c}')
  sig=$(printf '%s\n' "$leaf" | openssl x509 -noout -text | awk -F': ' '/Signature Algorithm/{print $2; exit}')
  issuer=$(printf '%s\n' "$leaf" | openssl x509 -noout -issuer | sed 's/^issuer=//')
  until=$(printf '%s\n' "$leaf" | openssl x509 -noout -enddate | cut -d= -f2)
  group=$(printf '%s\n' "$out" | awk -F': ' '/Negotiated TLS1.3 group|Server Temp Key/{print $2; exit}')
  proto=$(printf '%s\n' "$out" | awk -F': ' '/Protocol *:/{print $2; exit}')
  echo "$hp | $proto | key: $keytype | sig: $sig | group: ${group:-n/a} | issuer: $issuer | notAfter: $until"
done
