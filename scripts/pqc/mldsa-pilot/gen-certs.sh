#!/usr/bin/env bash
# Generate a throwaway ML-DSA-65 root + leaf (and an ECDSA-P256 control) in ./out (gitignored).
set -euo pipefail
cd "$(dirname "$0")"; mkdir -p out; cd out
umask 077
for alg in ML-DSA-65 EC; do
  p=$([ $alg = EC ] && echo ec || echo mldsa)
  if [ $alg = EC ]; then openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $p-root.key 2>/dev/null
                         openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $p-leaf.key 2>/dev/null
  else openssl genpkey -algorithm $alg -out $p-root.key; openssl genpkey -algorithm $alg -out $p-leaf.key; fi
  openssl req -x509 -new -key $p-root.key -subj "/CN=pilot $p root (test only)" -days 30 \
    -addext basicConstraints=critical,CA:TRUE -addext subjectKeyIdentifier=hash -addext keyUsage=critical,keyCertSign,cRLSign -out $p-root.pem
  openssl req -new -key $p-leaf.key -subj "/CN=localhost" -out $p-leaf.csr
  printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\nextendedKeyUsage=serverAuth\n' > $p-ext.cnf
  openssl x509 -req -in $p-leaf.csr -CA $p-root.pem -CAkey $p-root.key -CAcreateserial -days 30 -extfile $p-ext.cnf -out $p-leaf.pem 2>/dev/null
  openssl verify -CAfile $p-root.pem $p-leaf.pem
done
openssl x509 -in mldsa-leaf.pem -noout -text | grep -E "Signature Algorithm|Public Key Algorithm" | sort -u
