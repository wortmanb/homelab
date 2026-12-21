#!/usr/bin/env bash
# Run the client probes against the loopback endpoints (serve.sh mldsa 8443; serve.sh ec 8444).
# Needs: docker (ece-elasticsearch image for its bundled JDK, hashicorp/vault), go, curl, python3, ansible.
set -uo pipefail
cd "$(dirname "$0")"; D=$PWD; O=$D/out
ES=${ES_IMAGE:-ece-elasticsearch:9.3.8}; J=/usr/share/elasticsearch/jdk/bin/java
for t in "mldsa 8443" "ec 8444"; do set -- $t; p=$1; port=$2; echo "=== $p :$port"
  echo "-- openssl";  openssl s_client -connect 127.0.0.1:$port -CAfile $O/$p-root.pem -verify_return_error -brief </dev/null 2>&1 | grep -E "Verification|alert|error"
  echo "-- curl";     curl -sS --cacert $O/$p-root.pem https://localhost:$port/ -o /dev/null -w '%{http_code}\n' 2>&1
  echo "-- python";   python3 -c "import ssl,urllib.request;print(urllib.request.urlopen('https://localhost:$port/',context=ssl.create_default_context(cafile='$O/$p-root.pem')).status)" 2>&1 | tail -1
  echo "-- ansible";  ansible localhost -m uri -a "url=https://localhost:$port/ ca_path=$O/$p-root.pem" 2>&1 | grep -E '"status"|SUCCESS|FAILED'
  echo "-- go";       go run gotest.go $O/$p-root.pem https://localhost:$port/
  echo "-- java";     docker run --rm --network host -v $D:/s:ro -v $O:/c:ro --entrypoint $J $ES /s/Probe.java /c/$p-root.pem https://localhost:$port/ 2>&1 | grep -E "^OK|Exception in" 
  echo "-- vault";    docker run --rm --user root --network host -v $O:/c:ro --entrypoint sh hashicorp/vault:latest -c "VAULT_CACERT=/c/$p-root.pem vault status -address=https://localhost:$port 2>&1 | head -1"
done
