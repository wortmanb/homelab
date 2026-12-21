#!/usr/bin/env bash
# Usage: serve.sh mldsa|ec [port]   Loopback only. Uses OpenSSL >= 3.5 s_server.
set -euo pipefail
cd "$(dirname "$0")/out"; p=${1:-mldsa}; port=${2:-8443}
exec openssl s_server -accept 127.0.0.1:$port -cert $p-leaf.pem -key $p-leaf.key -www -tls1_3
