# ML-DSA-65 certificate pilot: client compatibility (HCB-528)

Run 2026-12-22 on `infra`, loopback only (`127.0.0.1:8443` ML-DSA-65 chain, `:8444` ECDSA P-256
control chain), nothing exposed. Scripts: `gen-certs.sh`, `serve.sh`, `run-matrix.sh`, `Probe.java`, `gotest.go`.
Certificates are throwaway (30 days, in gitignored `out/`).

**Server:** OpenSSL 4.1.0 `s_server`, TLS 1.3. Root and leaf are both ML-DSA-65, issued directly with
OpenSSL (T4's CA was not used). The root and leaf carry SKI/AKI (see the python 3.15 note).
**Hybrid/composite certificate:** not made. OpenSSL 4.1.0 lists no composite or hybrid signature
algorithm (`openssl list -signature-algorithms`, 59 entries, only ML-DSA-44/65/87 and SLH-DSA are PQ).

## Matrix

| Client | Version (linked TLS library) | ML-DSA-65 chain | ECDSA control |
|---|---|---|---|
| openssl s_client | 4.1.0 | **PASS** (`Verification: OK`, sigtype mldsa65) | PASS |
| curl (system) | 8.12.1 (OpenSSL 3.4.1) | FAIL: handshake_failure | PASS |
| Python `urllib`/`ssl` 3.15 (Homebrew, OpenSSL 4.x) | 3.15 | **PASS**, needs AKI on the leaf (strict X.509 check) | not run |
| Python requests | 2.32.3, system Python 3.13 (OpenSSL 3.4.1) | FAIL: handshake_failure | PASS (not run; same stack as curl) |
| Ansible `uri` | core 2.18.1 on the system Python 3.13 (OpenSSL 3.4.1) | FAIL (status -1) | not run |
| Go net/http | go1.27.5 | FAIL: handshake failure | PASS |
| Java (ES bundled JDK) | OpenJDK 26.0.1, from `ece-elasticsearch:9.3.8` | FAIL: handshake_failure. The JDK parses the ML-DSA cert but does not offer ML-DSA in TLS | PASS |
| `vault` CLI | 2.2.2 (go1.27.4) | FAIL: handshake failure | PASS (reaches HTTP) |
| Elastic Agent / Beats | 9.5.6 (Go; not run directly) | FAIL by inference: same Go crypto/tls as above. Not probed directly | n/a |
| Firefox, Chrome | not installed on `infra` (headless host) | NOT TESTED | n/a |

Notes:
- Only clients on OpenSSL >= 3.5 pass. Everything else needs ML-DSA in its TLS `signature_algorithms`
  and none of the Go stdlib, the JDK 26 or the system OpenSSL 3.4.1 stack offers it yet.
- System curl and Python are on OpenSSL 3.4.1 (no ML-DSA at all). Upgrading them to a build against
  OpenSSL >= 3.5 would likely fix curl, requests and Ansible `uri`, but that was not tested.
- Elastic Agent and Beats were not driven, so the "fail" is inferred from the Go result. Firefox and Chrome were not run, so there
  is no claim either way. Re-run on a workstation to fill both in.

## Which internal services could switch first

None can switch to an ML-DSA server certificate today without breaking clients; the key-exchange side is
already hybrid (X25519MLKEM768) on most services (HCB-517). Order of least risk when ML-DSA arrives:
1. Services whose only clients are OpenSSL >= 3.5 tools or Python 3.15 (ad-hoc scripts, `openssl s_client`
   checks), for example a lab-only endpoint.
2. Anything fronted by a Go or Java client (Vault, Elastic Agent/Fleet, Elasticsearch, Ansible-on-3.13)
   must wait for those stacks to add ML-DSA TLS signature support.
Keep ECDSA/RSA certificates for now; get PQ protection through the key exchange, not the certificate.

## Reproduce
```sh
scripts/pqc/mldsa-pilot/gen-certs.sh
scripts/pqc/mldsa-pilot/serve.sh mldsa 8443 &  scripts/pqc/mldsa-pilot/serve.sh ec 8444 &
scripts/pqc/mldsa-pilot/run-matrix.sh
```
