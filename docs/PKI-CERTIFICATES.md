# Certificate pipeline (HCB-526, PQC plan HCB-517)

Status legend: **Implemented** = code in this repo, syntax-checked only (not yet run against hosts);
**Planned** = not built. Nothing here has been applied to a running host.

## Layout

| Need | Mechanism | Status |
|---|---|---|
| Public names (Let's Encrypt) | `lego` + Cloudflare DNS-01, `roles/acme_lego`, `playbooks/deploy_acme_lego.yml` | Implemented, not applied |
| `*.lab.thewortmans.org`, ES/Fleet/nginx-lb | `step-ca` container, `roles/step_ca`, `playbooks/deploy_internal_ca.yml` | Implemented, not applied |
| Per-host leaf + auto-renew | `roles/tls_leaf`, `playbooks/issue_internal_leaf.yml` | Implemented, not applied |
| ES HTTP migration (+rollback) | `playbooks/migrate_es_http_tls.yml` | Implemented, not applied |
| nginx-lb migration | `nginx_ssl_certificate*` vars in `roles/nginx-lb` (default = old snake-oil, no behaviour change) | Implemented, not applied |
| Fleet Server migration | runbook below | Planned (manual) |
| ES transport TLS on the internal CA | — | Planned (cluster-wide, needs its own approval) |
| UniFi gateway UI | — | Planned (optional) |
| Vault's certificate | owned by T2 (HCB-519/Vault upgrade) using this pipeline | Out of scope here |

The algorithm is one variable set: `ansible/group_vars/all/pki.yml`
(`pki_key_type`, `pki_key_curve`, `pki_lego_key_type`). Roles read only those, so an ML-DSA
swap is a change there once step-ca/Go and client libraries support it. Leaf lifetime
(`pki_leaf_lifetime`, 720h = 30 d) and renew window (`pki_renew_before`, 240h) live there too.

## ACME (public names)

- `lego` pinned by version + sha256 (role refuses to run with an empty checksum).
- Key type `ec384`; `renew --ari-enable` asks Let's Encrypt when to renew, `--days 15` is the
  fallback (one third of a 47-day lifetime). Timer fires twice a day with jitter, so a shorter
  lifetime needs no change.
- Cloudflare token: Vault `secret/homelab/cloudflare/acme-dns01`, key `token`; scope Zone:DNS:Edit on
  **one** zone. Written to `/etc/lego/cloudflare.env` (0600), read by systemd `EnvironmentFile`;
  never in argv, git or logs (`no_log`). Creating that token and the Vault entry is a manual,
  approved step (not done).
- The deploy hook installs `fullchain.pem`/`privkey.pem` into `/etc/ssl/lego`, keeps `.prev` copies,
  and reloads `lego_reload_services`. First issuance is opt-in: `-e lego_issue_now=true`.

## Internal CA: step-ca, not Vault PKI

Chosen: **step-ca**.

1. **No circular dependency.** T2 (Vault upgrade) needs this CA to replace Vault's own cert. A CA
   inside Vault would need Vault's TLS, which needs the CA. Vault is also sealed after every reboot,
   which would stop renewals homelab-wide; step-ca is independent of it.
2. **Renewal fits short leaves.** `step ca renew` renews over mTLS with the existing cert, so
   hosts need no standing credential; Vault PKI would need an auth method and token per host.
3. **ECDSA P-384 and 30-day leaves** are plain config (`claims.maxTLSCertDuration`); the repo already
   carries step-certificates values (k3s retired, so it runs as a Docker container).
4. Cost: one more service to back up (`/opt/step-ca`, keys encrypted with the Vault-held password). Vault
   keeps only the passwords (`secret/homelab/internal-ca`: `ca_password`, `provisioner_password`).

Root 10 y, intermediate 2 y (both P-384, encrypted keys, created on the CA host). Leaves: JWK
provisioner `ansible-jwk` for Ansible-issued tokens (5 min, single use). The token is passed to
`step ca certificate` with `--token` on that command line: a documented exception to the argv rule
because it is single-use and expires in 5 minutes.

`internal_ca` host is not yet chosen; `infra` is proposed. Needs owner decision.

## Migration order and rollback (one service, one host at a time)

Before any ES change: distribute `files/internal-ca-root.crt` to every ES client (Kibana
`elasticsearch.ssl.certificateAuthorities`, Fleet output `ca_trusted_fingerprint`, Beats/agents, scripts).
Otherwise they fail verification the moment a node switches.

1. **Elasticsearch HTTP (es01–es09)**: `issue_internal_leaf.yml --limit esNN`, then
   `migrate_es_http_tls.yml --limit esNN`. It requires a green cluster, backs up `elasticsearch.yml`
   to `elasticsearch.yml.pre-hcb526.<epoch>`, swaps `http.p12` for the PEM leaf, restarts, waits for green, runs
   `scripts/probe-tls.sh`. **Rollback:** same playbook with `-e es_http_tls_rollback=true`, or copy the
   backup file back and restart. `http.p12` is never deleted.
2. **Fleet Server (:8220)**: re-enrol/reconfigure with `--fleet-server-cert` and `--fleet-server-cert-key`
   pointing at `/etc/ssl/internal/leaf.{crt,key}` (and update the Fleet Server host/agent `certificate_authorities`
   / fingerprint). Old certs stay on disk; rollback is re-running with the old paths. Agents pin the old CA, so
   roll in a window. Not automated.
3. **nginx-lb01/02**: set `nginx_ssl_certificate: /etc/ssl/internal/leaf.crt` and `nginx_ssl_certificate_key:
   /etc/ssl/internal/leaf.key` in host_vars for **one** host, `tls_leaf_reload_cmd: "systemctl reload nginx"`,
   run `deploy_nginx_lb.yml --limit nginx-lb01`, probe, then nginx-lb02. Rollback: remove the host_vars override
   and re-run.
4. **UniFi UI**: optional, planned.
5. **Vault**: untouched here.

## Proxmox and TrueNAS (not replaced)

Both renew Let's Encrypt (YE1, ECDSA) via DNS-01 themselves. Probed 2026-12-21 (read-only):
`pve1/2/3:8006` present an ECDSA **P-256** (`prime256v1`) leaf, `sha384WithECDSA`, issuer
`Let's Encrypt YE1`, X25519MLKEM768 negotiated. So the key is ECDSA but P-256, not P-384: Proxmox's
ACME plugin and TrueNAS choose their own key type; P-256 is acceptable and not changed.
I could not read their ACME account/plugin config from here (UI/API credentials not used); record
it in-UI: Datacenter → ACME (Proxmox), Credentials → Certificates → ACME DNS Authenticators (TrueNAS).
Note: DNS in this lab resolves `truenas`/`unifi` names to `192.168.10.197`, so a TrueNAS probe by name
hits the wrong host; it needs its real address.

## Baseline probe (before any change), 2026-12-21

```
es01-es06 :9200 TLS1.3 RSA-4096 sha256WithRSA  ES auto-config HTTP CA  X25519MLKEM768
es07-es09 :9200 not reachable from the agent host (masters; not exposed)
fleet :8220     TLS1.3 RSA-2048 sha256WithRSA  Elastic Certificate Tool CA  X25519MLKEM768  (to 2029-12-14)
nginx-lb01 :443 TLS1.3 ECDSA P-256 LE YE1 (not the snake-oil on the *-https ports; to 2027-02-04)
vault :8200     TLS1.3 RSA-4096 self-signed  no PQ group (T2)
```
Run `scripts/probe-tls.sh host:port ...` to reproduce.

## Validation still owed

Syntax-checked with `ansible-playbook --syntax-check`; no live run. Unconfirmed flags to verify on first
run in `--check`/staging: `step ca renew --expires-in` semantics, `lego renew --ari-enable` on the pinned
version, lego/step checksums to fill in.
