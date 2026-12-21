# PQC classical-client discovery (HCB-524, T1b)

Gate before "require" mode (HCB-525). `report.py` lists every client that negotiated a
classical-only key exchange or TLS 1.2 during a window, per service, with counts, last-seen time,
a device name (reverse DNS, or a Pi-hole/dnsmasq lease file) and a fix / exception proposal.
It only reads. Python 3.11+, stdlib only.

## Sources

| Source | Where it reads | Prerequisite |
|---|---|---|
| ssh | `journalctl -u ssh` on each `--ssh-host` (over `ssh`, `sudo -n`) | `pqc_ssh` role in prefer mode: `LogLevel DEBUG1` (OpenSSH 9.9 logs the KEX only at DEBUG1) |
| nginx | `/var/log/nginx/pqc-access.log*` on each `--nginx-host` | `pqc_discovery` log format (nginx-lb role, HCB-523) |
| cloudflare | GraphQL `httpRequestsAdaptiveGroups`, one query per day, per `--cf-zone` | token in Vault `secret/data/cloudflare` field `api_token` (override: `PQC_CF_VAULT_PATH`, `PQC_CF_VAULT_FIELD`); Vault unsealed. The free plan keeps only a few days of adaptive data, so older days come back as errors in the report |
| vault | Vault file audit log (`--vault-audit-path`, default `/var/log/vault/audit.log`) on `--vault-host` | a `file` audit device enabled for the whole window |

The journal is the system of record for SSH: data accumulates on each host from the moment
`DEBUG1` is on, whether or not it is shipped to Elasticsearch. Persistent journald on the hosts
keeps far more than 14 days at this volume (about 35 KB per hour per host).

## Run

```sh
python3 scripts/pqc/discovery/report.py \
  --since 2026-12-21T12:36:00Z --until 2027-01-04T12:36:00Z \
  --ssh-host plex --ssh-host docker --ssh-host infra \
  --cf-zone hcbent.com --cf-zone bwortman.us \
  --vault-host vault --out-dir /tmp/pqc-discovery
```

It writes `report.md` and `report.json`. The Vault token comes from `VAULT_TOKEN` or
`~/.vault-token`; no secret goes in argv, output or logs.

## Proposals

- SSH client OpenSSH >= 9.0: **fix** in client config, `KexAlgorithms ^mlkem768x25519-sha256`.
- Older or unknown SSH client: **fix** by upgrade, otherwise **per-host exception**.
- nginx TLS 1.2 or no hybrid group: **fix** the client (TLS 1.3, OpenSSL >= 3.5 or a current
  browser), otherwise **exception**.
- Cloudflare edge: require mode does not touch the edge, so these are informational.
- Vault: every client is classical until T2; the list is the set to re-test after T2.
