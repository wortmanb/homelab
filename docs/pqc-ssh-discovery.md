# PQC: SSH post-quantum key exchange and classical-client discovery (HCB-523)

Parent plan: HCB-517. **Nothing classical is removed.** `pqc_ssh_mode` is `prefer`;
`require` exists but is not used until the 14-day discovery report is reviewed.

## Implemented

- Role `ansible/roles/pqc_ssh`, playbook `ansible/playbooks/deploy_pqc_ssh.yml`
  (`serial: 1`, `max_fail_percentage: 0`).
  - Writes `/etc/ssh/sshd_config.d/10-pqc.conf`: `KexAlgorithms` =
    `mlkem768x25519-sha256, sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com`
    then the host's own classical defaults (read from `sshd -T -f /dev/null`).
  - `sshd -t` before reload; reload keeps existing sessions; a **fresh** SSH
    session is then opened from the controller, pinned to ML-KEM, and its
    `kex: algorithm:` line is asserted. Any failure restores the previous
    drop-in (or removes it) and reloads.
  - Hosts without `mlkem768x25519-sha256` (OpenSSH < 9.9, e.g. `coreone` 9.2)
    are skipped with a `SKIPPED ...` message.
  - Manual rollback: `rm /etc/ssh/sshd_config.d/10-pqc.conf && sshd -t && systemctl reload ssh`.
- `LogLevel`: **measured on OpenSSH 9.9p1, `VERBOSE` does not log the negotiated
  KEX.** Only `DEBUG1` emits `kex: algorithm: <name> [preauth]`, about 50
  debug1 lines per connection. The role sets `DEBUG1`
  (`pqc_ssh_log_level`). Correlate by sshd PID: `Connection from <ip>` (INFO),
  `kex: algorithm: ...`, `Accepted publickey for <user>`. OpenSSH 10.0 was not
  tested on a live host; re-check before relying on it there.
  Disk cost is small for a homelab; drop unrelated debug lines at the agent.
- nginx-lb role: `log_format pqc_discovery` adds `ssl_protocol=$ssl_protocol
  ssl_curve=$ssl_curve`, written to `/var/log/nginx/pqc-access.log` (the stock
  access log is untouched). `ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1`
  is set, TLSv1.2 stays. X25519MLKEM768 needs nginx built with OpenSSL >= 3.5;
  otherwise `nginx -t` fails and the role stops before reload.
- Client (`infra`, `~/.ssh/config`, not in this repo): `KexAlgorithms ^mlkem768x25519-sha256`
  under `host *`. `^` prepends and keeps the classical defaults.

## Not yet implemented

- Shipping logs to Elasticsearch. No host in `inventory/home` runs Elastic Agent,
  and Fleet policies live in Kibana (not in this repo). Enrolling agents and
  editing a Fleet policy changes the live lab cluster and needs user approval.
  Proposed policy input (custom `journald` or `filestream` integration):
  - `journald` input, unit `ssh.service`/`ssh.socket`, condition
    `message: "kex: algorithm"` OR `"Connection from"` OR `"Accepted "`.
  - `filestream` `/var/log/nginx/pqc-access.log`, dissect
    `ssl_protocol=%{tls.version} ssl_curve=%{tls.curve}` at the end of the line.
  - Dataset `pqc.ssh` / `pqc.nginx`, 14-day report as ES|QL, e.g.
    `FROM logs-pqc.ssh-* | WHERE message LIKE "*kex: algorithm: *" AND NOT message LIKE "*mlkem*" AND NOT message LIKE "*sntrup*" | STATS n = COUNT(*) BY host.name | SORT n DESC`.
- nginx-lb hosts (`nginx-lb01/02`) did not resolve; the nginx changes are untested on a host.
  The k8s workers behind them are retired.
- Hosts outside `inventory/home`: es01-06, pve1-3 (OpenSSH 10.0), vault, fleet, kibana,
  truenas, coreone, etc. See `pqc_hosts` in the playbook; add them to an inventory and roll out one at a time.

## Rollout record (2026-12-21)

| Host | OpenSSH | Result |
|---|---|---|
| qbt (192.168.10.210) | 9.9p1 | role applied, fresh session negotiated mlkem768x25519-sha256 |
| plex | 9.9p1 | same |
| docker | 9.9p1 | same |
| infra | 9.9p1 | same |

Vault password file was absent, so the play ran from a vault-free copy of the inventory.

## User key inventory (proposal only; nothing deleted or de-authorised)

| Key | Type | Authorised on |
|---|---|---|
| `~/.ssh/github_rsa` | RSA-4096 | infra, docker, plex, qbt (bret and root), kube04-06 (retired), es01-06, vault, pve1-3 (root), github.com (also used for `coreone`, `pihole`, `torrent`, `lidarr`, `truenas` by ssh config) |
| `~/.ssh/id_ecdsa` | ECDSA P-256 | es01, vault |
| `~/.ssh/id_ed25519` | Ed25519 | es01, vault, pve1-3 (root); used for `truenas`, `dsfleet` |

Proposal: add `id_ed25519` (or a fresh Ed25519 key) to every place `github_rsa` is
authorised, switch `Host *` in `~/.ssh/config` to it, run for a while, then remove
`github_rsa` and `id_ecdsa` from `authorized_keys` and from GitHub. `github_rsa`
is also the key for GitHub, so add the Ed25519 key there first. Hosts not
reachable by key from `infra` (fleet, kibana, mkib, proxy, pihole, torrent, lidarr,
coreone, truenas, cluster2) were not scanned. Note that SSH user keys are
signatures: PQ signatures are not available in OpenSSH yet, so this is hygiene, not PQ.
