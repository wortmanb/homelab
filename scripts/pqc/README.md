# PQC audit: TLS and SSH key-exchange inventory and drift detection

Phase 0 of the homelab post-quantum (PQC) migration (HCB-517 / HCB-518). The tool records which
key exchange each TLS endpoint and SSH server negotiates, writes the result to Elasticsearch, and
alerts when an endpoint is classical-only or a certificate is about to expire. It only reads: it
opens handshakes and changes nothing on any host.

| File | Purpose |
|---|---|
| `audit.py` | the probe, the NDJSON writer, the indexer and the Kibana provisioning (stdlib Python) |
| `endpoints.yml` | TLS endpoints, plus SSH exclusions and extra SSH aliases |

## Requirements

- Python 3.9+ (standard library only; PyYAML is used when installed, else a built-in parser for
  the subset `endpoints.yml` uses).
- `openssl` 3.5 or later on `PATH`, for the ML-KEM groups (`infra` has OpenSSL 4.1 from Homebrew).
- `ssh` (OpenSSH). Probes use your `~/.ssh/config` and `BatchMode=yes`, so they never prompt.

## Usage

```sh
# Probe everything, print the summary table on stderr, NDJSON on stdout
python3 scripts/pqc/audit.py run > /tmp/pqc.ndjson

# Probe and index into the lab cluster (the weekly job)
python3 scripts/pqc/audit.py run --index --out /dev/null

# Only TLS or only SSH; exit 3 when anything is classical or plaintext (for CI-style gates)
python3 scripts/pqc/audit.py run --only tls --fail-on-classical

# Install or update the index template, dashboard and rules (idempotent; run after changes)
python3 scripts/pqc/audit.py setup
```

On `infra`, call `/usr/bin/python3` if the pyenv shim is broken in a non-login shell.

### Weekly routine

Run on `infra`, from the repository root:

```sh
/usr/bin/python3 scripts/pqc/audit.py run --index --quiet --out /dev/null
```

Exit code 0 means the run was probed and indexed. Classical endpoints do not fail the run;
they raise the Kibana alerts.

## What is probed

**TLS endpoints** come from `endpoints.yml`. Backends are probed directly (by IP, with `sni:`
set where the server needs a name) so that the Caddy front door on `infra`, which terminates
`*.lab.thewortmans.org`, does not hide what the backend itself negotiates. The front door and
the three public Cloudflare names are listed as their own endpoints.

Each TLS endpoint gets four `openssl s_client` handshakes:

| Probe | `-groups` | Field |
|---|---|---|
| hybrid | `X25519MLKEM768` | `pqc.tls.group.hybrid_probe` |
| classical only | `X25519:secp256r1:secp384r1:secp521r1:X448:ffdhe2048:ffdhe3072` | `pqc.tls.group.classical_probe` |
| pure PQ | `MLKEM768:MLKEM1024` | `pqc.tls.group.pq_only_probe` |
| default client | OpenSSL defaults (also fetches the leaf certificate) | `pqc.tls.group.default_client` |

From the leaf certificate: key algorithm, size or curve, signature algorithm, issuer, subject,
`notAfter`, days remaining and whether it is self-signed. Certificate chains are recorded, not
validated: an expired or self-signed certificate is data here, not a probe failure.

**SSH hosts** come from every file in `ansible/inventory/` except `*.example` (INI format;
`ansible_host`, `ansible_user` and `ansible_port` are honoured) and from the concrete `Host`
aliases in `~/.ssh/config` (wildcards are skipped). Each alias is resolved with `ssh -G`, then
deduplicated by resolved IP and port, because the `*.lab.thewortmans.org` wildcard DNS sends
several aliases to one sshd (the record lists them in `pqc.target.aliases`). `endpoints.yml`
`ssh.exclude` drops the retired k3s nodes `kube01`-`kube06` and `github.com`. Each host gets one
`ssh -v -T -o BatchMode=yes <alias> true`; the KEX, host-key algorithm and server version are read
from the verbose log, so they are recorded even when authentication fails.

## Classification (`pqc.class`)

| Class | TLS | SSH |
|---|---|---|
| `pq` | the server accepts a pure ML-KEM group | KEX is post-quantum with no classical component |
| `hybrid` | `X25519MLKEM768` negotiates (classical fallback may still be accepted: see `pqc.tls.classical_fallback`) | `sntrup761x25519-sha512`, `mlkem768x25519-sha256` and similar |
| `classical` | no PQ group negotiates | any other KEX |
| `plaintext` | the port answers, but not with TLS | (n/a) |
| `unreachable` | no TCP connection or no handshake | no key exchange observed (DNS, route, refused) |

`plaintext` is a fifth class beyond the four in the brief: a plaintext port is worse than
classical and should not hide among unreachable hosts. The classical-only alert covers it.

## Data (`logs-pqc.audit-default`)

One document per target per run. Every document from one run shares `@timestamp` and
`pqc.run_id`, so "latest state" is `MAX(@timestamp)` per `pqc.target.id`.

| Field | Meaning |
|---|---|
| `pqc.target.id` | `tls:<host>:<port>` or `ssh:<ip>:<port>`: stable key per target |
| `pqc.target.{type,name,aliases,sources}` | `tls`/`ssh`, display name, SSH aliases and where they came from |
| `pqc.class`, `pqc.kex.algorithm`, `pqc.kex.pq` | classification, best negotiated group or KEX, whether it is PQ |
| `pqc.tls.{protocol,cipher,sni,classical_fallback}` | handshake details |
| `pqc.tls.group.*` | the group from each probe (absent when that probe failed) |
| `pqc.tls.cert.{key_algorithm,key_curve,key_size,signature_algorithm,issuer,subject,not_after,days_remaining,self_signed,pq}` | leaf certificate |
| `pqc.ssh.{kex,host_key_algorithm,server_version,authenticated}` | SSH handshake |
| `pqc.error` | why a target is unreachable or plaintext |
| `server.{address,port,ip}`, `service.name`, `tls.{version,cipher}`, `event.*`, `observer.hostname` | ECS |

The index template `logs-pqc.audit` (priority 250) maps all `pqc.*` fields explicitly on top
of the stack's `logs@*` and `ecs@mappings` component templates, and honours the optional
`logs@custom` and `logs-pqc.audit@custom` component templates.

## Kibana

`setup` installs, with fixed IDs so re-running it updates in place:

- **Dashboard** `pqc-audit-overview`, "[PQC] Key exchange and certificate audit":
  counts by class, pies of class, KEX and certificate key algorithm, TLS and SSH tables of the
  latest probe per target, and a per-run class table for drift. All panels are ES|QL.
  `https://kibana.lab.thewortmans.org/app/dashboards#/view/pqc-audit-overview`
- **Rule** `pqc-audit-classical-kex`, "PQC: classical-only key exchange": ES|QL, every hour over
  the last 8 days, one alert per target whose latest probe is `classical` or `plaintext`.
- **Rule** `pqc-audit-cert-expiry`, "PQC: certificate expires in < 20 days": ES|QL, every hour
  over the last 8 days, one alert per TLS target whose latest certificate `notAfter` is within
  20 days (already-expired certificates included).

An alert recovers once the next run shows the target fixed. The rules have no actions by
default (alerts show under *Stack Management > Rules* and *Observability > Alerts*); set
`PQC_KIBANA_CONNECTOR_ID=<connector id>` before `setup` to attach a notification connector.

## Credentials

`--index` and `setup` need an Elasticsearch API key. The first source found wins:

1. `PQC_ES_API_KEY` (encoded key) in the environment;
2. the file `PQC_ES_API_KEY_FILE`, default `~/.config/pqc/es-api-key` (must be mode 0600);
3. Vault: `VAULT_TOKEN` (or `~/.vault-token`), `VAULT_ADDR` (default
   `https://vault.lab.thewortmans.org:8200`), KV v2 path `PQC_VAULT_PATH` (default
   `secret/data/homelab/pqc/elasticsearch`), field `api_key`. Set `VAULT_CACERT` (or
   `VAULT_SKIP_VERIFY=true`) for Vault's self-signed certificate.

The key is sent only in the `Authorization` header and never printed. Endpoints:
`PQC_ES_URL` (default `https://elasticsearch.lab.thewortmans.org`), `PQC_KIBANA_URL` (default
`https://kibana.lab.thewortmans.org`), `PQC_ES_CA_CERT` (optional CA bundle).

The key in use belongs to the native user `pqc-audit` with role `pqc-audit`: cluster `monitor`
and `manage_index_templates`; `create_doc`, `auto_configure`, `create_index`,
`view_index_metadata` and `read` on `logs-pqc.audit-*`; and, in the default Kibana space, all on
Dashboard, Discover, Visualize and Stack Alerts, read on Actions. Kibana runs the two rules with
the key that created or last updated them, so invalidating it silences the rules: mint a new
one, then run `setup` again.

To mint or rotate the key (needs a cluster admin; the user's password is random and discarded):

```sh
# as an admin: create role pqc-audit (privileges above) and user pqc-audit, then
POST _security/api_key/grant {"grant_type":"password","username":"pqc-audit","password":"<random>","api_key":{"name":"pqc-audit"}}
# store the "encoded" value in Vault (preferred) or ~/.config/pqc/es-api-key (0600)
vault kv put secret/homelab/pqc/elasticsearch api_key=-   # reads the key from stdin
```

## Adding a target

- TLS: add an item under `tls:` in `endpoints.yml` (`name`, `service`, `host`, `port`, optional `sni`).
- SSH: add the host to an Ansible inventory or `~/.ssh/config`, or list the alias under
  `ssh.extra`; exclude with `ssh.exclude` (fnmatch patterns on the alias or the resolved name).

## Removal

Nothing here is required by other tooling. To remove: delete the rules and the dashboard in
Kibana, the data stream `logs-pqc.audit-default`, the index template `logs-pqc.audit`, the API
key `pqc-audit`, the user and the role `pqc-audit`. (Do not delete without the owner's approval.)
