# Post-quantum encryption for offsite and exported backups (HCB-521, plan HCB-517)

Status: **implemented**: wrapper scripts, systemd units, round-trip test. **Planned / not done**: real recipient key,
deployment on any host, Elasticsearch snapshot hardening, TrueNAS dataset audit (see section 5).

## 1. Inventory (read-only survey, 2026-12-21)

| Path | What | Encrypted today? |
|---|---|---|
| ES snapshot repo `cchs-backups` (S3, keystore set by `ansible/playbooks/02_configure_s3_keystore.yml`) | ES writes snapshots straight to S3 | Not by us. Transport is TLS. At rest only whatever S3 bucket default gives (SSE-S3 AES-256 is AWS default for new buckets; bucket config not checked). No client-side encryption. Not post-quantum at rest either way. |
| MinIO on `docker` (`192.168.10.210:9000`, data `/data/minio/data`) | Holds an ES snapshot repository (`es-migration`, 7.4 GB) | **No.** Plain directory on the host disk; no MinIO KMS/SSE found; `http` endpoint answers health on :9000 (TLS not verified). No Velero data present (k3s retired). |
| Proxmox storage `tank` (NFS from TrueNAS 192.168.2.24, `/mnt/tank/proxmox`, content incl. `backup`, keep-last=7) | vzdump target | No scheduled job in `/etc/pve/jobs.cfg` (file absent) on pve1; vzdump encryption not configured (only PBS supports it). |
| `docker` host timers/cron | | No backup, rclone, restic or cron jobs. |
| TrueNAS replication / cloud sync | | **Not checked**: see section 5. |

## 2. What is feasible

* **Feasible (done here):** encrypt *exported copies*: any directory/file tarred and encrypted with age before it
  leaves the lab (e.g. the MinIO `es-migration` repo, a repo copied for offsite, vzdump archives, Vault raft snapshots).
  `scripts/backup/age-export.sh` refuses non-`age1pq1` recipients, so it cannot silently fall back to classical X25519.
* **Not feasible in-path:** Elasticsearch snapshot repositories (S3 and MinIO) write directly from the nodes; there is no hook
  for client-side encryption (ES removed encrypted repos from OSS; the encrypted-repository plugin is a
  Platinum feature and uses AES-GCM with a keystore key, not age). Alternatives, in order of preference:
  1. Treat the live repo as working data. Offsite copy = `age-export.sh` of the repo directory (mc mirror or `rsync`
     to a staging dir, then encrypt) via the systemd timer. Restore = decrypt then register as an `fs`/`s3` repo.
  2. MinIO server-side encryption with a local key (`MINIO_KMS_SECRET_KEY`, AES-256 / ChaCha20; symmetric, so
     not weakened by quantum computers at 256 bits) for the live repo.
  3. S3 bucket default SSE-KMS (symmetric) for `cchs-backups`; verify with `aws s3api get-bucket-encryption` (not run).
  Symmetric 256-bit encryption is quantum-safe; the *hybrid KEM* matters for key wrapping, hence age PQ recipients for exported copies.

## 3. Deploy (not yet performed; one host at a time)

```sh
sudo install -m0755 scripts/backup/age-export.sh /usr/local/sbin/
sudo install -d -m0755 /etc/age-backup && sudo install -m0644 backup/age/recipients.txt /etc/age-backup/
sudo install -m0644 systemd/age-backup/age-export@.* /etc/systemd/system/
printf 'SRC=/data/minio/data/es-migration\nDEST=/data/age-export\n' | sudo tee /etc/age-backup/minio.env
sudo systemctl daemon-reload && sudo systemctl enable --now age-export@minio.timer
sudo systemctl start age-export@minio.service   # first run, then verify with a restore
```
Requires age >= 1.3 (Ubuntu apt gives 1.2.1, which has no PQ support: install the upstream 1.3.x binary and verify
its checksum). Rollback: `systemctl disable --now age-export@minio.timer`; remove the files. Nothing is deleted.

## 4. Key ceremony (identity never in git)

```sh
age-keygen -pq -o identity.txt   # on an offline/trusted workstation; prints the age1pq1... recipient
chmod 600 identity.txt
vault kv put secret/homelab/backup/age-identity identity=@identity.txt   # path is a suggestion
```
1. Commit only the `age1pq1...` line into `backup/age/recipients.txt`. A PQ recipient is ~1.9 KB.
2. Offline copy: print or write `identity.txt` to two encrypted USB sticks (or paper, via `qrencode` chunks), stored in
   separate places; record the recipient fingerprint (`sha256sum recipients.txt`). Test-restore once from the offline copy.
3. Restore: fetch the identity from Vault to a 0600 file (never argv/logs), run
   `scripts/backup/age-restore.sh ARCHIVE.tar.age identity.txt TARGET`, then shred the file.
4. Losing the identity makes the archives unrecoverable; consider a second recipient (a line per recipient).

`backup/age/recipients.txt` currently holds **no key**: I had no Vault token, so I did not mint a production key whose private half
I could not store. The owner must run the ceremony above.

## 5. Round-trip test (2026-12-21, age v1.3.1, throwaway key)

* Source: 5 MB random file + small file, tarred and encrypted with `age-export.sh` to a `age1pq1...` recipient
  (recipient string 1960 chars); output 5,010,235 bytes, header `age-encryption.org/v1`.
* `age-restore.sh` checked the sha256 sidecar (OK), decrypted, and `diff -r` against the source: **identical**.
* A different PQ identity: `no identity matched any of the recipients`. A classical `age1...` recipient or a malformed line:
  the script refuses (rc 1).
* The throwaway key was deleted. Not tested: a real MinIO repo (7.4 GB) and Vault storage of the key.

## 6. TrueNAS ZFS encryption: **not confirmed (blocked)**

`ssh truenas` (truenas.lab.thewortmans.org) fails with `REMOTE HOST IDENTIFICATION HAS CHANGED` (known_hosts line 51), and
192.168.2.24 (the NFS server in `storage.cfg`) has no route from this host. I did not bypass host-key checking.
After someone verifies the new host key, run read-only:
```sh
sudo zfs get -r -t filesystem,volume -o name,value encryption,keyformat,keylocation
sudo midclt call replication.query ; sudo midclt call cloudsync.query
```
