#!/usr/bin/env python3
"""Classical-client discovery report for the PQC "require" gate (HCB-524, T1b).

Read-only. Collects, for a time window, every client that negotiated a
classical-only key exchange or TLS 1.2 against:

  ssh         sshd journald on each host (needs LogLevel DEBUG1, set by the
              pqc_ssh role in prefer mode): "Connection from", "remote software
              version", "kex: algorithm", "Accepted ..." correlated by sshd PID.
  nginx       /var/log/nginx/pqc-access.log* (log_format pqc_discovery).
  cloudflare  GraphQL Analytics API, httpRequestsAdaptiveGroups, per zone,
              grouped by TLS version (and key exchange when the schema has it).
  vault       Vault file audit log (JSON lines): which clients exist. Vault is
              X25519-only until T2, so every Vault client is classical today.

Device names come from reverse DNS and, when given, dnsmasq/Pi-hole lease files.

Secrets: the Cloudflare API token is read from Vault (VAULT_TOKEN env or
~/.vault-token) and never printed or put in argv. Remote reads use
`ssh -o BatchMode=yes <host> sudo -n ...`; nothing is written on any host.

Usage:
  report.py --since 2026-12-21T12:36:00Z --until 2027-01-04T12:36:00Z \
      --ssh-host plex --ssh-host docker --ssh-host infra --ssh-host qbt \
      --nginx-host nginx-lb01 --vault-host vault \
      --cf-zone hcbent.com --cf-zone bwortman.us \
      --out-dir out/
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

PQ_SSH_KEX = ("mlkem", "sntrup")
PQ_TLS_GROUPS = ("MLKEM", "mlkem", "Kyber", "kyber")

VAULT_ADDR = os.environ.get("VAULT_ADDR", "https://192.168.10.101:8200")
CF_VAULT_PATH = os.environ.get("PQC_CF_VAULT_PATH", "secret/data/cloudflare")
CF_VAULT_FIELD = os.environ.get("PQC_CF_VAULT_FIELD", "api_token")
CF_GRAPHQL = "https://api.cloudflare.com/client/v4/graphql"
CF_API = "https://api.cloudflare.com/client/v4"


# ---------------------------------------------------------------- helpers


def iso(ts: dt.datetime) -> str:
    return ts.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(dt.timezone.utc)


def remote(host: str, command: str, timeout: int = 300) -> str:
    """Run a read-only command on a host over SSH; returns stdout ('' on failure)."""
    try:
        res = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", host, command],
            capture_output=True, text=True, timeout=timeout, check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        print(f"WARN {host}: {exc.__class__.__name__}", file=sys.stderr)
        return ""
    if res.returncode != 0:
        print(f"WARN {host}: exit {res.returncode}: {res.stderr.strip()[:200]}", file=sys.stderr)
    return res.stdout


class Agg:
    """count / first / last per key."""

    def __init__(self) -> None:
        self.rows: dict[tuple[Any, ...], dict[str, Any]] = {}

    def add(self, key: tuple[Any, ...], ts: dt.datetime, **extra: Any) -> None:
        r = self.rows.setdefault(key, {"count": 0, "first": ts, "last": ts, **extra})
        r["count"] += 1
        r["first"] = min(r["first"], ts)
        r["last"] = max(r["last"], ts)
        for k, v in extra.items():
            if v and not r.get(k):
                r[k] = v


# ---------------------------------------------------------------- devices


class Devices:
    def __init__(self, lease_files: Iterable[str]) -> None:
        self.leases: dict[str, str] = {}
        for f in lease_files:
            # dnsmasq format: <expiry> <mac> <ip> <hostname> <client-id>
            for line in Path(f).read_text().splitlines():
                p = line.split()
                if len(p) >= 4 and p[3] != "*":
                    self.leases[p[2]] = f"{p[3]} ({p[1]})"
        self.cache: dict[str, str] = {}

    def name(self, ip: str) -> str:
        if ip in self.cache:
            return self.cache[ip]
        n = self.leases.get(ip, "")
        if not n:
            try:
                n = socket.gethostbyaddr(ip)[0]
            except OSError:
                n = "unknown"
        self.cache[ip] = n
        return n


# ---------------------------------------------------------------- ssh

RE_CONN = re.compile(r"Connection from (\S+) port \d+")
RE_VER = re.compile(r"remote software version (.+)$")
RE_KEX = re.compile(r"kex: algorithm: (\S+)")
RE_ACC = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port")


def collect_ssh(hosts: list[str], since: dt.datetime, until: dt.datetime) -> dict[str, Any]:
    all_kex = Agg()
    classical = Agg()
    for host in hosts:
        cmd = (
            "sudo -n journalctl -u ssh -u ssh.socket -u sshd "
            f"--since '{since:%Y-%m-%d %H:%M:%S} UTC' --until '{until:%Y-%m-%d %H:%M:%S} UTC' "
            "-o json --output-fields=MESSAGE,_PID,__REALTIME_TIMESTAMP"
        )
        sessions: dict[str, dict[str, Any]] = {}
        for line in remote(host, cmd).splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            msg = ev.get("MESSAGE")
            if not isinstance(msg, str):
                continue
            pid = ev.get("_PID", "?")
            ts = dt.datetime.fromtimestamp(int(ev["__REALTIME_TIMESTAMP"]) / 1e6, dt.timezone.utc)
            s = sessions.setdefault(pid, {})
            if m := RE_CONN.search(msg):
                sessions[pid] = s = {"ip": m.group(1)}  # PIDs are reused: new session
            elif m := RE_VER.search(msg):
                s["client"] = m.group(1)
            elif m := RE_KEX.search(msg):
                s["kex"], s["ts"] = m.group(1), ts
                ip = s.get("ip", "?")
                pq = any(t in s["kex"] for t in PQ_SSH_KEX)
                all_kex.add((host, s["kex"]), ts)
                if not pq:
                    classical.add((host, ip, s.get("client", "?"), s["kex"]), ts, user="")
            elif m := RE_ACC.search(msg):
                if "kex" in s and not any(t in s["kex"] for t in PQ_SSH_KEX):
                    key = (host, m.group(3), s.get("client", "?"), s["kex"])
                    if key in classical.rows:
                        users = set(filter(None, classical.rows[key]["user"].split(",")))
                        users.add(m.group(2))
                        classical.rows[key]["user"] = ",".join(sorted(users))
    return {"summary": all_kex.rows, "classical": classical.rows}


# ---------------------------------------------------------------- nginx

RE_NGINX = re.compile(
    r'^(?P<ip>\S+) - \S+ \[(?P<t>[^\]]+)\] "(?P<req>[^"]*)" \d+ \d+ "[^"]*" '
    r'"(?P<ua>[^"]*)" ssl_protocol=(?P<proto>\S*) ssl_curve=(?P<curve>\S*)'
)


def collect_nginx(hosts: list[str], since: dt.datetime, until: dt.datetime) -> dict[str, Any]:
    all_tls = Agg()
    flagged = Agg()
    for host in hosts:
        out = remote(host, "sudo -n sh -c 'zcat -f /var/log/nginx/pqc-access.log*'")
        for line in out.splitlines():
            m = RE_NGINX.match(line)
            if not m:
                continue
            ts = dt.datetime.strptime(m["t"], "%d/%b/%Y:%H:%M:%S %z").astimezone(dt.timezone.utc)
            if not since <= ts < until:
                continue
            proto, curve = m["proto"] or "plain-http", m["curve"] or "-"
            all_tls.add((host, proto, curve), ts)
            if proto == "TLSv1.2" or (proto != "plain-http" and not any(t in curve for t in PQ_TLS_GROUPS)):
                flagged.add((host, m["ip"], m["ua"][:120], proto, curve), ts)
    return {"summary": all_tls.rows, "classical": flagged.rows}


# ---------------------------------------------------------------- vault + cloudflare


def vault_secret(path: str, field: str) -> str | None:
    token = os.environ.get("VAULT_TOKEN") or (
        Path.home().joinpath(".vault-token").read_text().strip()
        if Path.home().joinpath(".vault-token").exists() else ""
    )
    if not token:
        return None
    ctx = ssl.create_default_context(cafile=os.environ.get("VAULT_CACERT"))
    if not os.environ.get("VAULT_CACERT"):
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # self-signed until T2
    req = urllib.request.Request(f"{VAULT_ADDR}/v1/{path}", headers={"X-Vault-Token": token})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10) as r:
            data = json.load(r)["data"]
    except Exception as exc:  # noqa: BLE001 - report, never leak
        print(f"WARN vault read {path}: {exc.__class__.__name__}", file=sys.stderr)
        return None
    return (data.get("data") or data).get(field)


def cf_call(token: str, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    req = urllib.request.Request(
        url, data=json.dumps(body).encode() if body else None,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def collect_cloudflare(zones: list[str], since: dt.datetime, until: dt.datetime) -> dict[str, Any]:
    token = vault_secret(CF_VAULT_PATH, CF_VAULT_FIELD)
    if not token:
        return {"error": f"no Cloudflare token (Vault {CF_VAULT_PATH}#{CF_VAULT_FIELD} unreadable)"}
    # Which TLS dimensions does this account's schema expose?
    intro = cf_call(token, CF_GRAPHQL, {"query": '{__type(name:"ZoneHttpRequestsAdaptiveGroupsDimensions"){fields{name}}}'})
    fields = [f["name"] for f in ((intro.get("data") or {}).get("__type") or {}).get("fields") or []]
    tls_dims = [f for f in fields if re.search(r"SSLProtocol|keyExchange|KeyExchange|Curve|curve", f)]
    if "clientSSLProtocol" not in tls_dims:
        tls_dims.insert(0, "clientSSLProtocol")
    dims = " ".join(tls_dims + ["userAgent", "clientIP"])
    result: dict[str, Any] = {"dimensions": tls_dims, "zones": {}}
    for zone in zones:
        zid = cf_call(token, f"{CF_API}/zones?name={zone}")["result"][0]["id"]
        rows: dict[tuple[Any, ...], int] = defaultdict(int)
        errors: list[str] = []
        day = since
        while day < until:  # adaptive groups allow at most 1 day per query
            end = min(day + dt.timedelta(days=1), until)
            q = (
                "query($z:String!,$a:Time!,$b:Time!){viewer{zones(filter:{zoneTag:$z}){"
                "httpRequestsAdaptiveGroups(limit:10000,filter:{datetime_geq:$a,datetime_lt:$b}){count "
                "dimensions{" + dims + "}}}}}"
            )
            res = cf_call(token, CF_GRAPHQL, {"query": q, "variables": {"z": zid, "a": iso(day), "b": iso(end)}})
            if res.get("errors"):
                errors.append(f"{iso(day)}: {res['errors'][0].get('message', '')[:160]}")
            for zz in ((res.get("data") or {}).get("viewer") or {}).get("zones") or []:
                for g in zz["httpRequestsAdaptiveGroups"]:
                    d = g["dimensions"]
                    rows[tuple(d.get(k) for k in tls_dims + ["userAgent", "clientIP"])] += g["count"]
            day = end
        result["zones"][zone] = {
            "errors": errors,
            "rows": [dict(zip(tls_dims + ["userAgent", "clientIP", ], k), count=v) for k, v in rows.items()],
        }
    return result


def collect_vault_audit(host: str, path: str, since: dt.datetime, until: dt.datetime) -> dict[str, Any]:
    clients = Agg()
    out = remote(host, f"sudo -n sh -c 'zcat -f {path}*'")
    for line in out.splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") != "request":
            continue
        ts = parse_ts(ev["time"][:26].rstrip("Z") + "Z") if "time" in ev else None
        if ts is None or not since <= ts < until:
            continue
        req = ev.get("request") or {}
        auth = ev.get("auth") or {}
        ua = ((req.get("headers") or {}).get("user-agent") or [""])[0]
        mount = "/".join((req.get("path") or "").split("/")[:2])
        clients.add((req.get("remote_address", "?"), auth.get("display_name", "-"), ua[:80], mount), ts)
    return {"clients": clients.rows, "lines": len(out.splitlines())}


# ---------------------------------------------------------------- report


def md_table(head: list[str], rows: list[list[Any]]) -> str:
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    out += ["| " + " | ".join(str(c).replace("|", "\\|") for c in r) + " |" for r in rows]
    return "\n".join(out)


def proposal_ssh(client: str) -> str:
    m = re.search(r"OpenSSH_(\d+)\.(\d+)", client)
    if m and (int(m[1]), int(m[2])) >= (9, 0):
        return "fix: client config (KexAlgorithms ^mlkem768x25519-sha256)"
    if m:
        return "fix: upgrade OpenSSH >= 9.9, else per-host exception"
    return "per-host exception until identified"


def render(data: dict[str, Any], dev: Devices) -> str:
    w = data["window"]
    parts = [f"# PQC classical-client discovery report\n\nWindow: {w['since']} to {w['until']} (UTC)\n"]
    ssh = data.get("ssh")
    if ssh:
        parts.append("## SSH\n\nAll negotiated KEX:\n")
        parts.append(md_table(["host", "kex", "count", "last seen"],
                              [[k[0], k[1], r["count"], iso(r["last"])] for k, r in sorted(ssh["summary"].items())]))
        parts.append("\nClassical-only clients:\n")
        rows = [[k[0], k[1], dev.name(k[1]), k[2], k[3], r.get("user", ""), r["count"], iso(r["last"]), proposal_ssh(k[2])]
                for k, r in sorted(ssh["classical"].items())]
        parts.append(md_table(["server", "client ip", "device", "client version", "kex", "users", "count", "last seen", "proposal"], rows) if rows else "None.")
    ng = data.get("nginx")
    if ng is not None:
        parts.append("\n## nginx\n")
        rows = [[k[0], k[1], dev.name(k[1]), k[2], k[3], k[4], r["count"], iso(r["last"]), "fix: client TLS 1.3 + hybrid group, else exception"]
                for k, r in sorted(ng["classical"].items())]
        parts.append(md_table(["server", "client ip", "device", "user agent", "proto", "curve", "count", "last seen", "proposal"], rows) if rows else "None (or no pqc-access.log on the listed hosts).")
    cf = data.get("cloudflare")
    if cf is not None:
        parts.append("\n## Cloudflare edge\n")
        if "error" in cf:
            parts.append(f"Not collected: {cf['error']}")
        else:
            for zone, z in cf["zones"].items():
                parts.append(f"\n### {zone}\n\nDimensions: {', '.join(cf['dimensions'])}. Errors: {len(z['errors'])}.\n")
                agg: dict[tuple[Any, ...], int] = defaultdict(int)
                for r in z["rows"]:
                    agg[tuple(r.get(d) for d in cf["dimensions"])] += r["count"]
                parts.append(md_table(cf["dimensions"] + ["requests"], [[*k, v] for k, v in sorted(agg.items(), key=lambda x: -x[1])]))
                old = sorted((r for r in z["rows"] if r.get("clientSSLProtocol") in ("TLSv1", "TLSv1.1", "TLSv1.2")), key=lambda r: -r["count"])[:50]
                if old:
                    parts.append("\nTop TLS <= 1.2 clients (edge terminates; origin unaffected by require mode):\n")
                    parts.append(md_table(["clientIP", "userAgent", "proto", "requests"], [[r["clientIP"], r["userAgent"][:80], r["clientSSLProtocol"], r["count"]] for r in old]))
    va = data.get("vault")
    if va is not None:
        parts.append("\n## Vault clients (all classical X25519 until T2)\n")
        if "error" in va:
            parts.append(f"Not collected: {va['error']}")
        else:
            rows = [[k[0], dev.name(k[0]), k[1], k[2], k[3], r["count"], iso(r["last"])] for k, r in sorted(va["clients"].items())]
            parts.append(md_table(["remote address", "device", "auth", "user agent", "mount", "requests", "last seen"], rows) if rows else f"None ({va['lines']} audit lines read).")
    return "\n".join(parts) + "\n"


def jsonable(o: Any) -> Any:
    if isinstance(o, dict):
        return {(" | ".join(map(str, k)) if isinstance(k, tuple) else k): jsonable(v) for k, v in o.items()}
    if isinstance(o, list):
        return [jsonable(v) for v in o]
    if isinstance(o, dt.datetime):
        return iso(o)
    return o


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--since", required=True)
    ap.add_argument("--until", default=iso(dt.datetime.now(dt.timezone.utc)))
    ap.add_argument("--ssh-host", action="append", default=[])
    ap.add_argument("--nginx-host", action="append", default=[])
    ap.add_argument("--cf-zone", action="append", default=[])
    ap.add_argument("--vault-host")
    ap.add_argument("--vault-audit-path", default="/var/log/vault/audit.log")
    ap.add_argument("--leases", action="append", default=[], help="dnsmasq/Pi-hole lease file (local copy)")
    ap.add_argument("--out-dir", default=".")
    a = ap.parse_args()
    since, until = parse_ts(a.since), parse_ts(a.until)
    data: dict[str, Any] = {"window": {"since": iso(since), "until": iso(until)}}
    if a.ssh_host:
        data["ssh"] = collect_ssh(a.ssh_host, since, until)
    if a.nginx_host:
        data["nginx"] = collect_nginx(a.nginx_host, since, until)
    if a.cf_zone:
        try:
            data["cloudflare"] = collect_cloudflare(a.cf_zone, since, until)
        except Exception as exc:  # noqa: BLE001
            data["cloudflare"] = {"error": f"{exc.__class__.__name__}: {str(exc)[:160]}"}
    if a.vault_host:
        data["vault"] = collect_vault_audit(a.vault_host, a.vault_audit_path, since, until)
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(jsonable(data), indent=1))
    (out / "report.md").write_text(render(data, Devices(a.leases)))
    print(out / "report.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
