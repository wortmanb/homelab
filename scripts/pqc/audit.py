#!/usr/bin/env python3
"""Post-quantum (PQC) inventory and drift detection for the homelab.

Probes every TLS endpoint in endpoints.yml and every SSH host found in
ansible/inventory/* and ~/.ssh/config, classifies the key exchange as
pq / hybrid / classical / plaintext / unreachable, and emits NDJSON with ECS-ish
`pqc.*` fields. Optionally indexes the run into Elasticsearch
(data stream logs-pqc.audit-default) and provisions the Kibana dashboard and
alert rules.

Standard library only, plus the `openssl` (>= 3.5, for ML-KEM groups) and `ssh`
command-line tools. See README.md in this directory.

    audit.py run [--index] [--out FILE]     probe, print a summary, emit NDJSON
    audit.py setup                          index template, dashboard, rules
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import fnmatch
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import urllib.error
import urllib.request
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
DATA_STREAM = "logs-pqc.audit-default"
TEMPLATE_NAME = "logs-pqc.audit"
DASHBOARD_ID = "pqc-audit-overview"
RULE_CLASSICAL_ID = "pqc-audit-classical-kex"
RULE_CERT_ID = "pqc-audit-cert-expiry"
CERT_WARN_DAYS = 20
SCHEMA_VERSION = "1"

DEFAULT_ES_URL = "https://elasticsearch.lab.thewortmans.org"
DEFAULT_KIBANA_URL = "https://kibana.lab.thewortmans.org"
DEFAULT_VAULT_ADDR = "https://vault.lab.thewortmans.org:8200"
DEFAULT_VAULT_PATH = "secret/data/homelab/pqc/elasticsearch"
DEFAULT_KEY_FILE = Path("~/.config/pqc/es-api-key").expanduser()

# TLS probe group lists (OpenSSL names).
GROUPS_HYBRID = "X25519MLKEM768"
GROUPS_PQ_ONLY = "MLKEM768:MLKEM1024"
GROUPS_CLASSICAL = "X25519:secp256r1:secp384r1:secp521r1:X448:ffdhe2048:ffdhe3072"

PQ_MARKERS = ("mlkem", "kyber", "sntrup", "frodo", "hqc", "bike")
CLASSICAL_MARKERS = ("x25519", "x448", "secp", "nistp", "p-256", "p-384", "p-521", "curve25519", "ffdhe", "ecdh")


# --------------------------------------------------------------------------
# endpoints.yml: a small YAML subset (see the header of endpoints.yml)
# --------------------------------------------------------------------------


def _scalar(text: str):
    text = text.strip()
    if text in ("[]",):
        return []
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        return text[1:-1]
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if text.lower() in ("true", "false"):
        return text.lower() == "true"
    return text


def load_endpoints(path: Path) -> dict:
    """Parse endpoints.yml (block mappings/lists, 2-space indents, scalars only)."""
    try:  # PyYAML when present; the subset parser otherwise.
        import yaml  # type: ignore

        with path.open() as fh:
            return yaml.safe_load(fh) or {}
    except ImportError:
        pass
    root: dict = {}
    top = sub = None  # current top-level key, current second-level key (ssh.*)
    item: dict | None = None
    for lineno, raw in enumerate(path.read_text().splitlines(), 1):
        line = raw.split(" #", 1)[0].rstrip() if not raw.lstrip().startswith("#") else ""
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        body = line.strip()
        if indent == 0:
            key, _, val = body.partition(":")
            top, sub, item = key.strip(), None, None
            root[top] = _scalar(val) if val.strip() else None
            continue
        if body.startswith("- "):
            entry = body[2:]
            container = root[top] if not sub else root[top][sub]
            if container is None:
                container = []
                if sub:
                    root[top][sub] = container
                else:
                    root[top] = container
            if ":" in entry and not entry.startswith(("'", '"')) and re.match(r"^[\w.-]+:\s", entry + " "):
                k, _, v = entry.partition(":")
                item = {k.strip(): _scalar(v)}
                container.append(item)
            else:
                item = None
                container.append(_scalar(entry))
            continue
        k, _, v = body.partition(":")
        if item is not None and indent >= 4:
            item[k.strip()] = _scalar(v)
        elif indent == 2:
            if root[top] is None:
                root[top] = {}
            sub, item = k.strip(), None
            root[top][sub] = _scalar(v) if v.strip() else None
        else:
            raise SystemExit(f"{path}:{lineno}: unsupported YAML construct: {raw!r}")
    return root


# --------------------------------------------------------------------------
# Target discovery
# --------------------------------------------------------------------------


def inventory_hosts(inv_dir: Path) -> list[dict]:
    """Hosts from Ansible INI inventories (skips *.example, :vars, :children)."""
    hosts: list[dict] = []
    if not inv_dir.is_dir():
        return hosts
    for f in sorted(inv_dir.iterdir()):
        if not f.is_file() or f.name.endswith(".example") or f.suffix in (".yml", ".yaml", ".json"):
            continue
        section = None
        for raw in f.read_text(errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if line.startswith("["):
                section = line.strip("[]")
                continue
            if section and (section.endswith(":vars") or section.endswith(":children")):
                continue
            tokens = line.split()
            alias, attrs = tokens[0], dict(t.split("=", 1) for t in tokens[1:] if "=" in t)
            hosts.append(
                {
                    "alias": alias,
                    "hostname": attrs.get("ansible_host"),
                    "user": attrs.get("ansible_user"),
                    "port": attrs.get("ansible_port"),
                    "source": f"ansible/inventory/{f.name}",
                }
            )
    return hosts


def ssh_config_hosts(path: Path) -> list[dict]:
    """Concrete (non-wildcard) Host aliases from an ssh_config file."""
    hosts: list[dict] = []
    if not path.is_file():
        return hosts
    for raw in path.read_text(errors="replace").splitlines():
        parts = raw.strip().split()
        if len(parts) >= 2 and parts[0].lower() == "host":
            for alias in parts[1:]:
                if any(c in alias for c in "*?!"):
                    continue
                hosts.append({"alias": alias, "hostname": None, "user": None, "port": None, "source": "~/.ssh/config"})
    return hosts


def ssh_opts(target: dict) -> list[str]:
    opts: list[str] = []
    if target.get("hostname"):
        opts += ["-o", f"HostName={target['hostname']}"]
    if target.get("user"):
        opts += ["-o", f"User={target['user']}"]
    if target.get("port"):
        opts += ["-o", f"Port={target['port']}"]
    return opts


def ssh_resolve(target: dict) -> dict:
    """Resolve hostname/port/user the way ssh will (`ssh -G`)."""
    out = subprocess.run(
        ["ssh", "-G", *ssh_opts(target), target["alias"]],
        capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL,
    ).stdout
    cfg = {}
    for line in out.splitlines():
        k, _, v = line.partition(" ")
        cfg.setdefault(k, v)
    return {**target, "r_hostname": cfg.get("hostname", target["alias"]),
            "r_port": int(cfg.get("port", "22")), "r_user": cfg.get("user")}


def discover_ssh(cfg: dict, inv_dir: Path, ssh_config: Path) -> list[dict]:
    ssh_cfg = cfg.get("ssh") or {}
    excludes = [str(p) for p in (ssh_cfg.get("exclude") or [])]
    extra = [{"alias": str(a), "hostname": None, "user": None, "port": None, "source": "endpoints.yml"}
             for a in (ssh_cfg.get("extra") or [])]
    raw = inventory_hosts(inv_dir) + ssh_config_hosts(ssh_config) + extra

    def excluded(name: str) -> bool:
        return any(fnmatch.fnmatch(name.lower(), p.lower()) for p in excludes)

    with cf.ThreadPoolExecutor(16) as pool:
        resolved = list(pool.map(ssh_resolve, [t for t in raw if not excluded(t["alias"])]))
    seen: dict[tuple, dict] = {}
    for t in resolved:
        if excluded(t["r_hostname"]):
            continue
        # Key on the resolved address: wildcard DNS (*.lab.thewortmans.org -> infra)
        # makes several aliases land on one sshd.
        try:
            t["r_ip"] = socket.getaddrinfo(t["r_hostname"], t["r_port"], proto=socket.IPPROTO_TCP)[0][4][0]
        except OSError:
            t["r_ip"] = None
        key = ((t["r_ip"] or t["r_hostname"]).lower(), t["r_port"])
        if key in seen:
            seen[key]["aliases"].append(t["alias"])
            seen[key]["sources"].add(t["source"])
        else:
            seen[key] = {**t, "aliases": [t["alias"]], "sources": {t["source"]}}
    return list(seen.values())


# --------------------------------------------------------------------------
# Probes
# --------------------------------------------------------------------------


def is_pq_name(name: str | None) -> bool:
    return bool(name) and any(m in name.lower() for m in PQ_MARKERS)


def kex_class(name: str | None) -> str:
    if not name:
        return "unreachable"
    low = name.lower()
    if is_pq_name(low):
        return "hybrid" if any(m in low for m in CLASSICAL_MARKERS) else "pq"
    return "classical"


def tcp_check(host: str, port: int, timeout: float) -> str | None:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return None
    except OSError as exc:
        return f"tcp: {exc.strerror or exc}"


def s_client(host: str, port: int, sni: str | None, groups: str | None, timeout: float, brief: bool = True) -> dict:
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}"]
    cmd += ["-servername", sni] if sni else ["-noservername"]
    if groups:
        cmd += ["-groups", groups]
    if brief:
        cmd.append("-brief")
    try:
        p = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=timeout)
        out = p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "timeout"}
    res: dict = {"ok": "CONNECTION ESTABLISHED" in out or "Cipher is" in out and "Cipher is (NONE)" not in out}
    m = re.search(r"Negotiated TLS1\.3 group: (\S+)", out)
    if m and m.group(1) != "<NULL>":
        res["group"] = m.group(1)
    else:
        m = re.search(r"(?:Peer|Server) Temp Key: ([^,\n]+)", out)
        if m:
            res["group"] = m.group(1).strip()
    m = re.search(r"Protocol version: (\S+)", out) or re.search(r"Protocol\s*: (\S+)", out)
    if m:
        res["protocol"] = m.group(1)
    m = re.search(r"Ciphersuite: (\S+)", out) or re.search(r"Cipher is (\S+)", out)
    if m:
        res["cipher"] = m.group(1)
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
    if m:
        res["pem"] = m.group(0)
    if not res["ok"]:
        err = re.findall(r":error:[0-9A-F]+:[^:]*:[^:]*:([^:\n]+)", out)
        res["error"] = err[0] if err else "handshake failed"
        if any(e in out for e in ("wrong version number", "packet length too long", "record layer failure")):
            res["plaintext"] = True
    return res


def cert_info(pem: str) -> dict:
    p = subprocess.run(
        ["openssl", "x509", "-noout", "-text", "-issuer", "-subject", "-enddate", "-nameopt", "RFC2253"],
        input=pem, capture_output=True, text=True, timeout=10,
    )
    txt = p.stdout
    info: dict = {}
    m = re.search(r"Public Key Algorithm: (\S+)", txt)
    alg = m.group(1) if m else None
    curve = re.search(r"NIST CURVE: (\S+)", txt) or re.search(r"ASN1 OID: (\S+)", txt)
    alg_map = {"rsaEncryption": "RSA", "id-ecPublicKey": "EC", "ED25519": "Ed25519", "ED448": "Ed448",
               "rsassaPss": "RSA-PSS"}
    info["key_algorithm"] = alg_map.get(alg, alg)
    if curve and info["key_algorithm"] == "EC":
        info["key_curve"] = curve.group(1)
    m = re.search(r"Public-Key: \((\d+) bit", txt)
    if m:
        info["key_size"] = int(m.group(1))
    elif info["key_algorithm"] == "Ed25519":
        info["key_size"] = 256
    m = re.search(r"Signature Algorithm: (\S+)", txt)
    if m:
        info["signature_algorithm"] = m.group(1)
    m = re.search(r"^issuer=(.*)$", txt, re.M)
    if m:
        info["issuer"] = m.group(1).strip()
    m = re.search(r"^subject=(.*)$", txt, re.M)
    if m:
        info["subject"] = m.group(1).strip()
    m = re.search(r"^notAfter=(.*)$", txt, re.M)
    if m:
        na = dt.datetime.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
        info["not_after"] = na.isoformat().replace("+00:00", "Z")
        info["days_remaining"] = (na - dt.datetime.now(dt.timezone.utc)).days
    info["self_signed"] = bool(info.get("issuer")) and info.get("issuer") == info.get("subject")
    info["pq"] = is_pq_name(info.get("key_algorithm")) or bool(
        info.get("key_algorithm") and re.match(r"(?i)(ml|slh)-?dsa", info["key_algorithm"]))
    return info


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def probe_tls(ep: dict, timeout: float) -> dict:
    host, port = str(ep["host"]), int(ep["port"])
    sni = ep.get("sni") or (None if is_ip(host) else host)
    doc = base_doc("tls", ep.get("name") or f"{host}:{port}", host, port)
    doc["service"] = {"name": ep.get("service") or ep.get("name")}
    tls: dict = {"sni": sni}
    doc["pqc"]["tls"] = tls
    err = tcp_check(host, port, timeout)
    if err:
        return finish(doc, "unreachable", None, err)
    hybrid = s_client(host, port, sni, GROUPS_HYBRID, timeout)
    classical = s_client(host, port, sni, GROUPS_CLASSICAL, timeout)
    pq_only = s_client(host, port, sni, GROUPS_PQ_ONLY, timeout)
    default = s_client(host, port, sni, None, timeout, brief=False)
    tls["group"] = {
        "hybrid_probe": hybrid.get("group") if hybrid["ok"] else None,
        "classical_probe": classical.get("group") if classical["ok"] else None,
        "pq_only_probe": pq_only.get("group") if pq_only["ok"] else None,
        "default_client": default.get("group") if default["ok"] else None,
    }
    tls["classical_fallback"] = classical["ok"]
    best = next((r for r in (pq_only, hybrid, classical, default) if r["ok"]), None)
    if best is None:
        if any(r.get("plaintext") for r in (hybrid, classical, default)):
            return finish(doc, "plaintext", None, "no TLS on port (plaintext service)")
        return finish(doc, "unreachable", None, f"tls: {hybrid.get('error') or classical.get('error')}")
    tls["protocol"] = best.get("protocol")
    tls["cipher"] = best.get("cipher")
    doc["tls"] = {"version_protocol": "tls", "version": (best.get("protocol") or "").replace("TLSv", ""),
                  "cipher": best.get("cipher")}
    pem = default.get("pem") or s_client(host, port, sni, GROUPS_CLASSICAL, timeout, brief=False).get("pem")
    if pem:
        tls["cert"] = cert_info(pem)
    if pq_only["ok"]:
        cls, kex = "pq", pq_only.get("group")
    elif hybrid["ok"] and is_pq_name(hybrid.get("group")):
        cls, kex = "hybrid", hybrid.get("group")
    else:
        cls, kex = "classical", best.get("group")
    return finish(doc, cls, kex, None)


def probe_ssh(t: dict, timeout: float) -> dict:
    name = t["aliases"][0]
    doc = base_doc("ssh", name, t["r_hostname"], t["r_port"])
    if t.get("r_ip"):
        doc["pqc"]["target"]["id"] = f"ssh:{t['r_ip']}:{t['r_port']}"
    doc["pqc"]["target"]["aliases"] = sorted(set(t["aliases"]))
    doc["pqc"]["target"]["sources"] = sorted(t["sources"])
    sshd: dict = {}
    doc["pqc"]["ssh"] = sshd
    cmd = ["ssh", "-v", "-T", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={int(timeout)}",
           *ssh_opts(t), t["aliases"][0], "true"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout * 3, stdin=subprocess.DEVNULL)
        out = p.stderr
    except subprocess.TimeoutExpired as exc:
        out = (exc.stderr or b"").decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
    m = re.search(r"remote software version (.+)", out)
    if m:
        sshd["server_version"] = m.group(1).strip()
    m = re.search(r"kex: algorithm: (\S+)", out)
    if m:
        sshd["kex"] = m.group(1)
    m = re.search(r"kex: host key algorithm: (\S+)", out)
    if m:
        sshd["host_key_algorithm"] = m.group(1)
    sshd["authenticated"] = "Authenticated to" in out
    if "kex" not in sshd:
        err = re.findall(r"^(?!debug).*?(Could not resolve.*|Connection (?:refused|timed out).*|No route to host.*|"
                         r"Network is unreachable.*|Operation timed out.*)$", out, re.M)
        return finish(doc, "unreachable", None, f"ssh: {err[-1].strip() if err else 'no key exchange observed'}")
    return finish(doc, kex_class(sshd["kex"]), sshd["kex"], None)


RUN: dict = {}


def base_doc(kind: str, name: str, host: str, port: int) -> dict:
    ip = host if is_ip(host) else None
    if ip is None:
        try:
            ip = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)[0][4][0]
        except OSError:
            ip = None
    doc = {
        "@timestamp": RUN["ts"],
        "event": {"kind": "state", "category": ["network", "configuration"], "type": ["info"],
                  "dataset": "pqc.audit", "module": "pqc"},
        "data_stream": {"type": "logs", "dataset": "pqc.audit", "namespace": "default"},
        "observer": {"hostname": socket.gethostname(), "type": "pqc-audit"},
        "server": {"address": host, "port": port, **({"ip": ip} if ip else {})},
        "pqc": {
            "schema_version": SCHEMA_VERSION,
            "run_id": RUN["id"],
            "target": {"id": f"{kind}:{host.lower()}:{port}", "type": kind, "name": name},
        },
    }
    return doc


def finish(doc: dict, cls: str, kex: str | None, error: str | None) -> dict:
    doc["pqc"]["class"] = cls
    doc["pqc"]["kex"] = {"algorithm": kex, "pq": cls in ("pq", "hybrid")}
    doc["event"]["outcome"] = "failure" if cls in ("unreachable",) else "success"
    if error:
        doc["pqc"]["error"] = error
    return prune(doc)


def prune(obj):
    if isinstance(obj, dict):
        return {k: prune(v) for k, v in obj.items() if v is not None}
    return obj


# --------------------------------------------------------------------------
# Credentials and HTTP (Elasticsearch, Kibana, Vault)
# --------------------------------------------------------------------------


def _ssl_ctx(ca: str | None, insecure: bool = False) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http(method: str, url: str, body=None, headers: dict | None = None, ctx: ssl.SSLContext | None = None,
         ndjson: bool = False):
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        hdrs["Content-Type"] = "application/x-ndjson" if ndjson else "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=60) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, {"raw": raw.decode(errors="replace")[:500]}


def api_key() -> tuple[str, str]:
    """Return (encoded API key, where it came from). Never logs the key."""
    if os.environ.get("PQC_ES_API_KEY"):
        return os.environ["PQC_ES_API_KEY"].strip(), "env PQC_ES_API_KEY"
    key_file = Path(os.environ.get("PQC_ES_API_KEY_FILE") or DEFAULT_KEY_FILE).expanduser()
    if key_file.is_file():
        mode = stat.S_IMODE(key_file.stat().st_mode)
        if mode & 0o077:
            raise SystemExit(f"{key_file}: permissions {oct(mode)} too open; chmod 600 it")
        return key_file.read_text().strip(), f"file {key_file}"
    token = os.environ.get("VAULT_TOKEN")
    token_file = Path("~/.vault-token").expanduser()
    if not token and token_file.is_file():
        token = token_file.read_text().strip()
    if token:
        addr = os.environ.get("VAULT_ADDR", DEFAULT_VAULT_ADDR).rstrip("/")
        path = os.environ.get("PQC_VAULT_PATH", DEFAULT_VAULT_PATH)
        ctx = _ssl_ctx(os.environ.get("VAULT_CACERT"), os.environ.get("VAULT_SKIP_VERIFY", "").lower() in ("1", "true"))
        code, body = http("GET", f"{addr}/v1/{path}", headers={"X-Vault-Token": token}, ctx=ctx)
        if code == 200:
            data = body.get("data", {})
            data = data.get("data", data)
            if data.get("api_key"):
                return data["api_key"], f"vault {path}"
        raise SystemExit(f"vault: could not read api_key at {path} (HTTP {code}: {body.get('errors', '')})")
    raise SystemExit("no Elasticsearch credentials: set PQC_ES_API_KEY, PQC_ES_API_KEY_FILE "
                     f"(default {DEFAULT_KEY_FILE}) or VAULT_TOKEN (path {DEFAULT_VAULT_PATH}, field api_key)")


class Stack:
    def __init__(self) -> None:
        self.es = os.environ.get("PQC_ES_URL", DEFAULT_ES_URL).rstrip("/")
        self.kb = os.environ.get("PQC_KIBANA_URL", DEFAULT_KIBANA_URL).rstrip("/")
        self.ctx = _ssl_ctx(os.environ.get("PQC_ES_CA_CERT"))
        key, self.key_source = api_key()
        self.auth = {"Authorization": f"ApiKey {key}"}

    def es_call(self, method, path, body=None, ndjson=False):
        return http(method, self.es + path, body, self.auth, self.ctx, ndjson)

    def kb_call(self, method, path, body=None):
        return http(method, self.kb + path, body, {**self.auth, "kbn-xsrf": "pqc-audit"}, self.ctx)


def index_docs(stack: Stack, docs: list[dict]) -> int:
    lines = []
    for d in docs:
        lines.append(json.dumps({"create": {}}))
        lines.append(json.dumps(d))
    code, body = stack.es_call("POST", f"/{DATA_STREAM}/_bulk?refresh=wait_for", "\n".join(lines) + "\n", ndjson=True)
    if code >= 300:
        raise SystemExit(f"bulk index failed: HTTP {code}: {str(body)[:300]}")
    failed = [i for i in body.get("items", []) if i.get("create", {}).get("status", 500) >= 300]
    if failed:
        raise SystemExit(f"bulk index: {len(failed)} of {len(docs)} failed, first: {json.dumps(failed[0])[:300]}")
    return len(docs)


# --------------------------------------------------------------------------
# Provisioning (index template, dashboard, rules): idempotent
# --------------------------------------------------------------------------

LATEST = "| INLINE STATS last_seen = MAX(@timestamp) BY pqc.target.id | WHERE @timestamp == last_seen"
SRC = f"FROM {DATA_STREAM}"


def template_body() -> dict:
    kw = {"type": "keyword"}
    return {
        "index_patterns": ["logs-pqc.audit-*"],
        "data_stream": {},
        "priority": 250,
        "composed_of": ["logs@mappings", "logs@settings", "ecs@mappings", "logs@custom", "logs-pqc.audit@custom"],
        "ignore_missing_component_templates": ["logs@custom", "logs-pqc.audit@custom"],
        "template": {
            "mappings": {
                "properties": {
                    "pqc": {
                        "properties": {
                            "schema_version": kw, "run_id": kw, "class": kw, "error": {"type": "keyword", "ignore_above": 1024},
                            "target": {"properties": {"id": kw, "type": kw, "name": kw, "aliases": kw, "sources": kw}},
                            "kex": {"properties": {"algorithm": kw, "pq": {"type": "boolean"}}},
                            "tls": {"properties": {
                                "sni": kw, "protocol": kw, "cipher": kw, "classical_fallback": {"type": "boolean"},
                                "group": {"properties": {"hybrid_probe": kw, "classical_probe": kw,
                                                         "pq_only_probe": kw, "default_client": kw}},
                                "cert": {"properties": {
                                    "key_algorithm": kw, "key_curve": kw, "key_size": {"type": "integer"},
                                    "signature_algorithm": kw, "issuer": kw, "subject": kw,
                                    "not_after": {"type": "date"}, "days_remaining": {"type": "integer"},
                                    "self_signed": {"type": "boolean"}, "pq": {"type": "boolean"}}},
                            }},
                            "ssh": {"properties": {"kex": kw, "host_key_algorithm": kw, "server_version": kw,
                                                   "authenticated": {"type": "boolean"}}},
                        }
                    }
                }
            }
        },
        "_meta": {"managed_by": "homelab scripts/pqc/audit.py", "schema_version": SCHEMA_VERSION},
    }


def panel(pid, x, y, w, h, cfg):
    return {"id": pid, "type": "vis", "grid": {"x": x, "y": y, "w": w, "h": h}, "config": cfg}


def metric(pid, x, title, query):
    return panel(pid, x, 4, 12, 6, {"type": "metric", "title": title,
                                    "data_source": {"type": "esql", "query": query},
                                    "metrics": [{"type": "primary", "column": "n"}]})


def table(pid, y, h, title, query, columns):
    return panel(pid, 0, y, 48, h, {"type": "data_table", "title": title,
                                    "data_source": {"type": "esql", "query": query},
                                    "rows": [{"column": c} for c in columns[:-1]],
                                    "metrics": [{"column": columns[-1]}]})


def dashboard_body() -> dict:
    tls_cols = ["pqc.target.name", "server.address", "server.port", "pqc.class", "pqc.tls.group.hybrid_probe",
                "pqc.tls.group.classical_probe", "pqc.tls.protocol", "pqc.tls.cert.key_algorithm",
                "pqc.tls.cert.signature_algorithm", "pqc.tls.cert.issuer", "pqc.tls.cert.not_after", "days_left"]
    ssh_cols = ["pqc.target.name", "server.address", "pqc.class", "pqc.ssh.kex", "pqc.ssh.host_key_algorithm",
                "pqc.ssh.server_version", "n"]
    md = ("**PQC audit** (`scripts/pqc/audit.py`, homelab HCB-518). Each row is the latest probe of a target "
          "in the time range. `hybrid` = ML-KEM/sntrup hybrid key exchange negotiated; `classical` = no PQ "
          "group negotiable; `plaintext` = no TLS on the port; `unreachable` = no handshake. "
          f"Rules: *PQC: classical-only key exchange* and *PQC: certificate expires in < {CERT_WARN_DAYS} days*.")
    panels = [
        {"id": "intro", "type": "markdown", "grid": {"x": 0, "y": 0, "w": 48, "h": 4}, "config": {"content": md}},
        metric("m-pq", 0, "PQ / hybrid", f"{SRC} {LATEST} | WHERE pqc.class IN (\"pq\", \"hybrid\") | STATS n = COUNT(*)"),
        metric("m-classical", 12, "Classical or plaintext",
               f"{SRC} {LATEST} | WHERE pqc.class IN (\"classical\", \"plaintext\") | STATS n = COUNT(*)"),
        metric("m-unreachable", 24, "Unreachable", f"{SRC} {LATEST} | WHERE pqc.class == \"unreachable\" | STATS n = COUNT(*)"),
        metric("m-cert", 36, f"Certs expiring < {CERT_WARN_DAYS} d",
               f"{SRC} {LATEST} | WHERE pqc.tls.cert.not_after < NOW() + {CERT_WARN_DAYS} days | STATS n = COUNT(*)"),
        panel("p-class", 0, 10, 16, 12, {"type": "pie", "title": "Key exchange class (latest)",
                                         "data_source": {"type": "esql", "query": f"{SRC} {LATEST} | STATS n = COUNT(*) BY pqc.class"},
                                         "metrics": [{"column": "n"}], "group_by": [{"column": "pqc.class"}]}),
        panel("p-kex", 16, 10, 16, 12, {"type": "pie", "title": "Negotiated KEX (latest)",
                                        "data_source": {"type": "esql", "query": f"{SRC} {LATEST} | WHERE pqc.kex.algorithm IS NOT NULL | STATS n = COUNT(*) BY pqc.kex.algorithm"},
                                        "metrics": [{"column": "n"}], "group_by": [{"column": "pqc.kex.algorithm"}]}),
        panel("p-certkey", 32, 10, 16, 12, {"type": "pie", "title": "Certificate key algorithm (latest)",
                                            "data_source": {"type": "esql", "query": f"{SRC} {LATEST} | WHERE pqc.tls.cert.key_algorithm IS NOT NULL | STATS n = COUNT(*) BY pqc.tls.cert.key_algorithm"},
                                            "metrics": [{"column": "n"}], "group_by": [{"column": "pqc.tls.cert.key_algorithm"}]}),
        table("t-tls", 22, 16, "TLS endpoints (latest probe)",
              f"{SRC} | WHERE pqc.target.type == \"tls\" {LATEST} "
              f"| EVAL days_left = DATE_DIFF(\"day\", NOW(), pqc.tls.cert.not_after) "
              f"| KEEP {', '.join(tls_cols)} | SORT pqc.class DESC, pqc.target.name", tls_cols),
        table("t-ssh", 38, 16, "SSH hosts (latest probe)",
              f"{SRC} | WHERE pqc.target.type == \"ssh\" {LATEST} | EVAL n = 1 "
              f"| KEEP {', '.join(ssh_cols)} | SORT pqc.class DESC, pqc.target.name", ssh_cols),
        table("t-history", 54, 12, "Class per run (drift)",
              f"{SRC} | STATS n = COUNT(*) BY run = @timestamp, pqc.class | SORT run DESC, pqc.class",
              ["run", "pqc.class", "n"]),
    ]
    return {"title": "[PQC] Key exchange and certificate audit",
            "description": "Post-quantum readiness of homelab TLS and SSH endpoints (scripts/pqc/audit.py).",
            "time_range": {"from": "now-30d", "to": "now"}, "tags": [], "panels": panels}


def rule_body(name: str, esql: str, message: str) -> dict:
    params = {
        "searchType": "esqlQuery", "esqlQuery": {"esql": esql}, "timeField": "@timestamp",
        "timeWindowSize": 8, "timeWindowUnit": "d", "threshold": [0], "thresholdComparator": ">",
        "size": 0, "groupBy": "row",
    }
    body = {"name": name, "tags": ["pqc", "homelab"], "params": params,
            "schedule": {"interval": "1h"}, "actions": []}
    connector = os.environ.get("PQC_KIBANA_CONNECTOR_ID")
    if connector:
        body["actions"] = [{"id": connector, "group": "query matched",
                            "frequency": {"summary": False, "notify_when": "onActionGroupChange", "throttle": None},
                            "params": {"message": message}}]
    return body


def rules() -> list[tuple[str, dict]]:
    classical = (f"{SRC} {LATEST} | WHERE pqc.class IN (\"classical\", \"plaintext\") "
                 "| KEEP pqc.target.id, pqc.target.type, pqc.target.name, server.address, server.port, "
                 "pqc.class, pqc.kex.algorithm")
    cert = (f"{SRC} {LATEST} | WHERE pqc.tls.cert.not_after < NOW() + {CERT_WARN_DAYS} days "
            "| EVAL days_left = DATE_DIFF(\"day\", NOW(), pqc.tls.cert.not_after) "
            "| KEEP pqc.target.id, pqc.target.name, server.address, server.port, pqc.tls.cert.issuer, "
            "pqc.tls.cert.not_after, days_left")
    return [
        (RULE_CLASSICAL_ID, rule_body("PQC: classical-only key exchange", classical,
                                      "PQC audit: {{context.hits.length}} endpoint(s) negotiate classical-only key exchange.")),
        (RULE_CERT_ID, rule_body(f"PQC: certificate expires in < {CERT_WARN_DAYS} days", cert,
                                 "PQC audit: {{context.hits.length}} certificate(s) expire within "
                                 f"{CERT_WARN_DAYS} days.")),
    ]


def setup(stack: Stack) -> None:
    code, body = stack.es_call("PUT", f"/_index_template/{TEMPLATE_NAME}", template_body())
    print(f"index template {TEMPLATE_NAME}: HTTP {code}", file=sys.stderr)
    if code >= 300:
        raise SystemExit(json.dumps(body)[:500])
    code, body = stack.kb_call("PUT", f"/api/dashboards/{DASHBOARD_ID}", dashboard_body())
    print(f"dashboard {DASHBOARD_ID}: HTTP {code}", file=sys.stderr)
    if code >= 300:
        raise SystemExit(json.dumps(body)[:1500])
    for rid, rbody in rules():
        code, _ = stack.kb_call("GET", f"/api/alerting/rule/{rid}")
        if code == 200:
            code, body = stack.kb_call("PUT", f"/api/alerting/rule/{rid}", rbody)
            verb = "updated"
        else:
            code, body = stack.kb_call("POST", f"/api/alerting/rule/{rid}",
                                       {**rbody, "rule_type_id": ".es-query", "consumer": "stackAlerts"})
            verb = "created"
        print(f"rule {rid}: {verb} HTTP {code}", file=sys.stderr)
        if code >= 300:
            raise SystemExit(json.dumps(body)[:1500])
    print(f"dashboard: {stack.kb}/app/dashboards#/view/{DASHBOARD_ID}", file=sys.stderr)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def summary_table(docs: list[dict]) -> str:
    rows = ["| type | target | address | class | KEX | detail |", "|---|---|---|---|---|---|"]
    order = {"classical": 0, "plaintext": 1, "unreachable": 2, "hybrid": 3, "pq": 4}
    for d in sorted(docs, key=lambda d: (d["pqc"]["target"]["type"], order.get(d["pqc"]["class"], 9),
                                         d["pqc"]["target"]["name"])):
        p = d["pqc"]
        if p["target"]["type"] == "tls":
            c = p.get("tls", {}).get("cert", {})
            g = p.get("tls", {}).get("group", {})
            detail = (f"{p.get('tls', {}).get('protocol', '')}; classical probe {g.get('classical_probe', '-')}; "
                      f"cert {c.get('key_algorithm', '?')}{'-' + str(c['key_size']) if c.get('key_size') else ''}"
                      f" {c.get('signature_algorithm', '')}, {c.get('days_remaining', '?')} d left"
                      f"{', self-signed' if c.get('self_signed') else ''}") if c else p.get("error", "")
        else:
            s = p.get("ssh", {})
            detail = f"{s.get('host_key_algorithm', '')}; {s.get('server_version', '')}" if s.get("kex") else p.get("error", "")
        addr = f"{d['server']['address']}:{d['server']['port']}"
        rows.append(f"| {p['target']['type']} | {p['target']['name']} | {addr} | {p['class']} | "
                    f"{p.get('kex', {}).get('algorithm', '-')} | {detail} |")
    counts: dict[str, int] = {}
    for d in docs:
        counts[d["pqc"]["class"]] = counts.get(d["pqc"]["class"], 0) + 1
    rows.append("")
    rows.append("Totals: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    return "\n".join(rows)


def cmd_run(args) -> int:
    for tool in ("openssl", "ssh"):
        if not shutil.which(tool):
            raise SystemExit(f"{tool} not found on PATH")
    RUN.update(id=str(uuid.uuid4()), ts=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"))
    cfg = load_endpoints(Path(args.endpoints))
    docs: list[dict] = []
    with cf.ThreadPoolExecutor(args.workers) as pool:
        futs = []
        if args.only in (None, "tls"):
            futs += [pool.submit(probe_tls, ep, args.timeout) for ep in (cfg.get("tls") or [])]
        if args.only in (None, "ssh"):
            targets = discover_ssh(cfg, Path(args.inventory), Path(args.ssh_config).expanduser())
            futs += [pool.submit(probe_ssh, t, args.timeout) for t in targets]
        for f in cf.as_completed(futs):
            docs.append(f.result())
    ndjson = "".join(json.dumps(d, sort_keys=True) + "\n" for d in docs)
    if args.out == "-":
        sys.stdout.write(ndjson)
    else:
        Path(args.out).write_text(ndjson)
    if not args.quiet:
        print(summary_table(docs), file=sys.stderr)
    if args.index:
        stack = Stack()
        n = index_docs(stack, docs)
        print(f"indexed {n} documents into {DATA_STREAM} (run {RUN['id']}, credentials from {stack.key_source})",
              file=sys.stderr)
    bad = sum(1 for d in docs if d["pqc"]["class"] in ("classical", "plaintext"))
    return 3 if (args.fail_on_classical and bad) else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run", help="probe all targets and emit NDJSON")
    run.add_argument("--endpoints", default=str(HERE / "endpoints.yml"))
    run.add_argument("--inventory", default=str(REPO / "ansible" / "inventory"))
    run.add_argument("--ssh-config", default="~/.ssh/config")
    run.add_argument("--only", choices=("tls", "ssh"))
    run.add_argument("--out", default="-", help="NDJSON output file (default: stdout)")
    run.add_argument("--index", action="store_true", help=f"bulk-index the run into {DATA_STREAM}")
    run.add_argument("--timeout", type=float, default=8.0, help="per-probe timeout, seconds")
    run.add_argument("--workers", type=int, default=12)
    run.add_argument("--quiet", action="store_true", help="no summary table on stderr")
    run.add_argument("--fail-on-classical", action="store_true", help="exit 3 if any target is classical/plaintext")
    sub.add_parser("setup", help="install index template, Kibana dashboard and alert rules (idempotent)")
    args = ap.parse_args()
    if args.cmd == "setup":
        setup(Stack())
        return 0
    return cmd_run(args)


if __name__ == "__main__":
    sys.exit(main())
