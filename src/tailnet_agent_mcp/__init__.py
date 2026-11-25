"""tailnet-agent-mcp: discover and work with devices on a Tailscale tailnet from this machine.

Uses the local `tailscale` CLI (status, ping, netcheck, whois) plus plain TCP, HTTP and
SSH to peers. Every tool first checks that the machine's *active* Tailscale profile is the
tailnet this server is configured for, so it never acts on the wrong network.

Safety model
------------
* Discovery/diagnostic tools (status, info, ping, ports, HTTP probe) are read-only.
* run_command / push_file / pull_file need `exec = true` for that device in the config
  file, plus an `ssh_user`. Nothing guesses usernames or credentials.
* No shell is used locally; remote commands go through ssh in BatchMode (never prompts).

Config: $TAILNET_AGENT_MCP_CONFIG or ~/.config/tailnet-agent-mcp/config.toml (see config.example.toml).
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp_types import ToolAnnotations

CONFIG_PATH = Path(
    os.environ.get("TAILNET_AGENT_MCP_CONFIG", "~/.config/tailnet-agent-mcp/config.toml")
).expanduser()
KNOWN_HOSTS = CONFIG_PATH.parent / "known_hosts"
MAX_OUT = 20_000

COMMON_PORTS: dict[int, str] = {
    22: "ssh", 80: "http", 443: "https", 445: "smb", 3389: "rdp", 5900: "vnc",
    5985: "winrm-http", 5986: "winrm-https", 8080: "http-alt", 8443: "https-alt",
    3000: "dev-http", 5432: "postgres", 3306: "mysql", 6379: "redis", 9090: "prometheus",
    2375: "docker", 9100: "node-exporter",
}

RO = ToolAnnotations(readOnlyHint=True, openWorldHint=True)
RW = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True)


# --------------------------------------------------------------------------- config


@dataclass
class DeviceCfg:
    ssh_user: str | None = None
    ssh_port: int = 22
    identity_file: str | None = None
    exec: bool = False
    notes: str = ""


def _load_config() -> dict[str, Any]:
    if CONFIG_PATH.exists():
        with CONFIG_PATH.open("rb") as f:
            return tomllib.load(f)
    return {}


def _cfg() -> dict[str, Any]:
    # Re-read on every call so edits apply without restarting the assistant.
    return _load_config()


def _tailnet_name() -> str:
    return os.environ.get("TAILNET_AGENT_MCP_TAILNET") or _cfg().get("tailnet", "")


def _device_cfg(hostname: str) -> DeviceCfg:
    cfg = _cfg()
    defaults = cfg.get("defaults", {})
    devs = {k.lower(): v for k, v in cfg.get("devices", {}).items()}
    merged = {**defaults, **devs.get(hostname.lower(), {})}
    known = DeviceCfg.__dataclass_fields__.keys()
    return DeviceCfg(**{k: v for k, v in merged.items() if k in known})


mcp = MCPServer(
    name=os.environ.get("TAILNET_AGENT_MCP_NAME", "tailnet"),
    instructions=(
        "Tools for devices on the Tailscale tailnet this machine is connected to "
        f"(configured tailnet: {_tailnet_name() or 'any'}). Start with tailnet_status to list "
        "devices, then device_info / ping_device / check_ports / http_probe. run_command and "
        "file transfer only work for devices with exec=true and an ssh_user in "
        f"{CONFIG_PATH}; if a tool says access isn't configured, ask the user which "
        "account to use rather than guessing. If Tailscale SSH returns a check URL, "
        "show it to the user (or approve it in the browser if they allowed that) and retry."
    ),
)


# --------------------------------------------------------------------------- helpers


def _run(cmd: list[str], timeout: float = 30) -> tuple[int, str, str]:
    if shutil.which(cmd[0]) is None:
        return 127, "", f"`{cmd[0]}` is not installed"
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        return 124, out, f"timed out after {timeout}s"
    return p.returncode, p.stdout, p.stderr


def _clip(s: str, n: int = MAX_OUT) -> str:
    s = s.rstrip()
    return s if len(s) <= n else s[:n] + f"\n... [truncated {len(s) - n} chars]"


class TailnetError(Exception):
    pass


def _status() -> dict[str, Any]:
    rc, out, err = _run(["tailscale", "status", "--json"], timeout=15)
    if rc != 0 and not out:
        raise TailnetError(f"tailscale status failed: {err.strip()}")
    d = json.loads(out)
    if d.get("BackendState") != "Running":
        raise TailnetError(f"tailscale is not running here (state {d.get('BackendState')}).")
    want = _tailnet_name()
    have = (d.get("CurrentTailnet") or {}).get("Name", "")
    if want and have != want:
        hint = _cfg().get("profile_id")
        raise TailnetError(
            f"active tailnet is '{have}', but this server is for '{want}'. "
            f"Switch with: sudo tailscale switch {hint or want}  "
            "(note: this changes the tailnet for the whole machine)."
        )
    return d


def _peers(d: dict[str, Any]) -> list[dict[str, Any]]:
    users = {str(k): v for k, v in (d.get("User") or {}).items()}
    out = []
    self_ = dict(d.get("Self") or {}, _self=True)
    for p in [self_, *(d.get("Peer") or {}).values()]:
        u = users.get(str(p.get("UserID")), {})
        p = dict(p)
        p["_user"] = u.get("LoginName") or u.get("DisplayName") or ""
        out.append(p)
    return out


def _ago(ts: str | None) -> str:
    if not ts or ts.startswith("0001"):
        return "never"
    try:
        t = dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return ts
    s = (dt.datetime.now(dt.timezone.utc) - t).total_seconds()
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if s >= n:
            return f"{int(s // n)}{unit} ago"
    return "just now"


def _resolve(device: str) -> dict[str, Any]:
    """Find a peer by hostname, MagicDNS name (short or full) or tailnet IP."""
    d = _status()
    q = device.strip().lower().rstrip(".")
    peers = _peers(d)
    for p in peers:
        names = {
            (p.get("HostName") or "").lower(),
            (p.get("DNSName") or "").lower().rstrip("."),
            (p.get("DNSName") or "").lower().split(".")[0],
            *[ip.lower() for ip in p.get("TailscaleIPs") or []],
        }
        if q in names:
            return p
    close = [p.get("HostName") for p in peers if q in (p.get("HostName") or "").lower()]
    msg = f"no device '{device}' on this tailnet."
    if close:
        msg += f" Did you mean: {', '.join(close)}?"
    raise TailnetError(msg)


def _ip(p: dict[str, Any]) -> str:
    ips = p.get("TailscaleIPs") or []
    v4 = [i for i in ips if ":" not in i]
    return (v4 or ips)[0]


def _short(p: dict[str, Any]) -> str:
    return (p.get("DNSName") or p.get("HostName") or "").split(".")[0]


def _guard(fn):
    """Turn TailnetError into a readable tool result instead of a stack trace."""
    import functools

    @functools.wraps(fn)
    def wrapper(*a, **kw):
        try:
            return fn(*a, **kw)
        except TailnetError as e:
            return f"error: {e}"

    return wrapper


# --------------------------------------------------------------------------- discovery


@mcp.tool(annotations=RO)
@_guard
def tailnet_status(include_offline: bool = True) -> str:
    """List devices on the tailnet: name, IP, OS, owner, online/last seen, connection path,
    Tailscale SSH availability and whether this server has exec access configured."""
    d = _status()
    tn = d.get("CurrentTailnet") or {}
    rows = []
    for p in _peers(d):
        online = bool(p.get("Online")) or p.get("_self")
        if not include_offline and not online:
            continue
        if p.get("_self"):
            path = "this machine"
        elif not online:
            path = "-"
        elif p.get("CurAddr"):
            path = f"direct {p['CurAddr']}"
        elif p.get("Relay"):
            path = f"relay {p['Relay']}"
        else:
            path = "-"
        dc = _device_cfg(_short(p))
        rows.append({
            "name": _short(p),
            "ip": _ip(p) if p.get("TailscaleIPs") else "",
            "os": p.get("OS", ""),
            "owner": ", ".join(p.get("Tags") or []) or p["_user"],
            "state": "online" if online else f"offline ({_ago(p.get('LastSeen'))})",
            "path": path,
            "ts_ssh": "yes" if p.get("sshHostKeys") else "no",
            "exec": f"yes ({dc.ssh_user})" if dc.exec and dc.ssh_user else "no",
        })
    rows.sort(key=lambda r: (not r["state"].startswith("online"), r["name"]))
    cols = list(rows[0].keys()) if rows else []
    w = {c: max(len(c), *(len(str(r[c])) for r in rows)) for c in cols}
    lines = [
        f"tailnet: {tn.get('Name')}  (MagicDNS suffix {tn.get('MagicDNSSuffix')})  "
        f"devices: {len(rows)}",
        "  ".join(c.ljust(w[c]) for c in cols),
    ]
    lines += ["  ".join(str(r[c]).ljust(w[c]) for c in cols) for r in rows]
    return "\n".join(lines)


@mcp.tool(annotations=RO)
@_guard
def device_info(device: str) -> str:
    """Full details for one device (hostname, MagicDNS name or tailnet IP): addresses, OS,
    owner/tags, online state, endpoints, key expiry, traffic, Tailscale SSH, and this
    server's configured access for it."""
    p = _resolve(device)
    dc = _device_cfg(_short(p))
    info = {
        "hostname": p.get("HostName"),
        "dns_name": (p.get("DNSName") or "").rstrip("."),
        "tailscale_ips": p.get("TailscaleIPs"),
        "os": p.get("OS"),
        "owner": p["_user"],
        "tags": p.get("Tags") or [],
        "online": bool(p.get("Online")) or bool(p.get("_self")),
        "last_seen": _ago(p.get("LastSeen")),
        "created": p.get("Created"),
        "key_expiry": p.get("KeyExpiry"),
        "connection": p.get("CurAddr") or (f"DERP relay {p['Relay']}" if p.get("Relay") else None),
        "advertised_routes": p.get("PrimaryRoutes") or [],
        "exit_node_option": p.get("ExitNodeOption", False),
        "tailscale_ssh": bool(p.get("sshHostKeys")),
        "rx_bytes": p.get("RxBytes"),
        "tx_bytes": p.get("TxBytes"),
        "configured_access": {
            "exec": dc.exec, "ssh_user": dc.ssh_user, "ssh_port": dc.ssh_port, "notes": dc.notes,
        },
    }
    rc, out, _ = _run(["tailscale", "whois", "--json", _ip(p)], timeout=10)
    if rc == 0 and out:
        try:
            w = json.loads(out)
            hi = (w.get("Node") or {}).get("Hostinfo") or {}
            info["os_version"] = hi.get("OSVersion")
            info["distro"] = " ".join(x for x in (hi.get("Distro"), hi.get("DistroVersion")) if x) or None
            info["tailscale_version"] = hi.get("IPNVersion")
            info["machine"] = hi.get("Machine")
            info["capabilities"] = sorted((w.get("CapMap") or {}).keys())[:20]
        except json.JSONDecodeError:
            pass
    return json.dumps({k: v for k, v in info.items() if v not in (None, "", [])}, indent=2)


# --------------------------------------------------------------------------- diagnostics


@mcp.tool(annotations=RO)
@_guard
def ping_device(device: str, count: int = 3) -> str:
    """Tailscale-level ping (works even if the device firewalls ICMP). Shows whether the
    path is direct or via a DERP relay and the latency."""
    p = _resolve(device)
    count = max(1, min(count, 20))
    rc, out, err = _run(
        ["tailscale", "ping", "-c", str(count), "--timeout", "5s", _ip(p)], timeout=count * 6 + 5
    )
    return _clip((out + err).strip()) or f"no reply (exit {rc})"


@mcp.tool(annotations=RO)
@_guard
def check_ports(device: str, ports: list[int] | None = None, timeout_s: float = 2.0) -> str:
    """TCP-connect check for ports on a device (default: a common set - ssh, http(s), smb,
    rdp, vnc, winrm, databases...). Reports open / closed / filtered."""
    p = _resolve(device)
    ip = _ip(p)
    ports = ports or list(COMMON_PORTS)
    ports = [x for x in ports if 0 < x < 65536][:200]
    results: dict[int, str] = {}

    def probe(port: int) -> None:
        try:
            with socket.create_connection((ip, port), timeout=timeout_s):
                results[port] = "open"
        except ConnectionRefusedError:
            results[port] = "closed"
        except OSError:
            results[port] = "filtered"

    threads = [threading.Thread(target=probe, args=(x,)) for x in ports]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    lines = [f"{_short(p)} ({ip}):"]
    for port in sorted(results):
        lines.append(f"  {port:>5}/{COMMON_PORTS.get(port, 'tcp'):<14} {results[port]}")
    opened = [x for x in sorted(results) if results[x] == "open"]
    lines.append(f"open: {opened or 'none'}")
    return "\n".join(lines)


@mcp.tool(annotations=RO)
@_guard
def http_probe(
    device: str, port: int = 443, path: str = "/", scheme: str = "auto",
    verify_tls: bool = False, max_body: int = 2000,
) -> str:
    """HTTP GET a web service on a device; returns status, key headers, page <title>, TLS
    certificate subject/issuer/expiry (for https) and the start of the body. Read-only."""
    p = _resolve(device)
    ip = _ip(p)
    host = (p.get("DNSName") or "").rstrip(".") or ip
    if scheme == "auto":
        scheme = "https" if port in (443, 8443, 5986) else "http"
    if not path.startswith("/"):
        path = "/" + path
    url = f"{scheme}://{host}:{port}{path}"
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    lines = [f"GET {url}"]

    if scheme == "https":
        try:
            with socket.create_connection((ip, port), timeout=5) as s:
                c2 = ssl.create_default_context()
                c2.check_hostname = False
                c2.verify_mode = ssl.CERT_NONE
                with c2.wrap_socket(s, server_hostname=host) as ss:
                    der = ss.getpeercert(binary_form=True)
            lines.append(_cert_summary(der))
        except OSError as e:
            lines.append(f"tls: {e}")

    req = urllib.request.Request(url, headers={"User-Agent": "tailnet-agent-mcp/0.1"})
    try:
        resp = urllib.request.urlopen(req, timeout=10, context=ctx if scheme == "https" else None)
        status, headers, body = resp.status, resp.headers, resp.read(max(0, max_body) + 20000)
    except urllib.error.HTTPError as e:
        status, headers, body = e.code, e.headers, e.read(max(0, max_body) + 20000)
    except (urllib.error.URLError, OSError) as e:
        return "\n".join(lines + [f"error: {getattr(e, 'reason', e)}"])
    lines.append(f"status: {status}")
    for h in ("Server", "Content-Type", "Location", "WWW-Authenticate", "X-Powered-By"):
        if headers.get(h):
            lines.append(f"{h}: {headers.get(h)}")
    text = body.decode(errors="replace")
    m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    if m:
        lines.append(f"title: {' '.join(m.group(1).split())}")
    lines.append("body:\n" + text[:max_body])
    return "\n".join(lines)


def _cert_summary(der: bytes) -> str:
    # Decode with the openssl CLI if present; otherwise just report the size.
    if shutil.which("openssl"):
        p = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-issuer", "-enddate",
             "-ext", "subjectAltName"],
            input=der, capture_output=True, timeout=5,
        )
        if p.returncode == 0:
            return "tls cert:\n  " + "\n  ".join(
                l.strip() for l in p.stdout.decode().splitlines() if l.strip()
            )
    return f"tls cert: {len(der)} bytes (openssl not available to decode)"


@mcp.tool(annotations=RO)
@_guard
def tailscale_health() -> str:
    """This machine's Tailscale state: active profile/tailnet, own IPs, health warnings,
    and a netcheck (NAT type, UDP, nearest DERP relays)."""
    d = _status()
    me = d.get("Self") or {}
    lines = [
        f"tailnet: {(d.get('CurrentTailnet') or {}).get('Name')}",
        f"this device: {_short(me)} {me.get('TailscaleIPs')}  version {d.get('Version')}",
        f"health: {d.get('Health') or 'ok'}",
    ]
    _, out, err = _run(["tailscale", "netcheck"], timeout=30)
    lines.append("netcheck:\n" + _clip(out or err, 4000))
    return "\n".join(lines)


# --------------------------------------------------------------------------- remote access


SSH_BASE = [
    "-o", "BatchMode=yes",
    "-o", "ConnectTimeout=10",
    "-o", "StrictHostKeyChecking=accept-new",
    "-o", "ServerAliveInterval=15",
]
CHECK_URL = re.compile(r"https://login\.tailscale\.com/a/\S+")


def _access(device: str) -> tuple[dict[str, Any], DeviceCfg, list[str]]:
    p = _resolve(device)
    name = _short(p)
    dc = _device_cfg(name)
    if not dc.exec or not dc.ssh_user:
        raise TailnetError(
            f"remote access to '{name}' is not enabled. Ask the user which account to use, "
            f"then add to {CONFIG_PATH}:\n  [devices.{name}]\n  ssh_user = \"<user>\"\n  exec = true"
        )
    if not (p.get("Online") or p.get("_self")):
        raise TailnetError(f"'{name}' is offline (last seen {_ago(p.get('LastSeen'))}).")
    KNOWN_HOSTS.parent.mkdir(parents=True, exist_ok=True)
    opts = SSH_BASE + ["-o", f"UserKnownHostsFile={KNOWN_HOSTS}"]
    if dc.identity_file:
        opts += ["-i", str(Path(dc.identity_file).expanduser())]
    return p, dc, opts


def _ssh_exec(argv: list[str], timeout: float) -> tuple[int | None, str, str]:
    """Run ssh/scp; return early if Tailscale SSH asks for a browser check."""
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out_buf: list[str] = []
    err_buf: list[str] = []

    def pump(stream, buf):
        for line in iter(stream.readline, ""):
            buf.append(line)

    ts = [threading.Thread(target=pump, args=(proc.stdout, out_buf), daemon=True),
          threading.Thread(target=pump, args=(proc.stderr, err_buf), daemon=True)]
    for t in ts:
        t.start()
    deadline = time.monotonic() + timeout
    while proc.poll() is None:
        if CHECK_URL.search("".join(err_buf)) and not out_buf:
            time.sleep(0.5)
            proc.kill()
            url = CHECK_URL.search("".join(err_buf)).group(0)
            return None, "", (
                f"Tailscale SSH requires a browser check before this connection is allowed.\n"
                f"Approve here, then retry: {url}"
            )
        if time.monotonic() > deadline:
            proc.kill()
            for t in ts:
                t.join(1)
            return 124, "".join(out_buf), "".join(err_buf) + f"\n[timed out after {timeout}s]"
        time.sleep(0.1)
    for t in ts:
        t.join(2)
    return proc.returncode, "".join(out_buf), "".join(err_buf)


@mcp.tool(annotations=RW)
@_guard
def run_command(device: str, command: str, timeout_s: int = 60) -> str:
    """Run a shell command on a device over SSH as its configured ssh_user. Requires
    exec=true for the device in the config. Windows devices need OpenSSH server enabled."""
    p, dc, opts = _access(device)
    argv = ["ssh", *opts, "-p", str(dc.ssh_port), f"{dc.ssh_user}@{_ip(p)}", command]
    rc, out, err = _ssh_exec(argv, timeout=max(5, min(timeout_s, 1800)))
    if rc is None:
        return err
    parts = [f"[{_short(p)} as {dc.ssh_user}] exit {rc}"]
    if out.strip():
        parts.append("stdout:\n" + _clip(out))
    if err.strip():
        parts.append("stderr:\n" + _clip(err, 5000))
    return "\n".join(parts)


@mcp.tool(annotations=RW)
@_guard
def push_file(device: str, local_path: str, remote_path: str, timeout_s: int = 300) -> str:
    """Copy a local file or directory to a device (scp -r). Requires exec=true."""
    p, dc, opts = _access(device)
    src = Path(local_path).expanduser()
    if not src.exists():
        return f"error: {src} does not exist"
    argv = ["scp", "-r", *opts, "-P", str(dc.ssh_port), str(src),
            f"{dc.ssh_user}@{_ip(p)}:{remote_path}"]
    rc, out, err = _ssh_exec(argv, timeout=timeout_s)
    if rc is None:
        return err
    return f"exit {rc}: {'copied ' + str(src) + ' -> ' + _short(p) + ':' + remote_path if rc == 0 else _clip(err, 3000)}"


@mcp.tool(annotations=RW)
@_guard
def pull_file(device: str, remote_path: str, local_path: str, timeout_s: int = 300) -> str:
    """Copy a file or directory from a device to this machine (scp -r). Requires exec=true."""
    p, dc, opts = _access(device)
    dst = Path(local_path).expanduser()
    dst.parent.mkdir(parents=True, exist_ok=True)
    argv = ["scp", "-r", *opts, "-P", str(dc.ssh_port),
            f"{dc.ssh_user}@{_ip(p)}:{remote_path}", str(dst)]
    rc, out, err = _ssh_exec(argv, timeout=timeout_s)
    if rc is None:
        return err
    return f"exit {rc}: {'copied ' + _short(p) + ':' + remote_path + ' -> ' + str(dst) if rc == 0 else _clip(err, 3000)}"


@mcp.tool(annotations=RO)
@_guard
def access_config() -> str:
    """Show the config file path and per-device access settings (no secrets are stored
    there - auth is Tailscale SSH identity or your SSH keys)."""
    cfg = _cfg()
    return f"config: {CONFIG_PATH} ({'exists' if CONFIG_PATH.exists() else 'missing'})\n" + json.dumps(
        {"tailnet": cfg.get("tailnet"), "profile_id": cfg.get("profile_id"),
         "defaults": cfg.get("defaults", {}), "devices": cfg.get("devices", {})},
        indent=2,
    )


def main() -> None:
    mcp.run("stdio")


if __name__ == "__main__":
    main()
