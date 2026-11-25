"""multi-tailnet: use machines on several tailnets at once, on demand.

The base `tailnet-agent-mcp` server can only see the machine's single *active* Tailscale profile.
This server instead runs one **userspace tailscaled per tailnet** (own socket, own state, a
local SOCKS5 port), as systemd *user* units that need no root and never touch the system
tailscaled / active profile. Every tool takes an optional `tailnet`; without it, devices are
looked up across all running tailnets.

Safety model (same as tailnet-agent-mcp)
* Discovery/diagnostics are read-only.
* run_command / push_file / pull_file need `exec = true` + `ssh_user` for that device in the
  config. The assistant never edits that config or guesses usernames; it is the human's gate.
* Joining a tailnet needs a human to approve the login URL once (tailnet_up returns it).
* Remote commands use ssh in BatchMode with a ProxyCommand through that tailnet's daemon.

Config: $MULTI_TAILNET_CONFIG or ~/.config/multi-tailnet/config.toml
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import threading
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from . import (  # reuse the proven helpers from the single-tailnet server
    COMMON_PORTS, RO, RW, SSH_BASE, TailnetError, _ago, _cert_summary, _clip, _run, _ssh_exec,
)

CONFIG_PATH = Path(
    os.environ.get("MULTI_TAILNET_CONFIG", "~/.config/multi-tailnet/config.toml")
).expanduser()
KNOWN_HOSTS = CONFIG_PATH.parent / "known_hosts"
STATE_ROOT = Path(os.environ.get("XDG_STATE_HOME", "~/.local/state")).expanduser() / "multi-tailnet"
UNIT_DIR = Path("~/.config/systemd/user").expanduser()
TAILSCALED = "/usr/sbin/tailscaled"


# --------------------------------------------------------------------------- config


@dataclass
class DeviceCfg:
    ssh_user: str | None = None
    ssh_port: int = 22
    identity_file: str | None = None
    exec: bool = False
    notes: str = ""


@dataclass
class Tn:
    key: str            # short config key, e.g. "home"
    name: str           # expected tailnet name from `tailscale status` (guards wrong login)
    hostname: str       # node name this machine takes on that tailnet
    socks_port: int
    profile_hint: str = ""

    @property
    def dir(self) -> Path:
        return STATE_ROOT / self.key

    @property
    def sock(self) -> Path:
        return self.dir / "tailscaled.sock"

    @property
    def unit(self) -> str:
        return f"multi-tailnet-{self.key}.service"


def _cfg() -> dict[str, Any]:
    if CONFIG_PATH.exists():  # re-read every call: edits apply without a restart
        with CONFIG_PATH.open("rb") as f:
            return tomllib.load(f)
    return {}


def _tailnets() -> dict[str, Tn]:
    out = {}
    for key, v in (_cfg().get("tailnets") or {}).items():
        out[key] = Tn(key=key, name=v.get("name", ""), hostname=v.get("hostname", "agent"),
                      socks_port=int(v["socks_port"]), profile_hint=v.get("profile_hint", ""))
    return out


def _tn(key: str) -> Tn:
    tns = _tailnets()
    if key in tns:
        return tns[key]
    for t in tns.values():
        if key.lower() in (t.name.lower(), t.hostname.lower()):
            return t
    raise TailnetError(f"unknown tailnet '{key}'. Configured: {', '.join(tns) or 'none'} ({CONFIG_PATH})")


def _device_cfg(tn: Tn, hostname: str) -> DeviceCfg:
    cfg = _cfg()
    merged = dict(cfg.get("defaults", {}))
    devs = ((cfg.get("tailnets") or {}).get(tn.key) or {}).get("devices") or {}
    merged.update({k.lower(): v for k, v in devs.items()}.get(hostname.lower(), {}))
    known = DeviceCfg.__dataclass_fields__.keys()
    return DeviceCfg(**{k: v for k, v in merged.items() if k in known})


mcp = MCPServer(
    name=os.environ.get("TAILNET_AGENT_MCP_NAME", "multi-tailnet"),
    instructions=(
        "Use machines on the tailnets (several at once, no profile switching). Start "
        "with `tailnets` to see which are up, `tailnet_up` to bring one online (a human must "
        "approve the login URL the first time), `fleet_status` to list devices, then "
        "device_info / ping_device / check_ports / http_probe. run_command, push_file and "
        f"pull_file only work for devices with exec=true and an ssh_user in {CONFIG_PATH}; if "
        "access isn't enabled, ask the user which account to use - never edit that gate or "
        "guess usernames yourself. If Tailscale SSH returns a check URL, show it to the user "
        "and retry after approval."
    ),
)


# --------------------------------------------------------------------------- daemon control


def _ts(tn: Tn, *args: str, timeout: float = 15) -> tuple[int, str, str]:
    return _run(["tailscale", f"--socket={tn.sock}", *args], timeout=timeout)


def _unit_text(tn: Tn) -> str:
    return f"""[Unit]
Description=Userspace tailscaled for tailnet {tn.key} (multi-tailnet MCP)
After=network-online.target

[Service]
ExecStart={TAILSCALED} --tun=userspace-networking --state={tn.dir}/tailscaled.state \
--socket={tn.sock} --socks5-server=localhost:{tn.socks_port} --port=0
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
"""


def _ensure_daemon(tn: Tn) -> None:
    """Install (once) and start the user unit for this tailnet; wait for its socket."""
    tn.dir.mkdir(parents=True, exist_ok=True)
    UNIT_DIR.mkdir(parents=True, exist_ok=True)
    unit_file = UNIT_DIR / tn.unit
    text = _unit_text(tn)
    if not unit_file.exists() or unit_file.read_text() != text:
        unit_file.write_text(text)
        _run(["systemctl", "--user", "daemon-reload"])
    rc, out, _ = _run(["systemctl", "--user", "is-active", tn.unit])
    if out.strip() != "active":
        rc, out, err = _run(["systemctl", "--user", "enable", "--now", tn.unit], timeout=20)
        if rc != 0:
            raise TailnetError(f"could not start {tn.unit}: {(err or out).strip()}")
    for _ in range(50):
        if tn.sock.exists():
            return
        time.sleep(0.2)
    raise TailnetError(f"{tn.unit} started but {tn.sock} never appeared; see journalctl --user -u {tn.unit}")


def _raw_status(tn: Tn) -> dict[str, Any]:
    _ensure_daemon(tn)
    rc, out, err = _ts(tn, "status", "--json")
    if not out:
        raise TailnetError(f"tailscale status failed for {tn.key}: {err.strip()}")
    return json.loads(out)


def _status(tn: Tn) -> dict[str, Any]:
    """Status of a tailnet that must be logged in, running and be the *expected* tailnet."""
    d = _raw_status(tn)
    state = d.get("BackendState")
    if state != "Running":
        hint = "call tailnet_up to get a login URL" if state in ("NeedsLogin", "NoState", "Stopped") else ""
        raise TailnetError(f"tailnet '{tn.key}' is {state}. {hint}".strip())
    have = (d.get("CurrentTailnet") or {}).get("Name", "")
    if tn.name and have != tn.name:
        raise TailnetError(
            f"'{tn.key}' node logged in to '{have}', expected '{tn.name}'. Log out with "
            f"tailnet_down(tailnet='{tn.key}', logout=True) and re-run tailnet_up with the right account."
        )
    return d


def _peers(d: dict[str, Any]) -> list[dict[str, Any]]:
    users = {str(k): v for k, v in (d.get("User") or {}).items()}
    out = []
    for p in [dict(d.get("Self") or {}, _self=True), *(d.get("Peer") or {}).values()]:
        p = dict(p)
        u = users.get(str(p.get("UserID")), {})
        p["_user"] = u.get("LoginName") or u.get("DisplayName") or ""
        out.append(p)
    return out


def _short(p: dict[str, Any]) -> str:
    return (p.get("DNSName") or p.get("HostName") or "").split(".")[0]


def _ip(p: dict[str, Any]) -> str:
    ips = p.get("TailscaleIPs") or []
    return ([i for i in ips if ":" not in i] or ips)[0]


def _resolve(device: str, tailnet: str | None = None) -> tuple[Tn, dict[str, Any]]:
    """Find a peer by hostname / MagicDNS name / IP in one tailnet, or across all running ones."""
    q = device.strip().lower().rstrip(".")
    cands = [_tn(tailnet)] if tailnet else list(_tailnets().values())
    if not cands:
        raise TailnetError(f"no tailnets configured in {CONFIG_PATH}")
    hits: list[tuple[Tn, dict[str, Any]]] = []
    notes: list[str] = []
    for tn in cands:
        try:
            d = _status(tn)
        except TailnetError as e:
            notes.append(f"{tn.key}: {e}")
            if tailnet:
                raise
            continue
        for p in _peers(d):
            names = {(p.get("HostName") or "").lower(), (p.get("DNSName") or "").lower().rstrip("."),
                     (p.get("DNSName") or "").lower().split(".")[0],
                     *[i.lower() for i in p.get("TailscaleIPs") or []]}
            if q in names:
                hits.append((tn, p))
    if len(hits) == 1:
        return hits[0]
    if len(hits) > 1:
        raise TailnetError(f"'{device}' exists on several tailnets ({', '.join(t.key for t, _ in hits)}); "
                           "pass tailnet=...")
    msg = f"no device '{device}' on {'tailnet ' + tailnet if tailnet else 'any running tailnet'}."
    if notes:
        msg += " (" + "; ".join(notes) + ")"
    raise TailnetError(msg)


def _guard(fn):
    import functools

    @functools.wraps(fn)
    def wrapper(*a, **kw):
        try:
            return fn(*a, **kw)
        except TailnetError as e:
            return f"error: {e}"

    return wrapper


# --------------------------------------------------------------------------- transport


def _socks_connect(tn: Tn, host: str, port: int, timeout: float = 5.0) -> socket.socket:
    """TCP connection to host:port *inside* the tailnet via that tailnet's SOCKS5 proxy."""
    s = socket.create_connection(("127.0.0.1", tn.socks_port), timeout=timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            raise OSError("socks5 handshake refused")
        try:
            addr = b"\x01" + socket.inet_aton(host)
        except OSError:
            addr = b"\x03" + bytes([len(host)]) + host.encode()
        s.sendall(b"\x05\x01\x00" + addr + struct.pack(">H", port))
        head = _recv_n(s, 4)
        if head[1] != 0:
            raise ConnectionRefusedError(f"socks5 reply {head[1]}")
        skip = {1: 4, 4: 16}.get(head[3])
        if skip is None:
            skip = _recv_n(s, 1)[0]
        _recv_n(s, skip + 2)
        return s
    except Exception:
        s.close()
        raise


def _recv_n(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise OSError("socks5: connection closed")
        buf += chunk
    return buf


def _ssh_opts(tn: Tn, dc: DeviceCfg) -> list[str]:
    KNOWN_HOSTS.parent.mkdir(parents=True, exist_ok=True)
    opts = SSH_BASE + ["-o", f"UserKnownHostsFile={KNOWN_HOSTS}",
                       "-o", f"ProxyCommand=tailscale --socket={tn.sock} nc %h %p"]
    if dc.identity_file:
        opts += ["-i", str(Path(dc.identity_file).expanduser())]
    return opts


def _access(device: str, tailnet: str | None) -> tuple[Tn, dict[str, Any], DeviceCfg, list[str]]:
    tn, p = _resolve(device, tailnet)
    name = _short(p)
    dc = _device_cfg(tn, name)
    if not dc.exec or not dc.ssh_user:
        raise TailnetError(
            f"remote access to '{name}' on '{tn.key}' is not enabled. Ask the user which account "
            f"to use, then they (or you, with their say-so) add to {CONFIG_PATH}:\n"
            f"  [tailnets.{tn.key}.devices.{name}]\n  ssh_user = \"<user>\"\n  exec = true"
        )
    if not (p.get("Online") or p.get("_self")):
        raise TailnetError(f"'{name}' is offline (last seen {_ago(p.get('LastSeen'))}).")
    return tn, p, dc, _ssh_opts(tn, dc)


# --------------------------------------------------------------------------- tailnet lifecycle


@mcp.tool(annotations=RO)
@_guard
def tailnets() -> str:
    """Configured tailnets and the state of this machine's userspace node on each
    (running / needs login / not started), plus device counts. Does not start anything."""
    tns = _tailnets()
    if not tns:
        return f"no tailnets configured in {CONFIG_PATH}"
    lines = []
    for tn in tns.values():
        active = _run(["systemctl", "--user", "is-active", tn.unit])[1].strip() or "not installed"
        row = f"{tn.key}: expects '{tn.name}', node '{tn.hostname}', daemon {active}"
        if active == "active" and tn.sock.exists():
            rc, out, _ = _ts(tn, "status", "--json")
            try:
                d = json.loads(out)
                st = d.get("BackendState")
                row += f", state {st}"
                if st == "Running":
                    peers = [p for p in _peers(d) if not p.get("_self")]
                    row += f", {sum(bool(p.get('Online')) for p in peers)}/{len(peers)} peers online"
                    have = (d.get("CurrentTailnet") or {}).get("Name")
                    if tn.name and have != tn.name:
                        row += f"  !! logged in to '{have}'"
                elif d.get("AuthURL"):
                    row += f"\n    login: {d['AuthURL']}"
            except json.JSONDecodeError:
                row += ", state unknown"
        lines.append(row)
    return "\n".join(lines)


@mcp.tool(annotations=RW)
@_guard
def tailnet_up(tailnet: str) -> str:
    """Bring this machine online on a tailnet: starts its userspace tailscaled and, if the node
    isn't logged in yet, returns a login URL a human must approve once (it adds a device named
    after the configured hostname to that tailnet). Safe to call repeatedly."""
    tn = _tn(tailnet)
    d = _raw_status(tn)
    st = d.get("BackendState")
    if st == "Running":
        return f"{tn.key}: already running.\n" + tailnets_summary(tn)
    if st in ("NeedsLogin", "NoState", "Stopped", "NeedsMachineAuth"):
        if st == "NeedsMachineAuth":
            return f"{tn.key}: node joined but an admin must approve the device in the Tailscale admin console."
        url = d.get("AuthURL") or ""
        if not url:
            # `up` blocks until login completes; keep it running detached and read the URL.
            proc = subprocess.Popen(
                ["tailscale", f"--socket={tn.sock}", "up", f"--hostname={tn.hostname}",
                 "--accept-dns=false", "--accept-routes=false", "--timeout=900s"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True,
            )
            deadline = time.monotonic() + 20
            seen = ""
            while time.monotonic() < deadline and not url:
                line = proc.stdout.readline()
                seen += line
                m = re.search(r"https://login\.tailscale\.com/\S+", line)
                if m:
                    url = m.group(0)
                if not line and proc.poll() is not None:
                    break
            if not url:
                return f"{tn.key}: {st}; no login URL appeared. output:\n{_clip(seen, 2000)}"
        return (f"{tn.key}: needs login. Ask the user to open this URL signed in to the "
                f"'{tn.name or tn.key}' account (valid ~15 min), then call tailnet_up again:\n{url}")
    return f"{tn.key}: unexpected state {st}"


def tailnets_summary(tn: Tn) -> str:
    d = _status(tn)
    peers = [p for p in _peers(d) if not p.get("_self")]
    me = d.get("Self") or {}
    return (f"node {_short(me)} {me.get('TailscaleIPs')} on {(d.get('CurrentTailnet') or {}).get('Name')}; "
            f"{sum(bool(p.get('Online')) for p in peers)}/{len(peers)} peers online")


@mcp.tool(annotations=RW)
@_guard
def tailnet_down(tailnet: str, logout: bool = False) -> str:
    """Stop this machine's userspace node for a tailnet. With logout=True it also logs the node
    out (removes the device from the tailnet; a new login is needed to return)."""
    tn = _tn(tailnet)
    msgs = []
    if logout and tn.sock.exists():
        rc, out, err = _ts(tn, "logout", timeout=20)
        msgs.append(f"logout exit {rc} {(out + err).strip()}")
    rc, out, err = _run(["systemctl", "--user", "disable", "--now", tn.unit], timeout=20)
    msgs.append(f"stop {tn.unit}: exit {rc} {(out + err).strip()}")
    return "\n".join(msgs)


# --------------------------------------------------------------------------- discovery


@mcp.tool(annotations=RO)
@_guard
def fleet_status(tailnet: str | None = None, include_offline: bool = False) -> str:
    """List devices on one tailnet or all configured ones that are running: tailnet, name, IP,
    OS, owner, online state, path, Tailscale SSH and whether exec is enabled. Tailnets that
    aren't up are reported, not started with a login."""
    cands = [_tn(tailnet)] if tailnet else list(_tailnets().values())
    rows, notes = [], []
    for tn in cands:
        try:
            d = _status(tn)
        except TailnetError as e:
            notes.append(f"{tn.key}: {e}")
            continue
        for p in _peers(d):
            online = bool(p.get("Online")) or p.get("_self")
            if not online and not include_offline:
                continue
            path = ("this node" if p.get("_self") else "-" if not online
                    else f"direct {p['CurAddr']}" if p.get("CurAddr")
                    else f"relay {p['Relay']}" if p.get("Relay") else "-")
            dc = _device_cfg(tn, _short(p))
            rows.append({
                "tailnet": tn.key, "name": _short(p), "ip": _ip(p) if p.get("TailscaleIPs") else "",
                "os": p.get("OS", ""), "owner": ", ".join(p.get("Tags") or []) or p["_user"],
                "state": "online" if online else f"offline ({_ago(p.get('LastSeen'))})",
                "path": path, "ts_ssh": "yes" if p.get("sshHostKeys") else "no",
                "exec": f"yes ({dc.ssh_user})" if dc.exec and dc.ssh_user else "no",
            })
    rows.sort(key=lambda r: (r["tailnet"], not r["state"].startswith("online"), r["name"]))
    lines = []
    if rows:
        cols = list(rows[0])
        w = {c: max(len(c), *(len(str(r[c])) for r in rows)) for c in cols}
        lines.append("  ".join(c.ljust(w[c]) for c in cols))
        lines += ["  ".join(str(r[c]).ljust(w[c]) for c in cols) for r in rows]
    lines += [f"note: {n}" for n in notes]
    return "\n".join(lines) or "no devices"


@mcp.tool(annotations=RO)
@_guard
def device_info(device: str, tailnet: str | None = None) -> str:
    """Full details for one device (hostname, MagicDNS name or IP): addresses, OS, owner/tags,
    online state, key expiry, traffic, Tailscale SSH and the access configured for it."""
    tn, p = _resolve(device, tailnet)
    dc = _device_cfg(tn, _short(p))
    info = {
        "tailnet": tn.key, "hostname": p.get("HostName"),
        "dns_name": (p.get("DNSName") or "").rstrip("."), "tailscale_ips": p.get("TailscaleIPs"),
        "os": p.get("OS"), "owner": p["_user"], "tags": p.get("Tags") or [],
        "online": bool(p.get("Online")) or bool(p.get("_self")), "last_seen": _ago(p.get("LastSeen")),
        "key_expiry": p.get("KeyExpiry"),
        "connection": p.get("CurAddr") or (f"DERP relay {p['Relay']}" if p.get("Relay") else None),
        "advertised_routes": p.get("PrimaryRoutes") or [], "exit_node_option": p.get("ExitNodeOption", False),
        "tailscale_ssh": bool(p.get("sshHostKeys")), "rx_bytes": p.get("RxBytes"), "tx_bytes": p.get("TxBytes"),
        "configured_access": {"exec": dc.exec, "ssh_user": dc.ssh_user, "ssh_port": dc.ssh_port, "notes": dc.notes},
    }
    rc, out, _ = _ts(tn, "whois", "--json", _ip(p), timeout=10)
    if rc == 0 and out:
        try:
            hi = (json.loads(out).get("Node") or {}).get("Hostinfo") or {}
            info["os_version"] = hi.get("OSVersion")
            info["distro"] = " ".join(x for x in (hi.get("Distro"), hi.get("DistroVersion")) if x) or None
            info["tailscale_version"] = hi.get("IPNVersion")
            info["machine"] = hi.get("Machine")
        except json.JSONDecodeError:
            pass
    return json.dumps({k: v for k, v in info.items() if v not in (None, "", [])}, indent=2)


@mcp.tool(annotations=RO)
@_guard
def ping_device(device: str, tailnet: str | None = None, count: int = 3) -> str:
    """Tailscale-level ping: shows whether the path is direct or via a DERP relay, and latency."""
    tn, p = _resolve(device, tailnet)
    count = max(1, min(count, 20))
    rc, out, err = _ts(tn, "ping", "-c", str(count), "--timeout", "5s", _ip(p), timeout=count * 6 + 5)
    return _clip((out + err).strip()) or f"no reply (exit {rc})"


@mcp.tool(annotations=RO)
@_guard
def check_ports(device: str, tailnet: str | None = None, ports: list[int] | None = None,
                timeout_s: float = 3.0) -> str:
    """TCP-connect check for ports on a device through its tailnet (default: common services)."""
    tn, p = _resolve(device, tailnet)
    ip = _ip(p)
    ports = [x for x in (ports or list(COMMON_PORTS)) if 0 < x < 65536][:100]
    results: dict[int, str] = {}

    def probe(port: int) -> None:
        try:
            _socks_connect(tn, ip, port, timeout_s).close()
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
    lines = [f"{_short(p)} ({ip}) on {tn.key}:"]
    lines += [f"  {x:>5}/{COMMON_PORTS.get(x, 'tcp'):<14} {results[x]}" for x in sorted(results)]
    lines.append(f"open: {[x for x in sorted(results) if results[x] == 'open'] or 'none'}")
    return "\n".join(lines)


@mcp.tool(annotations=RO)
@_guard
def http_probe(device: str, tailnet: str | None = None, port: int = 443, path: str = "/",
               scheme: str = "auto", max_body: int = 2000) -> str:
    """HTTP GET a web service on a device through its tailnet: status, key headers, page title,
    TLS cert summary (https) and the start of the body. Read-only; certs are not verified."""
    tn, p = _resolve(device, tailnet)
    ip = _ip(p)
    host = (p.get("DNSName") or "").rstrip(".") or ip
    if scheme == "auto":
        scheme = "https" if port in (443, 8443, 5986) else "http"
    path = path if path.startswith("/") else "/" + path
    lines = [f"GET {scheme}://{host}:{port}{path}  (via {tn.key})"]
    try:
        sock = _socks_connect(tn, ip, port, 8)
        sock.settimeout(10)
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
            lines.append(_cert_summary(sock.getpeercert(binary_form=True)))
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: multi-tailnet/0.1\r\n"
                     "Accept: */*\r\nConnection: close\r\n\r\n".encode())
        resp = http.client.HTTPResponse(sock)
        resp.begin()
        body = resp.read(max(0, max_body) + 20000)
        sock.close()
    except (OSError, http.client.HTTPException) as e:
        return "\n".join(lines + [f"error: {e}"])
    lines.append(f"status: {resp.status}")
    for h in ("Server", "Content-Type", "Location", "WWW-Authenticate", "X-Powered-By"):
        if resp.getheader(h):
            lines.append(f"{h}: {resp.getheader(h)}")
    text = body.decode(errors="replace")
    m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    if m:
        lines.append(f"title: {' '.join(m.group(1).split())}")
    lines.append("body:\n" + text[:max_body])
    return "\n".join(lines)


# --------------------------------------------------------------------------- remote access


@mcp.tool(annotations=RW)
@_guard
def run_command(device: str, command: str, tailnet: str | None = None, timeout_s: int = 60) -> str:
    """Run a shell command on a device over SSH (through its tailnet) as the configured
    ssh_user. Requires exec=true for the device in the config."""
    tn, p, dc, opts = _access(device, tailnet)
    argv = ["ssh", *opts, "-p", str(dc.ssh_port), f"{dc.ssh_user}@{_ip(p)}", command]
    rc, out, err = _ssh_exec(argv, timeout=max(5, min(timeout_s, 1800)))
    if rc is None:
        return err
    parts = [f"[{_short(p)}@{tn.key} as {dc.ssh_user}] exit {rc}"]
    if out.strip():
        parts.append("stdout:\n" + _clip(out))
    if err.strip():
        parts.append("stderr:\n" + _clip(err, 5000))
    return "\n".join(parts)


@mcp.tool(annotations=RW)
@_guard
def push_file(device: str, local_path: str, remote_path: str, tailnet: str | None = None,
              timeout_s: int = 300) -> str:
    """Copy a local file or directory to a device (scp -r). Requires exec=true."""
    tn, p, dc, opts = _access(device, tailnet)
    src = Path(local_path).expanduser()
    if not src.exists():
        return f"error: {src} does not exist"
    rc, out, err = _ssh_exec(["scp", "-r", *opts, "-P", str(dc.ssh_port), str(src),
                              f"{dc.ssh_user}@{_ip(p)}:{remote_path}"], timeout=timeout_s)
    if rc is None:
        return err
    return f"exit {rc}: " + (f"copied {src} -> {_short(p)}@{tn.key}:{remote_path}" if rc == 0 else _clip(err, 3000))


@mcp.tool(annotations=RW)
@_guard
def pull_file(device: str, remote_path: str, local_path: str, tailnet: str | None = None,
              timeout_s: int = 300) -> str:
    """Copy a file or directory from a device to this machine (scp -r). Requires exec=true."""
    tn, p, dc, opts = _access(device, tailnet)
    dst = Path(local_path).expanduser()
    dst.parent.mkdir(parents=True, exist_ok=True)
    rc, out, err = _ssh_exec(["scp", "-r", *opts, "-P", str(dc.ssh_port),
                              f"{dc.ssh_user}@{_ip(p)}:{remote_path}", str(dst)], timeout=timeout_s)
    if rc is None:
        return err
    return f"exit {rc}: " + (f"copied {_short(p)}@{tn.key}:{remote_path} -> {dst}" if rc == 0 else _clip(err, 3000))


@mcp.tool(annotations=RO)
@_guard
def access_config() -> str:
    """Show the config path, configured tailnets and per-device access settings (no secrets:
    auth is Tailscale SSH identity or SSH keys)."""
    cfg = _cfg()
    return f"config: {CONFIG_PATH} ({'exists' if CONFIG_PATH.exists() else 'missing'})\n" + json.dumps(
        {"defaults": cfg.get("defaults", {}), "tailnets": cfg.get("tailnets", {})}, indent=2)


def main() -> None:
    mcp.run("stdio")


if __name__ == "__main__":
    main()
