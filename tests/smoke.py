"""Call every read-only tool directly (no MCP transport). Usage: uv run python tests/smoke.py [device]"""
import sys
import tailnet_agent_mcp as t

dev = sys.argv[1] if len(sys.argv) > 1 else "my-laptop"
for name, fn, args in [
    ("tailnet_status", t.tailnet_status, ()),
    ("device_info", t.device_info, (dev,)),
    ("ping_device", t.ping_device, (dev, 2)),
    ("check_ports", t.check_ports, (dev,)),
    ("http_probe", t.http_probe, (dev, 443, "/", "auto", False, 300)),
    ("tailscale_health", t.tailscale_health, ()),
    ("access_config", t.access_config, ()),
    ("run_command (should refuse)", t.run_command, (dev, "hostname")),
    ("unknown device", t.device_info, ("nope-xyz",)),
]:
    print(f"\n===== {name}\n{fn(*args)}")
