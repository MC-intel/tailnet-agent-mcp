"""Exercise multi-tailnet tools directly. Usage: uv run python tests/smoke_multi.py [device]"""
import sys
from tailnet_agent_mcp import multi as m

dev = sys.argv[1] if len(sys.argv) > 1 else "my-server"
for name, fn, args in [
    ("tailnets", m.tailnets, ()),
    ("fleet_status", m.fleet_status, ()),
    ("device_info", m.device_info, (dev,)),
    ("ping_device", m.ping_device, (dev, None, 2)),
    ("check_ports", m.check_ports, (dev,)),
    ("run_command (refuses unless exec)", m.run_command, (dev, "hostname")),
    ("unknown device", m.device_info, ("nope-xyz",)),
]:
    print(f"\n===== {name}\n{fn(*args)}")
