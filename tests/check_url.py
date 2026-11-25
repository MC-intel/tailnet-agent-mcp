"""Verify run_command's Tailscale-SSH check-URL early return with a fake ssh."""
import sys, time
import tailnet_agent_mcp as t
fake = [sys.executable, "-c", "import sys,time; print('# To authenticate, visit:', file=sys.stderr); print('#   https://login.tailscale.com/a/abc123', file=sys.stderr, flush=True); time.sleep(30)"]
t0 = time.time(); rc, out, err = t._ssh_exec(fake, timeout=20)
assert rc is None and "https://login.tailscale.com/a/abc123" in err and time.time() - t0 < 5, (rc, err)
rc, out, err = t._ssh_exec([sys.executable, "-c", "print('hi')"], timeout=5); assert rc == 0 and out.strip() == "hi"
rc, out, err = t._ssh_exec([sys.executable, "-c", "import time; time.sleep(5)"], timeout=1); assert rc == 124
print("check-url/timeout tests passed")
