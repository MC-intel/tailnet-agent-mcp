"""Offline tests for the parts that decide what the server is *allowed* to do. No tailnet required."""
import os
import tempfile
import unittest
from pathlib import Path

CFG = Path(tempfile.mkdtemp()) / "config.toml"
CFG.write_text('''
[defaults]
ssh_port = 2222
exec = false

[tailnets.home]
name = "home.example.github"
hostname = "agent"
socks_port = 1081

  [tailnets.home.devices.Build-Server]
  ssh_user = "deploy"
  exec = true
  identity_file = "~/.ssh/id_ci"

  [tailnets.home.devices.printer]
  ssh_user = "root"            # user set, but exec stays at the default (false)

[tailnets.lab]
name = "lab.example.com"
hostname = "agent"
socks_port = 1082
''')
os.environ["MULTI_TAILNET_CONFIG"] = str(CFG)

from tailnet_agent_mcp import multi, TailnetError  # noqa: E402  (env must be set before import)


class ConfigTests(unittest.TestCase):
    def test_tailnets_parsed(self):
        t = multi._tailnets()
        self.assertEqual(set(t), {"home", "lab"})
        self.assertEqual((t["home"].socks_port, t["lab"].socks_port), (1081, 1082))
        self.assertTrue(t["home"].unit.endswith("-home.service"))

    def test_lookup_by_key_name_or_hostname_and_unknown(self):
        self.assertEqual(multi._tn("home").key, "home")
        self.assertEqual(multi._tn("LAB.example.com").key, "lab")
        with self.assertRaises(TailnetError) as e:
            multi._tn("nope")
        self.assertIn("Configured: home, lab", str(e.exception))

    def test_state_dirs_are_per_tailnet(self):
        t = multi._tailnets()
        self.assertNotEqual(t["home"].sock, t["lab"].sock)

    def test_device_config_merges_defaults_and_is_case_insensitive(self):
        t = multi._tailnets()["home"]
        d = multi._device_cfg(t, "build-server")
        self.assertEqual((d.exec, d.ssh_user, d.ssh_port), (True, "deploy", 2222))
        self.assertEqual(d.identity_file, "~/.ssh/id_ci")

    def test_unknown_device_falls_back_to_locked_defaults(self):
        d = multi._device_cfg(multi._tailnets()["home"], "stranger")
        self.assertEqual((d.exec, d.ssh_user), (False, None))


class AccessGateTests(unittest.TestCase):
    """_access() is the single choke point for run_command / push_file / pull_file."""

    def setUp(self):
        self.tn = multi._tailnets()["home"]
        self._orig = multi._resolve
        self.peer = {"Online": True, "HostName": "x", "TailscaleIPs": ["100.64.0.9"]}

    def tearDown(self):
        multi._resolve = self._orig

    def _as(self, hostname, peer=None):
        p = dict(peer or self.peer, HostName=hostname)
        multi._resolve = lambda device, tailnet: (self.tn, p)

    def test_device_without_exec_is_refused_with_instructions(self):
        self._as("stranger")
        with self.assertRaises(TailnetError) as e:
            multi._access("stranger", None)
        self.assertIn("not enabled", str(e.exception))
        self.assertIn("[tailnets.home.devices.stranger]", str(e.exception))

    def test_ssh_user_alone_is_not_enough(self):
        self._as("printer")
        with self.assertRaises(TailnetError):
            multi._access("printer", None)

    def test_enabled_device_gets_batchmode_and_a_proxycommand_via_its_own_daemon(self):
        self._as("build-server")
        _, _, dc, opts = multi._access("build-server", None)
        self.assertEqual(dc.ssh_user, "deploy")
        joined = " ".join(opts)
        self.assertIn("BatchMode=yes", joined)
        self.assertIn(f"--socket={self.tn.sock}", joined)
        self.assertIn("-i", opts)

    def test_offline_device_is_refused_even_if_enabled(self):
        self._as("build-server", {"Online": False, "LastSeen": None})
        with self.assertRaises(TailnetError) as e:
            multi._access("build-server", None)
        self.assertIn("offline", str(e.exception))


class HelperTests(unittest.TestCase):
    def test_clip_limits_output(self):
        from tailnet_agent_mcp import _clip
        self.assertLessEqual(len(_clip("x" * 100000, 500)), 600)


if __name__ == "__main__":
    unittest.main()
