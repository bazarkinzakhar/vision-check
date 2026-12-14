import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import lab
import probe


class ConfigTest(unittest.TestCase):
    def setUp(self):
        params = dict(
            relay=11000,
            socks=11001,
            target=11002,
            origin=11003,
            id="id",
            sid="short",
            public="pub",
            private="a-secret",
        )
        self.client = lab.render("client", params)
        self.server = lab.render("server", params)

    def test_isolation(self):
        for config in (self.client, self.server):
            self.assertNotIn("@", json.dumps(config))
            for inbound in config["inbounds"]:
                self.assertEqual(inbound["listen"], "127.0.0.1")
                self.assertIsInstance(inbound["port"], int)
        self.assertNotIn("a-secret", json.dumps(self.client))
        self.assertEqual(self.server["outbounds"][0]["protocol"], "blackhole")
        self.assertEqual(
            self.server["routing"]["rules"][0]["domain"], ["full:status.lab.test"]
        )

    def test_pair(self):
        incoming = self.server["inbounds"][0]
        relay = self.client["outbounds"][0]["settings"]["vnext"][0]
        self.assertEqual(incoming["port"], relay["port"])
        for attr in ("id", "flow"):
            self.assertEqual(
                incoming["settings"]["clients"][0][attr], relay["users"][0][attr]
            )

    def test_missing_setting(self):
        with self.assertRaises(KeyError):
            lab.render("server", {})


class ProbeTest(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(
            url="https://exit.lab.test/check",
            socks=1080,
            direct=hashlib.sha256(b"local").hexdigest(),
            tunnel=hashlib.sha256(b"relay").hexdigest(),
        )

    def test_probe(self):
        def curl(args, **opts):
            Path(args[args.index("--output") + 1]).write_bytes(b"local")
            return SimpleNamespace(returncode=0, stdout="200 0.01 0.02")

        with patch("probe.subprocess.run", side_effect=curl) as run:
            self.assertEqual(probe.probe(self.cfg, "direct")["ok"], 1)
            self.assertEqual(probe.probe(self.cfg, "tunnel")["ok"], 0)
            self.assertIn("socks5h://127.0.0.1:1080", run.call_args.args[0])

    def test_identical_exits(self):
        with self.assertRaises(ValueError):
            probe.validate(dict(self.cfg, direct=self.cfg["tunnel"]))

    def test_publish(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "exit.prom")
            probe.publish(path, {"tunnel": {"ok": 0}})
            probe.publish(path, {"tunnel": {"ok": 1}})
            self.assertIn('path="tunnel"} 1', path.read_text())
            self.assertEqual(list(path.parent.iterdir()), [path])
