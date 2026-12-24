from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from agent import tcp_optimization


class HostTcpTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        self.config = directory / "managed.conf"
        self.proc = directory / "proc"
        self.proc.mkdir()
        (self.proc / "tcp_congestion_control").write_text("reno")
        (self.proc / "tcp_available_congestion_control").write_text("reno cubic bbr")
        (self.proc / "tcp_mtu_probing").write_text("0")
        self.enterContext(patch.multiple(tcp_optimization, CONF=self.config, PROC=self.proc))

    def command(self, *args, **kwargs):
        self.assertEqual(args[:2], ("sysctl", "-w"))
        name, value = args[2].removeprefix("net.ipv4.").split("=")
        (self.proc / name).write_text(value)

    @staticmethod
    def write(path, contents, mode):
        path.write_text(contents)

    def test_enable_and_restore_previous_congestion_control(self):
        self.assertEqual(tcp_optimization.apply({"tcp_bbr": True, "tcp_mtu_probing": 2}, self.command, self.write),
                         {"tcp_bbr": True, "tcp_mtu_probing": 2})
        self.assertIn("net.ipv4.tcp_congestion_control = bbr", self.config.read_text())
        self.assertEqual(tcp_optimization.apply({"tcp_bbr": False}, self.command, self.write),
                         {"tcp_bbr": False, "tcp_mtu_probing": 2})
        self.assertIn("net.ipv4.tcp_congestion_control = reno", self.config.read_text())

    def test_persistence_failure_rolls_back_both_live_values(self):
        def fail(*args):
            raise OSError("read-only disk")

        with self.assertRaisesRegex(OSError, "read-only disk"):
            tcp_optimization.apply({"tcp_bbr": True, "tcp_mtu_probing": 2}, self.command, fail)
        self.assertEqual(tcp_optimization.read(), {"tcp_bbr": False, "tcp_mtu_probing": 0})

    def test_missing_bbr_leaves_kernel_and_disk_unchanged(self):
        (self.proc / "tcp_available_congestion_control").write_text("reno cubic")
        with self.assertRaisesRegex(ValueError, "BBR is unavailable"):
            tcp_optimization.apply({"tcp_bbr": True}, lambda *args, **kwargs: None, self.write)
        self.assertFalse(self.config.exists())
        self.assertFalse(tcp_optimization.read()["tcp_bbr"])
