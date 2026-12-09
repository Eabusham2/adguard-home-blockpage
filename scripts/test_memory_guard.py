#!/usr/bin/env python3
"""Memory preflight regressions using temporary host files; no AdGuard writes."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from memory_guard import MemoryGuardError, check_memory_headroom


MIB = 1024 * 1024


class HostTree:
    def __init__(self, root, version="v2"):
        self.proc = root / "proc"
        self.cgroup = root / "cgroup"
        self.version = version
        self.mount = self.cgroup if version == "v2" else self.cgroup / "memory"
        self.parent = self.mount / "parent"
        self.leaf = self.parent / "adguard"
        self.write(self.proc / "42/comm", "AdGuardHome\n")
        self.process()
        self.identity()
        self.memory()
        if version == "v2":
            self.write(self.proc / "42/cgroup", "0::/parent/adguard\n")
            self.write(self.proc / "1/mountinfo",
                       "20 1 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n")
            self.write(self.mount / "cgroup.controllers", "memory\n")
            for path in (self.parent, self.leaf):
                self.write(path / "memory.current", 128 * MIB)
                self.write(path / "memory.max", 4096 * MIB)
                self.write(path / "memory.high", "max")
                self.write(path / "memory.swap.current", 0)
                self.write(path / "memory.swap.max", "max")
        else:
            self.write(self.proc / "42/cgroup", "5:memory:/parent/adguard\n")
            self.write(self.proc / "1/mountinfo",
                       "20 1 0:27 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n")
            for path in (self.mount, self.parent, self.leaf):
                self.write(path / "memory.usage_in_bytes", 128 * MIB)
                self.write(path / "memory.limit_in_bytes", 4096 * MIB)
                self.write(path / "memory.swappiness", 60)
                self.write(path / "memory.memsw.usage_in_bytes", 128 * MIB)
                self.write(path / "memory.memsw.limit_in_bytes", 8192 * MIB)

    @staticmethod
    def write(path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(str(value))

    def process(self, rss=128, swapped=0):
        self.write(self.proc / "42/status",
                   f"Name:\tAdGuardHome\nVmRSS:\t{rss * 1024} kB\n"
                   f"VmSwap:\t{swapped * 1024} kB\n")

    def identity(self, ticks=100):
        fields = ["S"] + ["0"] * 18 + [str(ticks)]
        self.write(self.proc / "42/stat", "42 (AdGuardHome) " + " ".join(fields))

    def memory(self, available=512, swaps=()):
        """Swap entries are (device, capacity MiB, used MiB)."""
        total = sum(size for _, size, _ in swaps)
        free = sum(size - used for _, size, used in swaps)
        self.write(self.proc / "meminfo",
                   f"MemTotal: 4096000 kB\nMemAvailable: {available * 1024} kB\n"
                   f"SwapTotal: {total * 1024} kB\nSwapFree: {free * 1024} kB\n")
        lines = ["Filename\tType\tSize\tUsed\tPriority"]
        for name, size, used in swaps:
            kind = "partition" if name.startswith("/dev/") else "file"
            lines.append(f"{name}\t{kind}\t{size * 1024}\t{used * 1024}\t10")
        self.write(self.proc / "swaps", "\n".join(lines) + "\n")

    def check(self, between_samples=None):
        return check_memory_headroom(
            "http://127.0.0.1", _proc_root=self.proc, _cgroup_root=self.cgroup,
            _sleep=lambda _: between_samples() if between_samples else None,
        )


class MemoryGuardTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="memory-guard-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.host = HostTree(self.root)

    def test_disk_swap_allows_low_ram_but_no_swap_does_not(self):
        self.host.memory(128, [("/swap/file", 1024, 768)])
        metrics = self.host.check()
        self.assertTrue(metrics["ok"])
        self.assertEqual(metrics["swap_credit_mib"], 256)
        self.assertEqual(metrics["effective_available_mib"], 384)
        self.host.memory(128)
        with self.assertRaises(MemoryGuardError):
            self.host.check()

    def test_zram_uses_half_its_free_space_exactly_once(self):
        self.host.memory(128, [("/dev/zram0", 1024, 768)])
        metrics = self.host.check()
        self.assertEqual(metrics["zram_swap_free_mib"], 256)
        self.assertEqual(metrics["swap_credit_mib"], 128)
        self.assertEqual(metrics["effective_available_mib"], 256)
        self.host.memory(128, [("/dev/zram0", 1024, 770)])
        with self.assertRaises(MemoryGuardError):
            self.host.check()

    def test_inactive_and_full_zram_add_no_capacity(self):
        for swaps in ([], [("/dev/zram0", 2048, 2048)]):
            with self.subTest(swaps=swaps):
                self.host.memory(128, swaps)
                with self.assertRaises(MemoryGuardError):
                    self.host.check()

    def test_parent_swap_ban_overrides_unlimited_leaf(self):
        self.host.memory(128, [("/swap/file", 2048, 0)])
        self.assertTrue(self.host.check()["ok"])
        self.host.write(self.host.parent / "memory.swap.max", 0)
        with self.assertRaises(MemoryGuardError):
            self.host.check()

    def test_finite_cgroup_ram_and_swap_limits_still_constrain(self):
        self.host.memory(1024, [("/swap/file", 2048, 0)])
        self.host.write(self.host.leaf / "memory.max", 160 * MIB)
        self.host.write(self.host.leaf / "memory.swap.max", 16 * MIB)
        with self.assertRaises(MemoryGuardError):
            self.host.check()

    def test_mixed_swap_is_limited_before_applying_zram_discount(self):
        self.host.memory(512, [("/dev/zram0", 128, 0), ("/swap/file", 256, 0)])
        self.host.write(self.host.leaf / "memory.swap.max", 64 * MIB)
        metrics = self.host.check()
        self.assertEqual(metrics["disk_swap_free_mib"], 256)
        self.assertEqual(metrics["zram_swap_free_mib"], 128)
        self.assertEqual(metrics["swap_credit_mib"], 32)
        self.assertEqual(metrics["effective_available_mib"], 544)

    def test_v1_combined_limit_is_not_added_as_extra_swap(self):
        host = HostTree(self.root / "v1", "v1")
        host.memory(2048, [("/swap/file", 2048, 0)])
        host.write(host.leaf / "memory.limit_in_bytes", 512 * MIB)
        host.write(host.leaf / "memory.memsw.limit_in_bytes", 1024 * MIB)
        self.assertTrue(host.check()["ok"])
        host.process(swapped=896)
        host.memory(2048, [("/swap/file", 2048, 896)])
        for path in (host.mount, host.parent, host.leaf):
            host.write(path / "memory.memsw.usage_in_bytes", 1024 * MIB)
        with self.assertRaises(MemoryGuardError):
            host.check()

    def test_v1_equal_memory_and_memsw_limits_disable_swap_credit(self):
        host = HostTree(self.root / "v1", "v1")
        host.write(host.leaf / "memory.limit_in_bytes", 512 * MIB)
        host.write(host.leaf / "memory.memsw.limit_in_bytes", 512 * MIB)
        host.memory(512, [("/swap/file", 2048, 0)])
        self.assertEqual(host.check()["swap_credit_mib"], 0)
        host.memory(128, [("/swap/file", 2048, 0)])
        with self.assertRaises(MemoryGuardError):
            host.check()

    def test_v1_swappiness_controls_swap_credit_and_stability(self):
        for location in ("leaf", "parent", "mount"):
            for policy in ("zero", "missing", "changed", "invalid"):
                with self.subTest(location=location, policy=policy):
                    host = HostTree(self.root / location / policy, "v1")
                    host.memory(512, [("/swap/file", 1024, 0)])
                    host.write(host.leaf / "memory.limit_in_bytes", 256 * MIB)
                    host.write(host.leaf / "memory.memsw.limit_in_bytes", 1024 * MIB)
                    path = getattr(host, location) / "memory.swappiness"
                    host.write(path, 200)  # Modern kernels allow values above 100.
                    self.assertTrue(host.check()["ok"])
                    if policy == "changed":
                        with self.assertRaisesRegex(MemoryGuardError, "limits changed"):
                            host.check(lambda: host.write(path, 0))
                        continue
                    if policy == "missing":
                        path.unlink()
                    else:
                        host.write(path, 201 if policy == "invalid" else 0)
                    with self.assertRaises(MemoryGuardError):
                        host.check()
                    if policy != "invalid":
                        host.write(host.leaf / "memory.limit_in_bytes", 512 * MIB)
                        metrics = host.check()
                        self.assertTrue(metrics["ok"])
                        self.assertEqual(metrics["swap_credit_mib"], 0)

    def test_swapped_process_pages_remain_part_of_rebuild_footprint(self):
        self.host.process(swapped=256)
        for path in (self.host.parent, self.host.leaf):
            self.host.write(path / "memory.swap.current", 256 * MIB)
        self.host.memory(256, [("/swap/file", 1024, 768)])
        metrics = self.host.check()
        self.assertEqual(metrics["process_swap_mib"], 256)
        self.assertEqual(metrics["extra_required_mib"], 448)
        self.host.memory(255, [("/swap/file", 1024, 768)])
        with self.assertRaises(MemoryGuardError):
            self.host.check()

    def test_large_swap_cannot_replace_minimum_physical_ram(self):
        self.host.memory(63, [("/swap/file", 8192, 0)])
        with self.assertRaises(MemoryGuardError):
            self.host.check()
        self.host.memory(64, [("/swap/file", 8192, 0)])
        self.assertTrue(self.host.check()["ok"])

    def test_malformed_or_unavailable_counters_decline(self):
        cases = {
            "malformed_meminfo": ("proc/meminfo", "MemAvailable: invalid kB\n"),
            "malformed_swap": ("proc/swaps", "Filename Type Size Used Priority\n/dev/zram0 partition bad 0 100\n"),
            "missing_rss": ("proc/42/status", "VmSwap: 0 kB\n"),
            "missing_process_swap": ("proc/42/status", "VmRSS: 131072 kB\n"),
            "unreadable_usage": ("cgroup/parent/adguard/memory.current", None),
            "partial_swap_pair": ("cgroup/parent/adguard/memory.swap.current", None),
        }
        for name, (relative, value) in cases.items():
            with self.subTest(case=name):
                host = HostTree(self.root / name)
                path = self.root / name / relative
                if value is None:
                    path.unlink()
                    if name == "unreadable_usage":
                        path.mkdir()  # Fails even when the tests run as root.
                else:
                    host.write(path, value)
                with self.assertRaises(MemoryGuardError):
                    host.check()

    def test_process_restart_between_samples_declines(self):
        with self.assertRaises(MemoryGuardError):
            self.host.check(lambda: self.host.identity(ticks=101))

    def test_ram_or_swap_limit_change_between_samples_declines(self):
        for filename, value in (("memory.max", 8192 * MIB), ("memory.swap.max", 0)):
            with self.subTest(counter=filename):
                host = HostTree(self.root / filename)
                with self.assertRaises(MemoryGuardError):
                    host.check(lambda: host.write(host.leaf / filename, value))

    def test_missing_optional_swap_accounting_uses_ram_only(self):
        for version in ("v1", "v2"):
            with self.subTest(version=version):
                host = HostTree(self.root / version, version)
                suffixes = ("memory.swap.current", "memory.swap.max") if version == "v2" else (
                    "memory.memsw.usage_in_bytes", "memory.memsw.limit_in_bytes")
                for filename in suffixes:
                    (host.parent / filename).unlink()
                host.memory(512, [("/swap/file", 2048, 0)])
                metrics = host.check()
                self.assertTrue(metrics["ok"])
                self.assertEqual(metrics["swap_credit_mib"], 0)
                host.memory(128, [("/swap/file", 2048, 0)])
                with self.assertRaises(MemoryGuardError):
                    host.check()


if __name__ == "__main__":
    unittest.main()
