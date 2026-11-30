import os
from pathlib import Path
import stat
import struct
import tempfile
import unittest

from firmware_analysis.inventory import inventory_tree


def elf32(machine, flags=0, endian="<"):
    ident = b"\x7fELF" + bytes((1, 1 if endian == "<" else 2, 1, 0, 0)) + b"\0" * 7
    body = struct.pack(endian + "HHIIIIIHHHHHH", 2, machine, 1, 0, 0, 0,
                       flags, 52, 0, 0, 0, 0, 0)
    return ident + body


class FirmwareInventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_counts_files_symlinks_and_special_without_following(self):
        (self.root / "bin").mkdir()
        (self.root / "bin" / "app").write_bytes(elf32(8, 0x1000))
        outside = self.root.parent / "outside-inventory"
        outside.write_bytes(b"secret")
        self.addCleanup(lambda: outside.unlink(missing_ok=True))
        (self.root / "link").symlink_to(outside)
        os.mkfifo(self.root / "pipe")
        result = inventory_tree(self.root)
        self.assertEqual(result["regular_files"], 1)
        self.assertEqual(result["symlinks"], 1)
        self.assertEqual(result["special_files"], 1)
        self.assertEqual(result["elf_files"], 1)
        self.assertEqual(result["architectures"], {"mips": 1})
        self.assertTrue(result["complete"])

    def test_mixed_architecture_and_mips_unknown_abi_are_observed(self):
        (self.root / "mips").write_bytes(elf32(8, 0))
        (self.root / "arm").write_bytes(elf32(40, 5 << 24))
        result = inventory_tree(self.root)
        self.assertEqual(result["elf_files"], 2)
        self.assertEqual(result["architectures"], {"arm": 1, "mips": 1})
        self.assertEqual(result["abis"], {"EABI5": 1, "unknown": 1})

    def test_malformed_elf_is_explicit_error(self):
        (self.root / "bad").write_bytes(b"\x7fELF" + b"\x01\x01\x01" + b"\0" * 8)
        result = inventory_tree(self.root)
        self.assertEqual(result["malformed_elf_files"], 1)
        self.assertEqual(result["error_count"], 1)
        self.assertFalse(result["complete"])

    def test_entry_and_file_limits_report_truncation(self):
        for i in range(4):
            (self.root / f"f{i}").write_bytes(b"x")
        by_entries = inventory_tree(self.root, max_entries=2)
        self.assertTrue(by_entries["truncated"])
        self.assertIn("entry_limit", by_entries["truncation_reasons"])
        by_files = inventory_tree(self.root, max_files=2)
        self.assertTrue(by_files["truncated"])
        self.assertIn("file_limit", by_files["truncation_reasons"])

    def test_invalid_limits_rejected(self):
        with self.assertRaises(ValueError):
            inventory_tree(self.root, max_files=0)


if __name__ == "__main__":
    unittest.main()
