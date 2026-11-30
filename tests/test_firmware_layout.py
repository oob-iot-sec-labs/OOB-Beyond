import struct
import tempfile
import unittest
from pathlib import Path

from firmware_analysis.layout import inspect_layout


class FirmwareLayoutTests(unittest.TestCase):
    def write(self, data):
        handle = tempfile.NamedTemporaryFile(delete=False)
        handle.write(data)
        handle.close()
        self.addCleanup(lambda: Path(handle.name).unlink(missing_ok=True))
        return handle.name

    def test_mbr_and_protective_partition(self):
        image = bytearray(1024 * 1024)
        image[510:512] = b"\x55\xaa"
        struct.pack_into("<B3sB3sII", image, 446, 0, b"\0\0\0", 0xEE,
                         b"\0\0\0", 1, 100)
        result = inspect_layout(self.write(image))
        self.assertTrue(result["mbr"]["valid"])
        self.assertTrue(result["mbr"]["protective"])
        self.assertTrue(result["partitions"][0]["protective"])
        self.assertTrue(result["partitions"][0]["bounds_valid"])

    def test_squashfs_and_compression_candidates(self):
        data = bytearray(300)
        data[17:21] = b"hsqs"
        struct.pack_into("<H", data, 17 + 24, 4)
        data[100:106] = b"\xfd7zXZ\0"
        data[200:202] = b"\x1f\x8b"
        result = inspect_layout(self.write(data))
        formats = [r["format"] for r in result["regions"]]
        self.assertIn("squashfs", formats)
        self.assertIn("xz", formats)
        self.assertIn("gzip", formats)

    def test_uimage_bounds_and_crc(self):
        data = bytearray(128)
        struct.pack_into(">IIII", data, 0, 0x27051956, 0, 0, 100)
        header = bytearray(data[:64])
        crc = __import__("zlib").crc32(header) & 0xffffffff
        struct.pack_into(">I", data, 4, crc)
        result = inspect_layout(self.write(data))
        uimage = next(r for r in result["regions"] if r["format"] == "uimage")
        self.assertTrue(uimage["header_crc_valid"])
        self.assertFalse(uimage["bounds_valid"])

    def test_cap_and_false_magic(self):
        data = b"\0" * 128 + b"hsqs" + b"\0" * 100
        result = inspect_layout(self.write(data), max_bytes=128)
        self.assertEqual(result["scanned_bytes"], 128)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["regions"], [])

    def test_incomplete_mbr_is_not_claimed(self):
        result = inspect_layout(self.write(b"\0" * 511))
        self.assertFalse(result["mbr"]["valid"])
        self.assertEqual(result["partitions"], [])


if __name__ == "__main__":
    unittest.main()
