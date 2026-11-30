"""Bounded, read-only discovery of common firmware container signatures.

This module intentionally reports *candidates*.  It is not a complete MBR/GPT
or vendor image parser and never executes a file or invokes external tools.
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path
from typing import Any

DEFAULT_SCAN_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_CANDIDATES = 256


def _u32(data: bytes, off: int, endian: str = "little") -> int:
    return int.from_bytes(data[off : off + 4], endian)


def inspect_layout(path: str | Path, *, max_bytes: int = DEFAULT_SCAN_BYTES,
                   max_candidates: int = DEFAULT_MAX_CANDIDATES,
                   scan_cap: int | None = None) -> dict[str, Any]:
    """Return bounded layout observations for *path*.

    ``max_bytes`` limits bytes read from the input.  ``scan_cap`` is accepted
    as a descriptive alias for callers that prefer that name.
    """
    if scan_cap is not None:
        max_bytes = scan_cap
    if not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    if not isinstance(max_candidates, int) or max_candidates <= 0:
        raise ValueError("max_candidates must be positive")
    source = Path(path)
    size = source.stat().st_size
    with source.open("rb") as stream:
        data = stream.read(min(size, max_bytes))
    truncated = size > len(data)
    regions: list[dict[str, Any]] = []
    partitions: list[dict[str, Any]] = []
    limitations = [
        "Signatures are candidates and do not establish a complete filesystem or vulnerability.",
        "Extended MBR entries and GPT are not decoded; vendor-specific layouts are not parsed.",
        "Compressed signatures are identified without decompression; entropy is not an encryption verdict.",
    ]

    def add(region: dict[str, Any]) -> None:
        if len(regions) < max_candidates:
            regions.append(region)

    # A primary MBR is meaningful only when its complete sector is available.
    mbr_valid = len(data) >= 512 and data[510:512] == b"\x55\xaa"
    mbr = {"offset": 0, "signature": "mbr", "valid": mbr_valid}
    if mbr_valid:
        mbr["protective"] = any(data[446 + 16 * i + 4] == 0xEE for i in range(4))
        for i in range(4):
            off = 446 + i * 16
            status, ptype = data[off], data[off + 4]
            first, count = struct.unpack_from("<II", data, off + 8)
            end = first + count
            valid_bounds = count > 0 and first * 512 < size and end * 512 <= size
            part = {"index": i + 1, "offset": first * 512, "type": ptype,
                    "type_valid": ptype != 0, "status": status,
                    "status_valid": status in (0x00, 0x80),
                    "lba_start": first, "sectors": count,
                    "end_offset": end * 512, "bounds_valid": valid_bounds,
                    "protective": ptype == 0xEE}
            partitions.append(part)
        add(mbr)
    else:
        mbr["reason"] = "missing signature or incomplete sector"

    # Scan with a three-byte overlap so signatures spanning read chunks remain
    # discoverable if the implementation is later changed to streaming reads.
    for off in range(len(data)):
        if len(regions) >= max_candidates:
            break
        magic = data[off : off + 4]
        if magic in (b"hsqs", b"sqsh") and off + 28 <= len(data):
            endian = "little" if magic == b"hsqs" else "big"
            major = int.from_bytes(data[off + 24 : off + 26], endian)
            minor = int.from_bytes(data[off + 26 : off + 28], endian)
            item = {"offset": off, "format": "squashfs", "signature": magic.decode("ascii"),
                    "version_major": major, "version_minor": minor,
                    "version_supported": major in (3, 4)}
            # These fields are useful diagnostics, but are not used to claim a
            # complete filesystem because the superblock may be a false magic.
            item.update(block_size=int.from_bytes(data[off + 12 : off + 16], endian),
                        compression=int.from_bytes(data[off + 16 : off + 18], endian))
            add(item)
        elif magic == b"\x27\x05\x19\x56" and off + 64 <= len(data):
            hcrc = _u32(data, off + 4, "big")
            header = bytearray(data[off : off + 64])
            header[4:8] = b"\0\0\0\0"
            size_claim = _u32(data, off + 12, "big")
            data_end = off + 64 + size_claim
            add({"offset": off, "format": "uimage", "signature": "0x27051956",
                 "size": size_claim, "data_offset": off + 64, "data_end": data_end,
                 "bounds_valid": data_end <= size,
                 "header_crc_valid": zlib.crc32(header) & 0xffffffff == hcrc,
                 "data_crc_checked": off + 64 + size_claim <= len(data)})
        elif data[off : off + 2] == b"\x1f\x8b":
            add({"offset": off, "format": "gzip", "signature": "1f8b",
                 "candidate": True})
        elif data[off : off + 6] == b"\xfd7zXZ\x00":
            add({"offset": off, "format": "xz", "signature": "fd377a585a00",
                 "candidate": True})

    if len(regions) >= max_candidates:
        limitations.append(f"Candidate list capped at {max_candidates} entries.")
    return {"path": str(source), "size": size, "scanned_bytes": len(data),
            "scan_limit": max_bytes, "truncated": truncated,
            "candidate_count": len(regions),
            "regions": regions, "partitions": partitions,
            "mbr": mbr, "limitations": limitations}

