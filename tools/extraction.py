"""Compatibility imports for shared firmware filesystem extraction."""

from firmware_analysis.extraction import (
    extract_firmware,
    rootfs_candidates,
    squashfs_offsets,
)

__all__ = ["extract_firmware", "rootfs_candidates", "squashfs_offsets"]
