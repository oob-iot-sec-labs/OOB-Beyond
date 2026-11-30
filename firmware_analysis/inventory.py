"""Bounded, read-only filesystem and ELF observations (never execute firmware)."""

from collections import Counter
import os
from pathlib import Path
import stat
import struct


_DETAIL_LIMIT = 200
_ARCH = {3: "x86", 8: "mips", 20: "powerpc", 21: "powerpc64", 40: "arm",
         62: "x86_64", 183: "aarch64", 243: "riscv"}
_OSABI = {0: "System V", 3: "Linux", 9: "FreeBSD"}


def _elf(header: bytes, size: int) -> dict | None:
    if not header.startswith(b"\x7fELF"):
        return None
    if len(header) < 16 or header[4] not in (1, 2) or header[5] not in (1, 2) or header[6] != 1:
        raise ValueError("invalid ELF identification")
    bits = 32 if header[4] == 1 else 64
    endian = "little" if header[5] == 1 else "big"
    fmt = ("<" if endian == "little" else ">") + ("HHIIIIIHHHHHH" if bits == 32 else "HHIQQQIHHHHHH")
    expected = 52 if bits == 32 else 64
    if len(header) < expected or size < expected:
        raise ValueError("truncated ELF header")
    fields = struct.unpack_from(fmt, header, 16)
    kind, machine, version = fields[:3]
    flags, ehsize = fields[6:8]
    if kind not in (1, 2, 3, 4) or version != 1 or ehsize != expected:
        raise ValueError("invalid ELF type, version or header size")
    # A header observation is not proof that all sections or executable code are valid.
    abi = "unknown"
    observations = []
    if machine == 8:
        mips_abi = (flags >> 12) & 0xF
        abi2 = bool(flags & 0x20)
        if mips_abi == 1 and bits == 32 and not abi2:
            abi = "o32"
        elif mips_abi == 2 and bits == 64 and not abi2:
            abi = "o64"
        elif mips_abi == 3 and bits == 32 and not abi2:
            abi = "eabi32"
        elif mips_abi == 4 and bits == 64 and not abi2:
            abi = "eabi64"
        elif mips_abi == 0 and abi2 and bits == 32:
            abi = "n32"
        elif mips_abi == 0 and abi2 and bits == 64:
            abi = "n64"
        else:
            observations.append("MIPS ABI flags absent, unsupported or inconsistent")
    elif machine == 40:
        eabi = flags >> 24
        abi = f"EABI{eabi}" if 1 <= eabi <= 5 else "unknown"
        observations.append(f"ARM EABI version field: {eabi}")
        soft, hard = bool(flags & 0x200), bool(flags & 0x400)
        observations.append("float flags: " + ("conflicting" if soft and hard else "hard" if hard else "soft" if soft else "unspecified"))
    return {"architecture": _ARCH.get(machine, f"machine-{machine}"), "machine": machine,
            "bits": bits, "endian": endian, "abi": abi,
            "osabi": _OSABI.get(header[7], f"osabi-{header[7]}"), "abi_version": header[8],
            "elf_type": kind, "flags": f"0x{flags:08x}", "observations": observations}


def inventory_tree(root: Path, max_files: int = 20000, max_entries: int = 200000) -> dict:
    """Inventory one tree, counting hard links by directory entry, not following links.

    Open directories and files relative to held directory descriptors with NOFOLLOW;
    NONBLOCK and fstat protect against replacement with FIFOs or special files.
    Counts describe only visited entries; explicit limits and errors flag incompleteness.
    """
    for value in (max_files, max_entries):
        if type(value) is not int or value < 1:
            raise ValueError("inventory limits must be positive integers")
    result = {"root": str(root), "entries": 0, "directories": 0, "regular_files": 0,
              "symlinks": 0, "special_files": 0, "bytes": 0, "files_inspected": 0,
              "elf_files": 0, "malformed_elf_files": 0, "architectures": {},
              "bits": {}, "endianness": {}, "abis": {}, "elf_details": [],
              "errors": [], "error_count": 0, "truncated": False,
              "truncation_reasons": [], "limits": {"files": max_files, "entries": max_entries,
                                                      "details": _DETAIL_LIMIT, "depth": 64},
              "limitations": ["ELF headers only; no section, loader or runtime compatibility validation.",
                              "Counts include hard links separately; filesystem may change during inspection."]}
    counters = {key: Counter() for key in ("architectures", "bits", "endianness", "abis")}

    def truncated(reason):
        result["truncated"] = True
        if reason not in result["truncation_reasons"]:
            result["truncation_reasons"].append(reason)

    def error(path, exc):
        result["error_count"] += 1
        if len(result["errors"]) < _DETAIL_LIMIT:
            result["errors"].append({"path": path, "error": str(exc)[:500]})

    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

    def visit(fd, relative, depth):
        try:
            with os.scandir(fd) as entries:
                for entry in entries:
                    if result["entries"] >= max_entries:
                        truncated("entry_limit")
                        return
                    result["entries"] += 1
                    path = f"{relative}/{entry.name}" if relative else entry.name
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if stat.S_ISLNK(info.st_mode):
                            result["symlinks"] += 1
                        elif stat.S_ISDIR(info.st_mode):
                            result["directories"] += 1
                            if depth >= 64:
                                truncated("depth_limit")
                                continue
                            child = os.open(entry.name, directory_flags, dir_fd=fd)
                            try:
                                visit(child, path, depth + 1)
                            finally:
                                os.close(child)
                        elif stat.S_ISREG(info.st_mode):
                            result["regular_files"] += 1
                            result["bytes"] += info.st_size
                            if result["files_inspected"] >= max_files:
                                truncated("file_limit")
                                continue
                            handle = os.open(entry.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
                            try:
                                actual = os.fstat(handle)
                                if not stat.S_ISREG(actual.st_mode) or (actual.st_dev, actual.st_ino) != (info.st_dev, info.st_ino):
                                    raise OSError("file changed during inspection")
                                result["files_inspected"] += 1
                                header = os.read(handle, 64)
                                try:
                                    elf = _elf(header, actual.st_size)
                                except ValueError as exc:
                                    result["malformed_elf_files"] += 1
                                    error(path, exc)
                                    continue
                            finally:
                                os.close(handle)
                            if elf:
                                result["elf_files"] += 1
                                for key, field in (("architectures", "architecture"), ("bits", "bits"), ("endianness", "endian"), ("abis", "abi")):
                                    counters[key][str(elf[field])] += 1
                                if len(result["elf_details"]) < _DETAIL_LIMIT:
                                    result["elf_details"].append({"path": path, **elf})
                                else:
                                    truncated("elf_detail_limit")
                        else:
                            result["special_files"] += 1
                    except OSError as exc:
                        error(path, exc)
        except OSError as exc:
            error(relative or ".", exc)

    # Reject symlink ancestors as well as the final root component.
    fd = None
    try:
        absolute = Path(os.path.abspath(root))
        fd = os.open(absolute.anchor, directory_flags)
        for component in absolute.parts[1:]:
            child = os.open(component, directory_flags, dir_fd=fd)
            os.close(fd)
            fd = child
        visit(fd, "", 0)
    except OSError as exc:
        error(".", exc)
    finally:
        if fd is not None:
            os.close(fd)
    for key, values in counters.items():
        result[key] = dict(sorted(values.items()))
    result["complete"] = not result["truncated"] and not result["error_count"]
    return result
