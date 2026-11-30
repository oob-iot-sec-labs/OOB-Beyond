"""Low-level input observations, independent of runtime support policy.

The ELF observation deliberately retains the former emulation probe's lenient
header semantics. Use identify_binary for directly analyzable file validation.
"""

from pathlib import Path


def inspect_input(path):
    path = Path(path)
    with path.open("rb") as stream:
        header = stream.read(64)
    result = {"format": "opaque", "size": path.stat().st_size}
    if header[:4] == b"\x7fELF" and len(header) >= 20 and header[4] in (1, 2) and header[5] in (1, 2):
        endian = "little" if header[5] == 1 else "big"
        machine = int.from_bytes(header[18:20], endian)
        result.update(format="elf", bits=32 if header[4] == 1 else 64, endianness=endian,
                      architecture={8: "mips", 40: "arm", 183: "aarch64", 3: "x86", 62: "x86_64"}.get(machine, "unknown"))
    return result
