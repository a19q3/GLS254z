"""Fingerprint ELF artifacts and count static Zbc instructions in .text."""
import csv
import hashlib
from pathlib import Path
import struct
import sys


def opcodes(elf):
    if elf[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", elf, 18)[0] != 243:
        raise ValueError("expected a little-endian RV64 ELF")
    table = struct.unpack_from("<Q", elf, 40)[0]
    entry_size, count, names_index = struct.unpack_from("<HHH", elf, 58)
    names_offset, names_size = struct.unpack_from("<QQ", elf, table + names_index * entry_size + 24)
    names = elf[names_offset:names_offset + names_size]
    for index in range(count):
        start = table + index * entry_size
        name = struct.unpack_from("<I", elf, start)[0]
        if names[name:name + 6] != b".text\0":
            continue
        offset, size = struct.unpack_from("<QQ", elf, start + 24)
        pc = offset
        while pc < offset + size:
            half = struct.unpack_from("<H", elf, pc)[0]
            if half & 3 != 3:
                pc += 2
            elif half & 31 != 31:
                yield struct.unpack_from("<I", elf, pc)[0]
                pc += 4
            else:
                raise ValueError(f"unexpected instruction length at ELF offset {pc:#x}")
        return
    raise ValueError("ELF has no .text section")


def main():
    directory = Path(sys.argv[1])
    with Path(sys.argv[2]).open("w", newline="") as out:
        rows = csv.writer(out, delimiter="\t", lineterminator="\n")
        rows.writerow(("artifact", "bytes", "sha256", "clmul", "clmulh", "clmulr"))
        for path in sorted(directory.iterdir()):
            data = path.read_bytes()
            counts = [0, 0, 0]
            for instruction in opcodes(data):
                operation = instruction & 0xFE00707F
                if operation in (0x0A001033, 0x0A003033, 0x0A002033):
                    counts[(0x0A001033, 0x0A003033, 0x0A002033).index(operation)] += 1
            expected = path.name.startswith("gls254-zbc")
            if expected != (counts[0] > 0 and counts[1] > 0):
                raise ValueError(f"unexpected clmul/clmulh counts in {path.name}: {counts}")
            rows.writerow((path.name, len(data), hashlib.sha256(data).hexdigest(), *counts))


if __name__ == "__main__":
    main()
