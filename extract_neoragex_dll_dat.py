#!/usr/bin/env python3
"""Extract a ClrMAMEPro DAT resource from a Windows PE file without loading it."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import struct
import sys

MAX_RESOURCE_SIZE = 32 * 1024 * 1024


class PEFormatError(ValueError):
    """Raised when a PE file or its resource tree is malformed."""


def u16(data: bytes, off: int) -> int:
    if off < 0 or off + 2 > len(data):
        raise PEFormatError("Unexpected end of file while reading PE structure")
    return struct.unpack_from("<H", data, off)[0]


def u32(data: bytes, off: int) -> int:
    if off < 0 or off + 4 > len(data):
        raise PEFormatError("Unexpected end of file while reading PE structure")
    return struct.unpack_from("<I", data, off)[0]


def pe_sections(data: bytes):
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PEFormatError("Input is not a DOS/PE executable")
    pe = u32(data, 0x3C)
    if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\0\0":
        raise PEFormatError("Missing PE signature")

    section_count = u16(data, pe + 6)
    optional_size = u16(data, pe + 20)
    optional = pe + 24
    magic = u16(data, optional)
    if magic == 0x10B:      # PE32
        data_directories = optional + 96
    elif magic == 0x20B:    # PE32+
        data_directories = optional + 112
    else:
        raise PEFormatError(f"Unsupported PE optional-header magic: 0x{magic:04x}")

    if data_directories + 3 * 8 > optional + optional_size:
        raise PEFormatError("PE optional header lacks a resource directory entry")

    resource_rva, resource_size = struct.unpack_from(
        "<II", data, data_directories + 2 * 8
    )
    section_table = optional + optional_size
    sections = []
    for index in range(section_count):
        pos = section_table + index * 40
        if pos + 40 > len(data):
            raise PEFormatError("Truncated PE section table")
        name = data[pos:pos + 8].split(b"\0", 1)[0].decode("ascii", "replace")
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from(
            "<IIII", data, pos + 8
        )
        sections.append((name, virtual_address, virtual_size, raw_size, raw_offset))

    if resource_rva == 0 or resource_size == 0:
        raise PEFormatError("PE has no resource directory")
    return resource_rva, resource_size, sections


def rva_to_offset(data: bytes, sections, rva: int, size: int = 1) -> int:
    for name, virtual_address, virtual_size, raw_size, raw_offset in sections:
        span = max(virtual_size, raw_size)
        if virtual_address <= rva < virtual_address + span:
            delta = rva - virtual_address
            if delta + size > raw_size or raw_offset + delta + size > len(data):
                raise PEFormatError(f"RVA 0x{rva:x} points outside raw section {name}")
            return raw_offset + delta
    raise PEFormatError(f"RVA 0x{rva:x} is not backed by a PE section")


def resource_entries(data: bytes, resource_rva: int, resource_size: int, sections):
    def relative_offset(relative: int, required: int) -> int:
        if relative < 0 or relative + required > resource_size:
            raise PEFormatError("Resource entry is outside the resource tree")
        return rva_to_offset(data, sections, resource_rva + relative, required)

    found = []
    active_directories = set()

    def walk(relative: int, names: tuple[str, ...], depth: int):
        if depth > 16:
            raise PEFormatError("Resource directory nesting is too deep")
        if relative in active_directories:
            raise PEFormatError("Resource directory contains a cyclic reference")

        active_directories.add(relative)
        position = relative_offset(relative, 16)
        named_count = u16(data, position + 12)
        id_count = u16(data, position + 14)
        count = named_count + id_count
        if count > 8192:
            raise PEFormatError("Unreasonable number of resource directory entries")
        relative_offset(relative, 16 + count * 8)

        for index in range(count):
            name_raw, child_raw = struct.unpack_from(
                "<II", data, position + 16 + index * 8
            )
            if name_raw & 0x80000000:
                name_relative = name_raw & 0x7FFFFFFF
                name_position = relative_offset(name_relative, 2)
                name_length = u16(data, name_position)
                name_position = relative_offset(name_relative, 2 + name_length * 2)
                item_name = data[
                    name_position + 2:name_position + 2 + name_length * 2
                ].decode("utf-16le", "replace")
            else:
                item_name = str(name_raw & 0xFFFF)

            item_path = names + (item_name,)
            child_relative = child_raw & 0x7FFFFFFF
            if child_raw & 0x80000000:
                walk(child_relative, item_path, depth + 1)
                continue

            entry_position = relative_offset(child_relative, 16)
            data_rva, data_size, codepage, reserved = struct.unpack_from(
                "<IIII", data, entry_position
            )
            if data_size > MAX_RESOURCE_SIZE:
                continue
            file_position = rva_to_offset(data, sections, data_rva, data_size)
            blob = data[file_position:file_position + data_size]
            found.append((item_path, blob, codepage))

        active_directories.remove(relative)

    walk(0, (), 0)
    return found


def extract_dat_from_bytes(data: bytes) -> tuple[bytes, tuple[str, ...], int]:
    resource_rva, resource_size, sections = pe_sections(data)
    candidates = []
    for path, blob, codepage in resource_entries(
        data, resource_rva, resource_size, sections
    ):
        prefix = blob.lstrip(b"\xef\xbb\xbf\x00\r\n\t ").lower()
        if prefix.startswith(b"clrmamepro") and b"game (" in prefix[:4096]:
            candidates.append((blob, path, codepage))

    if len(candidates) != 1:
        raise PEFormatError(
            "Expected exactly one embedded ClrMAMEPro DAT resource; "
            f"found {len(candidates)}"
        )
    blob, path, codepage = candidates[0]
    return blob, path, codepage


def extract_dat(pe_path: Path) -> tuple[bytes, tuple[str, ...], int]:
    return extract_dat_from_bytes(pe_path.read_bytes())


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "pe_file", type=Path,
        help="NeoRAGEx DLL/EXE containing the DAT resource",
    )
    parser.add_argument(
        "-o", "--output", type=Path, required=True,
        help="Output DAT path",
    )
    args = parser.parse_args(argv)

    try:
        blob, resource_path, codepage = extract_dat(args.pe_file)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(blob)
        digest = hashlib.sha256(blob).hexdigest()
        print(f"Extracted read-only DAT resource {'/'.join(resource_path)}")
        print(
            f"Bytes: {len(blob)} | Code page: {codepage} | SHA-256: {digest}"
        )
        print(f"Output: {args.output}")
        return 0
    except (OSError, PEFormatError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
