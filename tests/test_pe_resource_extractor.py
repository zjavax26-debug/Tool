import struct
import unittest

from extract_neoragex_dll_dat import PEFormatError, extract_dat_from_bytes


def make_test_pe(blob: bytes) -> bytes:
    """Build a minimal PE32 with one resource at 520/0/1033."""
    pe_offset = 0x80
    optional_size = 224
    section_raw = 0x200
    resource_rva = 0x2000
    data_relative = 0x100
    resource = bytearray(0x200)

    def directory(relative: int, named: int = 0, ids: int = 0):
        struct.pack_into("<IIHHHH", resource, relative, 0, 0, 0, 0, named, ids)

    def entry(relative: int, name: int, child: int):
        struct.pack_into("<II", resource, relative, name, child)

    directory(0, 0, 1)
    entry(16, 520, 0x80000020)
    directory(0x20, 0, 1)
    entry(0x30, 0, 0x80000040)
    directory(0x40, 0, 1)
    entry(0x50, 1033, 0x60)
    struct.pack_into(
        "<IIII", resource, 0x60, resource_rva + data_relative, len(blob), 0, 0
    )
    resource[data_relative:data_relative + len(blob)] = blob

    dos = bytearray(pe_offset)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, pe_offset)
    signature = b"PE\0\0"
    coff = struct.pack(
        "<HHIIIHH", 0x14C, 1, 0, 0, 0, optional_size, 0x210E
    )
    optional = bytearray(optional_size)
    struct.pack_into("<H", optional, 0, 0x10B)
    struct.pack_into(
        "<II", optional, 96 + 2 * 8, resource_rva, len(resource)
    )
    section = bytearray(40)
    section[:8] = b".rsrc\0\0\0"
    struct.pack_into(
        "<IIII", section, 8, len(resource), resource_rva,
        len(resource), section_raw
    )
    header = bytes(dos) + signature + coff + bytes(optional) + bytes(section)
    header += b"\0" * (section_raw - len(header))
    return header + bytes(resource)


class ResourceExtractorTests(unittest.TestCase):
    def test_extracts_dat_resource_without_running_pe(self):
        dat = (
            b'clrmamepro ( name "test" )\n'
            b'game ( name mslug description "Metal Slug"\n'
            b' rom ( name 201-c1.rom size 4 crc 12345678 )\n'
            b')\n'
        )
        result, path, codepage = extract_dat_from_bytes(make_test_pe(dat))
        self.assertEqual(dat, result)
        self.assertEqual(("520", "0", "1033"), path)
        self.assertEqual(0, codepage)

    def test_rejects_non_pe_file(self):
        with self.assertRaises(PEFormatError):
            extract_dat_from_bytes(b"not a PE file")

    def test_rejects_pe_without_dat_resource(self):
        with self.assertRaises(PEFormatError):
            extract_dat_from_bytes(make_test_pe(b"not a DAT resource"))


if __name__ == "__main__":
    unittest.main()
