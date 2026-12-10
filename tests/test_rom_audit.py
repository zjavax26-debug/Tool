import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

from rom_audit import audit, parse_clrmamepro, read_zip


class RomAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.dat_path = self.root / "test.dat"
        self.zip_path = self.root / "test.zip"
        payload = b"sample rom bytes"
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        self.dat_path.write_text(
            'clrmamepro ( name "Test" version "1" )\n'
            'game ( name mslug description "Metal Slug"\n'
            f' rom ( name 201-c1.rom size {len(payload)} crc {crc:08x} )\n'
            ')\n',
            encoding="utf-8",
        )
        with zipfile.ZipFile(self.zip_path, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("201-c1.bin", payload)

    def tearDown(self):
        self.temp.cleanup()

    def test_unique_extension_alias_matches_when_size_and_crc_match(self):
        game = parse_clrmamepro(self.dat_path)["mslug"]
        report = audit(game, read_zip(self.zip_path))
        self.assertEqual(1, len(report["matched"]))
        self.assertEqual("201-c1.bin", report["matched"][0]["actual"])
        self.assertTrue(report["matched"][0]["extension_alias"])
        self.assertFalse(report["missing"])
        self.assertFalse(report["wrong_crc"])

    def test_wrong_crc_is_not_accepted_by_extension_alias(self):
        with zipfile.ZipFile(self.zip_path, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("201-c1.bin", b"wrong rom bytes!")
        game = parse_clrmamepro(self.dat_path)["mslug"]
        report = audit(game, read_zip(self.zip_path))
        self.assertEqual(0, len(report["matched"]))
        self.assertEqual(1, len(report["wrong_crc"]))

    def test_ambiguous_stem_is_reported_as_missing(self):
        with zipfile.ZipFile(self.zip_path, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("201-c1.bin", b"sample rom bytes")
            archive.writestr("201-c1.dat", b"sample rom bytes")
        game = parse_clrmamepro(self.dat_path)["mslug"]
        report = audit(game, read_zip(self.zip_path))
        self.assertEqual(1, len(report["missing"]))
        self.assertEqual(0, len(report["matched"]))


if __name__ == "__main__":
    unittest.main()
