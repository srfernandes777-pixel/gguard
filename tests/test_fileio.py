import os
import sys
import tempfile
import unittest
from pathlib import Path

from gguard.fileio import open_for_scan
from gguard.ransomware import canary_intact, sample_entropy
from gguard.scanner import _hash_file


class OpenForScanTests(unittest.TestCase):
    """O GGUARD lendo um arquivo não pode impedir outro programa de mexer nele."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.file = self.root / "download.crdownload"
        self.file.write_bytes(b"MZ" + os.urandom(64 * 1024))

    def test_other_programs_can_rename_while_gguard_reads(self) -> None:
        with open_for_scan(self.file) as stream:
            head = stream.read(2)
            # Como o navegador ao terminar o download (no Windows era "arquivo em uso").
            renamed = self.file.with_name("instalador.exe")
            os.replace(self.file, renamed)
            rest = stream.read()  # a leitura continua normalmente
        self.assertEqual(head, b"MZ")
        self.assertEqual(len(rest), 64 * 1024)
        self.assertTrue(renamed.exists())

    def test_other_programs_can_delete_while_gguard_reads(self) -> None:
        with open_for_scan(self.file) as stream:
            stream.read(10)
            self.file.unlink()
        self.assertFalse(self.file.exists())

    def test_missing_file_raises_like_open(self) -> None:
        with self.assertRaises(FileNotFoundError):
            open_for_scan(self.root / "nao-existe.bin")

    def test_scanner_and_ransomware_readers_use_it(self) -> None:
        self.assertEqual(len(_hash_file(self.file) or ""), 64)
        self.assertIsNotNone(sample_entropy(self.file))
        self.assertFalse(canary_intact(self.file))

    @unittest.skipUnless(sys.platform == "win32", "só o Windows trava arquivos abertos")
    def test_plain_open_would_have_blocked_on_windows(self) -> None:
        # Mostra o problema que open_for_scan resolve (para documentar).
        with open(self.file, "rb"), self.assertRaises(PermissionError):
            os.replace(self.file, self.file.with_name("x.exe"))


if __name__ == "__main__":
    unittest.main()
