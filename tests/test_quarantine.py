import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from gguard.cli import main
from gguard.models import ScanStatus
from gguard.quarantine import (
    Quarantine,
    QuarantineError,
    TrustedHashes,
    free_name,
)
from gguard.scanner import classify_file, scan_path


class QuarantineTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.quarantine = Quarantine(self.root / "q")
        self.data = os.urandom(70_000) + b"MZ fim"
        self.file = self.root / "pasta" / "boleto.pdf.exe"
        self.file.parent.mkdir()
        self.file.write_bytes(self.data)

    def test_isolate_moves_and_scrambles(self) -> None:
        entry = self.quarantine.isolate(self.file, "Extensão dupla")
        self.assertFalse(self.file.exists())
        blob = self.quarantine.folder / f"{entry.identifier}.gquar"
        stored = blob.read_bytes()
        self.assertEqual(len(stored), len(self.data))
        self.assertNotEqual(stored, self.data)
        self.assertNotIn(b"MZ fim", stored)
        self.assertEqual(entry.sha256, hashlib.sha256(self.data).hexdigest())
        self.assertEqual([e.identifier for e in self.quarantine.entries()], [entry.identifier])

    def test_restore_returns_identical_file(self) -> None:
        entry = self.quarantine.isolate(self.file, "x")
        restored = self.quarantine.restore(entry.identifier[:6])
        self.assertEqual(restored, self.file.resolve())
        self.assertEqual(restored.read_bytes(), self.data)
        self.assertEqual(self.quarantine.entries(), [])

    def test_restore_never_overwrites(self) -> None:
        entry = self.quarantine.isolate(self.file, "x")
        self.file.write_bytes(b"outro")
        with self.assertRaises(FileExistsError):
            self.quarantine.restore(entry.identifier)
        target = free_name(self.file)
        self.assertEqual(target.name, "boleto.pdf (restaurado).exe")
        self.quarantine.restore(entry.identifier, target)
        self.assertEqual(target.read_bytes(), self.data)
        self.assertEqual(self.file.read_bytes(), b"outro")

    def test_corrupted_blob_is_not_restored(self) -> None:
        entry = self.quarantine.isolate(self.file, "x")
        blob = self.quarantine.folder / f"{entry.identifier}.gquar"
        blob.write_bytes(b"estragado" + blob.read_bytes()[9:])
        with self.assertRaises(QuarantineError):
            self.quarantine.restore(entry.identifier)
        self.assertFalse(self.file.exists())
        self.assertEqual(len(self.quarantine.entries()), 1)

    def test_original_stays_when_it_cannot_be_deleted(self) -> None:
        with patch.object(Path, "unlink", side_effect=PermissionError("em uso")):
            with self.assertRaises(QuarantineError):
                self.quarantine.isolate(self.file, "x")
        self.assertTrue(self.file.exists())

    def test_delete_removes_entry(self) -> None:
        entry = self.quarantine.isolate(self.file, "x")
        self.quarantine.delete(entry.identifier)
        self.assertEqual(list(self.quarantine.folder.iterdir()), [])

    def test_directories_and_missing_files_are_refused(self) -> None:
        with self.assertRaises(QuarantineError):
            self.quarantine.isolate(self.root, "x")
        with self.assertRaises(QuarantineError):
            self.quarantine.isolate(self.root / "nao-existe", "x")

    def test_unknown_identifier(self) -> None:
        with self.assertRaises(QuarantineError):
            self.quarantine.restore("zzzz")


class TrustedTests(unittest.TestCase):
    def test_trusted_file_never_alerts(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            trusted = TrustedHashes(root / "confiaveis.json")
            target = root / "ferramenta.pdf.exe"
            target.write_bytes(b"meu programa")
            digest = hashlib.sha256(b"meu programa").hexdigest()
            self.assertEqual(
                classify_file(target, digest, None, trusted=trusted).status,
                ScanStatus.SUSPICIOUS,
            )
            trusted.add(digest)
            self.assertTrue(trusted.contains(digest.upper()))
            self.assertEqual(
                classify_file(target, digest, None, trusted=trusted).status,
                ScanStatus.UNCLASSIFIED,
            )
            trusted.remove(digest)
            self.assertFalse(trusted.contains(digest))

    def test_empty_file_hash_is_never_trusted(self) -> None:
        from gguard.quarantine import EMPTY_SHA256

        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "confiaveis.json"
            trusted = TrustedHashes(path)
            trusted.add(EMPTY_SHA256)
            self.assertFalse(trusted.contains(EMPTY_SHA256))
            # Listas antigas que já tinham o hash vazio também são corrigidas.
            path.write_text(json.dumps({"sha256": [EMPTY_SHA256]}), encoding="utf-8")
            self.assertFalse(TrustedHashes(path).contains(EMPTY_SHA256))

    def test_corrupted_trusted_file_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "confiaveis.json"
            path.write_text("{quebrado", encoding="utf-8")
            self.assertEqual(TrustedHashes(path).all(), frozenset())


class QuarantineCliTests(unittest.TestCase):
    def test_cli_isolate_list_restore(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            target = root / "x.vbs"
            target.write_bytes(b"conteudo")
            with patch.dict(os.environ, {"GGUARD_DATA_DIR": str(root / "dados")}):
                with patch("builtins.print"):
                    self.assertEqual(main(["quarantine", "add", str(target), "--yes"]), 0)
                    self.assertFalse(target.exists())
                    identifier = Quarantine().entries()[0].identifier[:8]
                    self.assertEqual(main(["quarantine", "list"]), 0)
                    with patch("builtins.input", return_value="n"):
                        self.assertEqual(main(["quarantine", "restore", identifier]), 1)
                    self.assertFalse(target.exists())
                    self.assertEqual(
                        main(["quarantine", "restore", identifier, "--yes", "--trust"]), 0
                    )
                self.assertEqual(target.read_bytes(), b"conteudo")
                self.assertEqual(scan_path(target, {}).results[0].status, ScanStatus.UNCLASSIFIED)


if __name__ == "__main__":
    unittest.main()
