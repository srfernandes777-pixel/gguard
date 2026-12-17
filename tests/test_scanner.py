import hashlib
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from gguard.models import ScanStatus
from gguard.scanner import scan_path
from gguard.signatures import SignatureFormatError, SignatureRecord, load_signatures


class ScannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)

    def test_hashes_files_recursively_and_matches_signature(self) -> None:
        content = b"sample content"
        nested_dir = self.root / "nested"
        nested_dir.mkdir()
        target = nested_dir / "sample.bin"
        target.write_bytes(content)
        expected_digest = hashlib.sha256(content).hexdigest()

        record = SignatureRecord(
            identifier="sample-test",
            name="Amostra de teste",
            description="Registro de teste",
            source="Fixture unitária",
            sha256=(expected_digest,),
            reviewed_at="2026-01-01",
            revision=1,
        )
        report = scan_path(target.parent.parent, {expected_digest: record})

        self.assertEqual(len(report.results), 1)
        result = report.results[0]
        self.assertEqual(result.status, ScanStatus.MATCH)
        self.assertEqual(result.sha256, expected_digest)
        self.assertEqual(result.signature_name, "Amostra de teste")
        self.assertEqual(result.signature, record)
        self.assertEqual(target.read_bytes(), content)

    def test_unmatched_files_are_unclassified(self) -> None:
        target = self.root / "document.txt"
        target.write_text("conteúdo", encoding="utf-8")

        report = scan_path(target, {})

        self.assertEqual(report.results[0].status, ScanStatus.UNCLASSIFIED)

    def test_result_callback_receives_each_completed_file(self) -> None:
        first = self.root / "a.txt"
        second = self.root / "b.txt"
        first.write_text("um", encoding="utf-8")
        second.write_text("dois", encoding="utf-8")
        reported = []

        report = scan_path(self.root, {}, on_result=reported.append)

        self.assertEqual(len(reported), 2)
        self.assertEqual(reported, report.results)

    def test_cancellation_between_files_preserves_only_completed_results(self) -> None:
        (self.root / "first.txt").write_text("um", encoding="utf-8")
        (self.root / "second.txt").write_text("dois", encoding="utf-8")
        cancel_event = threading.Event()
        reported = []

        def cancel_after_first_result(result) -> None:
            reported.append(result)
            cancel_event.set()

        report = scan_path(
            self.root,
            {},
            on_result=cancel_after_first_result,
            cancel_event=cancel_event,
        )

        self.assertTrue(report.cancelled)
        self.assertEqual(len(report.results), 1)
        self.assertEqual(reported, report.results)

    def test_cancellation_during_read_discards_partial_file_hash(self) -> None:
        target = self.root / "large.bin"
        target.write_bytes(b"conteudo")
        cancel_event = threading.Event()

        class CancelOnRead:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_value, traceback):
                return False

            def read(self, size: int) -> bytes:
                cancel_event.set()
                return b"parte"

        with patch("gguard.scanner.open_for_scan", return_value=CancelOnRead()):
            report = scan_path(target, {}, cancel_event=cancel_event)

        self.assertTrue(report.cancelled)
        self.assertEqual(report.results, [])

    def test_missing_path_is_reported(self) -> None:
        with self.assertRaises(FileNotFoundError):
            scan_path(self.root / "ausente", {})

    def test_cancellation_before_first_file_marks_report_cancelled(self) -> None:
        (self.root / "arquivo.txt").write_text("conteúdo", encoding="utf-8")
        cancel_event = threading.Event()
        cancel_event.set()

        report = scan_path(self.root, {}, cancel_event=cancel_event)

        self.assertTrue(report.cancelled)
        self.assertEqual(report.results, [])

    def test_directory_scan_error_is_recorded_as_result_not_exception(self) -> None:
        target = self.root / "pasta"
        target.mkdir()

        with patch("gguard.scanner.os.scandir", side_effect=PermissionError("negado")):
            report = scan_path(target, {})

        self.assertEqual(len(report.errors), 1)
        self.assertIn("negado", report.errors[0].error)
        self.assertEqual(report.errors[0].path, target)

    def test_file_read_error_is_reported_without_aborting_report(self) -> None:
        target = self.root / "inacessivel.txt"
        target.write_text("conteúdo", encoding="utf-8")

        with patch("gguard.scanner._hash_file", side_effect=PermissionError("negado")):
            report = scan_path(target, {})

        self.assertEqual(len(report.errors), 1)
        self.assertIn("negado", report.errors[0].error)

    def test_invalid_signature_json_is_rejected(self) -> None:
        signature_file = self.root / "signatures.json"
        signature_file.write_text('{"signatures": [}', encoding="utf-8")

        with self.assertRaises(SignatureFormatError):
            load_signatures(signature_file)

    def test_invalid_signature_digest_is_rejected(self) -> None:
        signature_file = self.root / "signatures.json"
        signature_file.write_text(
            json.dumps({"signatures": [{"sha256": "xyz", "name": "Teste"}]}),
            encoding="utf-8",
        )

        with self.assertRaises(SignatureFormatError):
            load_signatures(signature_file)

    def test_signature_file_is_loaded_and_digest_normalized(self) -> None:
        digest = hashlib.sha256(b"arquivo").hexdigest()
        signature_file = self.root / "signatures.json"
        signature_file.write_text(
            json.dumps(
                {"signatures": [{"sha256": digest.upper(), "name": "Teste"}]}
            ),
            encoding="utf-8",
        )

        record = load_signatures(signature_file)[digest]
        self.assertEqual(record.name, "Teste")
        self.assertTrue(record.legacy)

    def test_symbolic_links_are_skipped(self) -> None:
        target = self.root / "real.txt"
        target.write_text("conteúdo", encoding="utf-8")
        link = self.root / "link.txt"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("criação de link simbólico não permitida neste ambiente")

        report = scan_path(self.root, {})

        self.assertEqual(report.skipped_symlinks, 1)
        self.assertEqual(len(report.results), 1)
        self.assertEqual(report.results[0].path, target)


if __name__ == "__main__":
    unittest.main()
