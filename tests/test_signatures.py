import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from gguard.signatures import SignatureFormatError, load_signatures


def valid_record(**overrides):
    record = {
        "id": "test-family",
        "name": "Detecção de teste",
        "description": "Registro sintético para teste; não é uma amostra.",
        "source": "Fixture de teste",
        "sha256": [hashlib.sha256(b"test").hexdigest()],
        "reviewed_at": "2026-11-30",
        "revision": 1,
        "source_url": "https://example.org/signatures/test",
    }
    record.update(overrides)
    return record


class SignatureDatabaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.path = Path(self.temp_dir.name) / "signatures.json"

    def write_json(self, data) -> None:
        self.path.write_text(json.dumps(data), encoding="utf-8")

    def test_versioned_record_accepts_metadata_and_multiple_hashes(self) -> None:
        second_digest = hashlib.sha256(b"test variant").hexdigest()
        self.write_json(
            {
                "schema_version": 1,
                "signatures": [
                    valid_record(sha256=[hashlib.sha256(b"test").hexdigest(), second_digest])
                ],
            }
        )

        signatures = load_signatures(self.path)

        self.assertEqual(len(signatures), 2)
        self.assertEqual(signatures[second_digest].identifier, "test-family")
        self.assertEqual(signatures[second_digest].source, "Fixture de teste")
        self.assertEqual(signatures[second_digest].revision, 1)

    def test_legacy_format_remains_supported_with_missing_provenance_marked(self) -> None:
        digest = hashlib.sha256(b"legacy test").hexdigest()
        self.write_json({"signatures": [{"sha256": digest, "name": "Legado de teste"}]})

        record = load_signatures(self.path)[digest]

        self.assertTrue(record.legacy)
        self.assertIsNone(record.reviewed_at)
        self.assertIn("Não informada", record.source)

    def test_duplicate_digest_across_records_is_rejected_as_conflict(self) -> None:
        digest = hashlib.sha256(b"same").hexdigest()
        self.write_json(
            {
                "schema_version": 1,
                "signatures": [
                    valid_record(sha256=[digest]),
                    valid_record(id="another-record", sha256=[digest]),
                ],
            }
        )

        with self.assertRaisesRegex(SignatureFormatError, "conflito"):
            load_signatures(self.path)

    def test_duplicate_digest_inside_record_is_rejected(self) -> None:
        digest = hashlib.sha256(b"same").hexdigest()
        self.write_json(
            {"schema_version": 1, "signatures": [valid_record(sha256=[digest, digest])]}
        )

        with self.assertRaisesRegex(SignatureFormatError, "duplicado"):
            load_signatures(self.path)

    def test_duplicate_identifier_is_rejected(self) -> None:
        digest_one = hashlib.sha256(b"first").hexdigest()
        digest_two = hashlib.sha256(b"second").hexdigest()
        self.write_json(
            {
                "schema_version": 1,
                "signatures": [
                    valid_record(sha256=[digest_one]),
                    valid_record(sha256=[digest_two]),
                ],
            }
        )

        with self.assertRaisesRegex(SignatureFormatError, "id duplicado"):
            load_signatures(self.path)

    def test_invalid_digest_is_rejected(self) -> None:
        self.write_json(
            {"schema_version": 1, "signatures": [valid_record(sha256=["not-a-hash"])]}
        )

        with self.assertRaisesRegex(SignatureFormatError, "SHA-256 inválido"):
            load_signatures(self.path)

    def test_missing_metadata_and_unknown_fields_are_rejected(self) -> None:
        incomplete = valid_record()
        del incomplete["source"]
        incomplete["extra"] = "não permitido"
        self.write_json({"schema_version": 1, "signatures": [incomplete]})

        with self.assertRaisesRegex(SignatureFormatError, "campos obrigatórios ausentes"):
            load_signatures(self.path)

    def test_invalid_date_revision_and_url_are_rejected(self) -> None:
        invalid_records = (
            valid_record(reviewed_at="30/11/2026"),
            valid_record(revision=True),
            valid_record(source_url="http://example.org/signature"),
            valid_record(source_url="https://user:password@example.org/signature"),
            valid_record(source_url="https://example.org:invalid/signature"),
            valid_record(source_url="https://example.org/signature\n"),
            valid_record(source_url="https://[invalid/signature"),
        )
        for record in invalid_records:
            with self.subTest(record=record):
                self.write_json({"schema_version": 1, "signatures": [record]})
                with self.assertRaises(SignatureFormatError):
                    load_signatures(self.path)

    def test_empty_versioned_database_is_valid(self) -> None:
        self.write_json({"schema_version": 1, "signatures": []})

        self.assertEqual(load_signatures(self.path), {})

    def test_zero_byte_database_is_rejected_with_json_error(self) -> None:
        self.path.write_text("", encoding="utf-8")

        with self.assertRaisesRegex(SignatureFormatError, "JSON inválido"):
            load_signatures(self.path)

    def test_duplicate_json_keys_are_rejected(self) -> None:
        self.path.write_text(
            '{"schema_version": 1, "schema_version": 1, "signatures": []}',
            encoding="utf-8",
        )

        with self.assertRaisesRegex(SignatureFormatError, "chave JSON duplicada"):
            load_signatures(self.path)


if __name__ == "__main__":
    unittest.main()
