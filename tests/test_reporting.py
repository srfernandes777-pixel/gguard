import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from gguard.models import FileScanResult, ScanReport, ScanStatus
from gguard.reporting import (
    ReportFormatError,
    load_report_json,
    report_to_dict,
    save_report_json,
)
from gguard.signatures import SignatureRecord


class ReportSerializationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)

    def test_report_contains_timestamp_target_counts_and_signature_provenance(self) -> None:
        record = SignatureRecord(
            identifier="sample-family",
            name="Detecção de exemplo",
            description="Descrição de teste",
            source="Fonte de teste",
            sha256=("a" * 64,),
            reviewed_at="2026-11-30",
            revision=2,
            source_url="https://example.org/report",
        )
        report = ScanReport(
            results=[
                FileScanResult(
                    self.root / "amostra.txt",
                    ScanStatus.MATCH,
                    sha256="a" * 64,
                    signature_name=record.name,
                    signature=record,
                ),
                FileScanResult(
                    self.root / "nota.txt",
                    ScanStatus.UNCLASSIFIED,
                    sha256="b" * 64,
                ),
                FileScanResult(
                    self.root / "erro.txt",
                    ScanStatus.ERROR,
                    error="acesso negado",
                ),
            ],
            skipped_symlinks=1,
            target=self.root,
        )
        generated_at = datetime(2026, 12, 13, 12, 30, tzinfo=timezone.utc)

        payload = report_to_dict(report, generated_at=generated_at)

        self.assertEqual(payload["schema_version"], 1)
        self.assertEqual(payload["generated_at"], "2026-12-13T12:30:00+00:00")
        self.assertEqual(payload["target"], str(self.root))
        self.assertEqual(payload["status"], "complete")
        self.assertFalse(payload["partial"])
        self.assertEqual(
            payload["summary"],
            {
                "analyzed": 3,
                "matches": 1,
                "clean": 0,
                "unclassified": 1,
                "suspicious": 0,
                "errors": 1,
                "skipped_symlinks": 1,
            },
        )
        self.assertIn("não significa seguro", payload["warnings"][0])
        self.assertEqual(payload["results"][0]["signature"]["id"], "sample-family")
        self.assertEqual(payload["results"][0]["signature"]["source"], "Fonte de teste")
        self.assertEqual(payload["results"][0]["signature"]["source_url"], "https://example.org/report")
        self.assertEqual(payload["results"][1]["sha256"], "b" * 64)
        self.assertEqual(payload["results"][2]["error"], "acesso negado")
        self.assertEqual(payload["engine"], "sha256")
        self.assertNotIn("conteúdo", json.dumps(payload, ensure_ascii=False))

    def test_clamav_report_exposes_engine_and_freshness_limits(self) -> None:
        report = ScanReport(
            results=[
                FileScanResult(
                    self.root / "arquivo.txt",
                    ScanStatus.CLEAN,
                )
            ],
            target=self.root,
            engine="clamav",
            engine_executable="C:/ClamAV/clamscan.exe",
            engine_exit_code=0,
        )

        payload = report_to_dict(report)

        self.assertEqual(payload["engine"], "clamav")
        self.assertEqual(payload["engine_executable"], "C:/ClamAV/clamscan.exe")
        self.assertEqual(payload["engine_exit_code"], 0)
        self.assertEqual(payload["summary"]["clean"], 1)
        self.assertTrue(any("atualidade" in warning for warning in payload["warnings"]))
        self.assertTrue(any("não prova" in warning for warning in payload["warnings"]))

    def test_interrupted_report_is_marked_partial(self) -> None:
        report = ScanReport(
            results=[
                FileScanResult(
                    self.root / "verificado.txt",
                    ScanStatus.UNCLASSIFIED,
                    sha256="c" * 64,
                )
            ],
            cancelled=True,
            target=self.root,
        )

        payload = report_to_dict(report)

        self.assertEqual(payload["status"], "interrupted")
        self.assertTrue(payload["partial"])
        self.assertTrue(any("parcial" in warning for warning in payload["warnings"]))
        self.assertEqual(payload["summary"]["analyzed"], 1)

    def test_json_is_utf8_readable_and_new_file_is_never_overwritten_by_default(self) -> None:
        report = ScanReport(
            results=[
                FileScanResult(
                    self.root / "arquivo.txt",
                    ScanStatus.UNCLASSIFIED,
                    sha256="d" * 64,
                )
            ],
            target=self.root,
        )
        output_path = self.root / "relatorio.json"

        save_report_json(report, output_path)

        contents = output_path.read_bytes()
        self.assertIn("não significa seguro".encode(), contents)
        self.assertEqual(json.loads(contents.decode("utf-8"))["status"], "complete")
        with self.assertRaises(FileExistsError):
            save_report_json(report, output_path)
        self.assertEqual(output_path.read_bytes(), contents)
        self.assertEqual(list(self.root.glob(".gguard-report-*.tmp")), [])

    def test_overwrite_requires_explicit_opt_in(self) -> None:
        output_path = self.root / "relatorio.json"
        output_path.write_text("conteudo anterior", encoding="utf-8")
        report = ScanReport(target=self.root)

        with self.assertRaises(FileExistsError):
            save_report_json(report, output_path)
        self.assertEqual(output_path.read_text(encoding="utf-8"), "conteudo anterior")

        save_report_json(report, output_path, overwrite=True)
        self.assertEqual(json.loads(output_path.read_text(encoding="utf-8"))["status"], "complete")

    def test_failed_atomic_overwrite_preserves_existing_report_and_cleans_temp(self) -> None:
        output_path = self.root / "relatorio.json"
        output_path.write_text("conteudo anterior", encoding="utf-8")
        report = ScanReport(target=self.root)

        with patch("gguard.reporting.os.replace", side_effect=OSError("falha simulada")):
            with self.assertRaisesRegex(OSError, "falha simulada"):
                save_report_json(report, output_path, overwrite=True)

        self.assertEqual(output_path.read_text(encoding="utf-8"), "conteudo anterior")
        self.assertEqual(list(self.root.glob(".gguard-report-*.tmp")), [])

    def test_failed_report_write_does_not_leave_success_shaped_file(self) -> None:
        output_path = self.root / "relatorio.json"
        report = ScanReport(target=self.root)

        with patch("gguard.reporting.os.fsync", side_effect=OSError("disco cheio")):
            with self.assertRaisesRegex(OSError, "disco cheio"):
                save_report_json(report, output_path)

        self.assertFalse(output_path.exists())
        self.assertEqual(list(self.root.glob(".gguard-report-*.tmp")), [])

    def test_report_destination_parent_must_exist(self) -> None:
        report = ScanReport(target=self.root)
        missing_parent = self.root / "diretorio-inexistente" / "relatorio.json"

        with self.assertRaises(FileNotFoundError):
            save_report_json(report, missing_parent)

        self.assertFalse(missing_parent.exists())

    def test_import_round_trips_supported_report_with_match_and_error(self) -> None:
        record = SignatureRecord(
            identifier="known-item",
            name="Correspondência de teste",
            description="Registro importado",
            source="Fixture unitária",
            sha256=("f" * 64,),
            reviewed_at="2026-12-01",
            revision=1,
        )
        report = ScanReport(
            results=[
                FileScanResult(
                    self.root / "match.bin",
                    ScanStatus.MATCH,
                    sha256="f" * 64,
                    signature_name=record.name,
                    signature=record,
                ),
                FileScanResult(
                    self.root / "locked.bin",
                    ScanStatus.ERROR,
                    error="Can't get file status",
                ),
            ],
            target=self.root,
            engine="clamav",
            engine_executable="C:/ClamAV/clamscan.exe",
            engine_exit_code=1,
        )
        report_path = self.root / "supported.json"
        report_path.write_text(
            json.dumps(report_to_dict(report), ensure_ascii=False),
            encoding="utf-8",
        )

        loaded = load_report_json(report_path)

        self.assertEqual(loaded.target, self.root)
        self.assertEqual(loaded.engine, "clamav")
        self.assertEqual(len(loaded.matches), 1)
        self.assertEqual(loaded.matches[0].signature_name, record.name)
        self.assertEqual(loaded.matches[0].signature, record)
        self.assertEqual(loaded.errors[0].error, "Can't get file status")

    def test_import_rejects_unknown_schema_and_duplicate_json_keys(self) -> None:
        report_path = self.root / "unsupported.json"
        report_path.write_text(
            json.dumps({**report_to_dict(ScanReport()), "schema_version": 2}),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ReportFormatError, "versão de relatório"):
            load_report_json(report_path)

        report_path.write_text(
            '{"schema_version":1,"schema_version":1}',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ReportFormatError, "chave JSON duplicada"):
            load_report_json(report_path)

    def test_import_accepts_previous_schema_v1_without_signature_name_field(self) -> None:
        report_path = self.root / "older-v1.json"
        payload = report_to_dict(
            ScanReport(
                results=[
                    FileScanResult(
                        self.root / "old-match.bin",
                        ScanStatus.MATCH,
                        signature_name="Old report detection",
                        signature=SignatureRecord(
                            identifier="old-record",
                            name="Old report detection",
                            description="Previous GGUARD v1 report",
                            source="Fixture",
                            sha256=("9" * 64,),
                            reviewed_at=None,
                            revision=None,
                            legacy=True,
                        ),
                    )
                ]
            )
        )
        del payload["results"][0]["signature_name"]
        report_path.write_text(json.dumps(payload), encoding="utf-8")

        loaded = load_report_json(report_path)

        self.assertEqual(len(loaded.matches), 1)
        self.assertEqual(loaded.matches[0].signature_name, "Old report detection")

    def test_import_keeps_older_clamav_match_investigable_without_signature_metadata(self) -> None:
        report_path = self.root / "older-clamav-v1.json"
        payload = report_to_dict(
            ScanReport(
                results=[
                    FileScanResult(
                        self.root / "detected.bin",
                        ScanStatus.MATCH,
                    )
                ],
                engine="clamav",
            )
        )
        payload["results"][0]["signature_name"] = None
        report_path.write_text(json.dumps(payload), encoding="utf-8")

        loaded = load_report_json(report_path)

        self.assertEqual(len(loaded.matches), 1)
        self.assertIsNone(loaded.matches[0].signature)
        self.assertIsNone(loaded.matches[0].signature_name)

    def test_import_rejects_mismatched_counts_and_untrusted_malformed_signature(self) -> None:
        payload = report_to_dict(
            ScanReport(
                results=[
                    FileScanResult(
                        self.root / "item.bin",
                        ScanStatus.ERROR,
                        error="falha",
                    )
                ]
            )
        )
        report_path = self.root / "inconsistent.json"
        payload["summary"]["errors"] = 0
        report_path.write_text(json.dumps(payload), encoding="utf-8")
        with self.assertRaisesRegex(ReportFormatError, "summary.errors"):
            load_report_json(report_path)

        payload["summary"]["errors"] = 1
        payload["results"][0]["error"] = "falha\x00injetada"
        report_path.write_text(json.dumps(payload), encoding="utf-8")
        with self.assertRaisesRegex(ReportFormatError, "error deve ser um texto válido"):
            load_report_json(report_path)



class SuspiciousReportTests(unittest.TestCase):
    def test_suspicious_result_round_trips(self) -> None:
        import tempfile as _tempfile

        from gguard.models import HeuristicFinding
        from gguard.reporting import load_report_json, save_report_json

        finding = HeuristicFinding("extensao-dupla", "alta", "Extensão dupla", "detalhe")
        with _tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            report = ScanReport(
                results=[
                    FileScanResult(
                        root / "a.pdf.exe",
                        ScanStatus.SUSPICIOUS,
                        sha256="a" * 64,
                        findings=(finding,),
                        origin="https://exemplo.test/a",
                    )
                ],
                target=root,
            )
            saved = save_report_json(report, root / "r.json")
            loaded = load_report_json(saved)
        self.assertEqual(loaded.results[0].status, ScanStatus.SUSPICIOUS)
        self.assertEqual(loaded.results[0].findings, (finding,))
        self.assertEqual(loaded.results[0].origin, "https://exemplo.test/a")


if __name__ == "__main__":
    unittest.main()
