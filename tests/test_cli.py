import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from gguard.cli import main


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)

    def test_scan_warns_that_unclassified_does_not_mean_safe(self) -> None:
        target = self.root / "arquivo.txt"
        target.write_text("conteúdo", encoding="utf-8")
        output = io.StringIO()

        with contextlib.redirect_stdout(output):
            exit_code = main(["scan", str(target)])

        self.assertEqual(exit_code, 0)
        self.assertIn("NÃO CLASSIFICADO", output.getvalue())
        self.assertIn("NÃO significa seguro", output.getvalue())

    def test_scan_saves_json_report_to_explicit_path(self) -> None:
        target = self.root / "análise.txt"
        target.write_text("conteúdo benigno", encoding="utf-8")
        report_path = self.root / "relatório.json"
        output = io.StringIO()

        with contextlib.redirect_stdout(output):
            exit_code = main(
                ["scan", str(target), "--json-report", str(report_path)]
            )

        payload = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(exit_code, 0)
        self.assertEqual(payload["target"], str(target))
        self.assertEqual(payload["summary"]["analyzed"], 1)
        self.assertEqual(payload["results"][0]["status"], "unclassified")
        self.assertIn("não significa seguro", payload["warnings"][0])
        self.assertIn("Relatório JSON salvo em", output.getvalue())

    def test_json_report_refuses_to_overwrite_existing_file(self) -> None:
        target = self.root / "alvo.txt"
        target.write_text("texto", encoding="utf-8")
        report_path = self.root / "existing.json"
        report_path.write_text("não substituir", encoding="utf-8")
        output = io.StringIO()

        with contextlib.redirect_stdout(output):
            exit_code = main(
                ["scan", str(target), "--json-report", str(report_path)]
            )

        self.assertEqual(exit_code, 2)
        self.assertEqual(report_path.read_text(encoding="utf-8"), "não substituir")
        self.assertIn("Erro ao salvar relatório JSON", output.getvalue())

    def test_invalid_signature_file_returns_error_exit_code(self) -> None:
        target = self.root / "arquivo.txt"
        target.write_text("conteúdo", encoding="utf-8")
        signature_file = self.root / "signatures.json"
        signature_file.write_text("{}", encoding="utf-8")
        output = io.StringIO()

        with contextlib.redirect_stdout(output):
            exit_code = main(
                ["scan", str(target), "--signatures", str(signature_file)]
            )

        self.assertEqual(exit_code, 2)
        self.assertIn("Erro:", output.getvalue())

    def test_missing_target_returns_explicit_error_exit_code(self) -> None:
        missing = self.root / "nao-existe"
        output = io.StringIO()

        with contextlib.redirect_stdout(output):
            exit_code = main(["scan", str(missing)])

        self.assertEqual(exit_code, 2)
        self.assertIn("Erro:", output.getvalue())
        self.assertIn("caminho não encontrado", output.getvalue())

    def test_signature_match_returns_detection_exit_code(self) -> None:
        target = self.root / "arquivo.txt"
        content = b"conteudo teste"
        target.write_bytes(content)
        signature_file = self.root / "signatures.json"
        signature_file.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "signatures": [
                        {
                            "id": "test-family",
                            "name": "Teste",
                            "description": "Descrição registrada para teste",
                            "source": "Fixture unitária",
                            "sha256": [hashlib.sha256(content).hexdigest()],
                            "reviewed_at": "2026-11-30",
                            "revision": 3,
                            "source_url": "https://example.org/signatures/test",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        output = io.StringIO()

        with contextlib.redirect_stdout(output):
            exit_code = main(
                ["scan", str(target), "--signatures", str(signature_file)]
            )

        self.assertEqual(exit_code, 1)
        self.assertIn("[CORRESPONDÊNCIA]", output.getvalue())
        self.assertIn("Teste [test-family]", output.getvalue())
        self.assertIn("Descrição registrada para teste", output.getvalue())
        self.assertIn("Fixture unitária", output.getvalue())
        self.assertIn("2026-11-30/3", output.getvalue())
        self.assertIn("https://example.org/signatures/test", output.getvalue())

    def test_legacy_match_discloses_unavailable_provenance(self) -> None:
        target = self.root / "arquivo-antigo.txt"
        content = b"conteudo antigo"
        target.write_bytes(content)
        signature_file = self.root / "signatures.json"
        signature_file.write_text(
            json.dumps(
                {
                    "signatures": [
                        {
                            "sha256": hashlib.sha256(content).hexdigest(),
                            "name": "Detecção legada",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        output = io.StringIO()

        with contextlib.redirect_stdout(output):
            exit_code = main(
                ["scan", str(target), "--signatures", str(signature_file)]
            )

        self.assertEqual(exit_code, 1)
        self.assertIn("Detecção legada [legado-", output.getvalue())
        self.assertIn("proveniência não informada", output.getvalue())
        self.assertIn("não informada/legado", output.getvalue())

    def test_gui_command_dispatches_to_gui_runner(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import Mock, patch

        gui_runner = Mock(return_value=0)
        fake_gui = SimpleNamespace(run_gui=gui_runner)
        with patch.dict("sys.modules", {"gguard.gui": fake_gui}):
            exit_code = main(["gui"])

        self.assertEqual(exit_code, 0)
        gui_runner.assert_called_once_with(background=False)

    def test_gui_background_flag_is_forwarded(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import Mock, patch

        gui_runner = Mock(return_value=0)
        with patch.dict("sys.modules", {"gguard.gui": SimpleNamespace(run_gui=gui_runner)}):
            self.assertEqual(main(["gui", "--background"]), 0)
        gui_runner.assert_called_once_with(background=True)

    def test_demo_command_reports_benign_match_without_claiming_malware(self) -> None:
        from gguard.cli import DEFAULT_SIGNATURES

        database_before = DEFAULT_SIGNATURES.read_bytes()
        output = io.StringIO()

        with contextlib.redirect_stdout(output):
            exit_code = main(["demo"])

        self.assertEqual(exit_code, 0)
        self.assertIn("DEMONSTRAÇÃO LOCAL", output.getvalue())
        self.assertIn("CORRESPONDÊNCIA DE DEMONSTRAÇÃO", output.getvalue())
        self.assertIn("DEMONSTRAÇÃO [DEMONSTRACAO]", output.getvalue())
        self.assertIn("NÃO é detecção de malware", output.getvalue())
        self.assertEqual(DEFAULT_SIGNATURES.read_bytes(), database_before)


if __name__ == "__main__":
    unittest.main()
