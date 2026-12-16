import contextlib
import io
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from gguard.clamav import (
    ClamAVError,
    ClamAVStatus,
    database_age_label,
    inspect_clamav,
    resolve_clamscan,
    scan_with_clamav,
)
from gguard.cli import main
from gguard.models import FileScanResult, ScanReport, ScanStatus


class ClamAVTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self.fake_executable = self.root / "fake clamscan.exe"
        self.fake_executable.write_text("test fixture", encoding="utf-8")
        self.fake_script = self.root / "fake_clamscan.py"
        self.fake_script.write_text(
            "\n".join(
                (
                    "import pathlib",
                    "import sys",
                    "import time",
                    "target = pathlib.Path(sys.argv[-1])",
                    "name = target.name.lower()",
                    "if name.startswith('detect'):",
                    "    print(f'{target}: Fixture-Signature FOUND', flush=True)",
                    "    raise SystemExit(1)",
                    "if name.startswith('error'):",
                    "    print(f'{target}: ClamAV scanning error ERROR', flush=True)",
                    "    print('local signature database unavailable', "
                    "file=sys.stderr, flush=True)",
                    "    raise SystemExit(2)",
                    "if name.startswith('unknown'):",
                    "    print('unexpected child exit', file=sys.stderr, flush=True)",
                    "    raise SystemExit(7)",
                    "if name.startswith('silent'):",
                    "    raise SystemExit(0)",
                    "if name.startswith('outside'):",
                    "    outside = target.parent / 'external-result.txt'",
                    "    print(f'{outside}: Fixture-Signature FOUND', flush=True)",
                    "    raise SystemExit(1)",
                    "print(f'{target}: OK', flush=True)",
                    "if name.startswith('cancel'):",
                    "    time.sleep(30)",
                    "raise SystemExit(0)",
                )
            )
            + "\n",
            encoding="utf-8",
        )
        self.commands: list[list[str]] = []
        self.popen_options: list[dict[str, object]] = []
        self.processes: list[subprocess.Popen[str]] = []

    def test_database_age_is_calculated_from_timezone_aware_metadata(self) -> None:
        now = datetime(2026, 12, 13, 6, 27, tzinfo=timezone.utc)

        self.assertEqual(
            database_age_label(
                "12 Dec 2026 06:27 +0000",
                now=now,
            ),
            "há 1 dia",
        )

    def test_database_age_is_unknown_for_missing_invalid_or_future_dates(self) -> None:
        now = datetime(2026, 12, 13, 6, 27, tzinfo=timezone.utc)

        self.assertEqual(database_age_label(None, now=now), "idade desconhecida")
        self.assertEqual(
            database_age_label("data inválida", now=now),
            "idade desconhecida",
        )
        self.assertEqual(
            database_age_label("13 Dec 2026 06:28 +0000", now=now),
            "data futura; idade desconhecida",
        )
        self.assertEqual(
            database_age_label(
                "13 Dec 2026 06:27 +0000",
                now=datetime(2026, 12, 13, 6, 26, 59, tzinfo=timezone.utc),
            ),
            "data futura; idade desconhecida",
        )

    @unittest.skipUnless(sys.platform == "win32", "usa caminhos e regras do Windows")
    def test_resolver_discovers_standard_windows_installation_location(self) -> None:
        program_files = self.root / "Program Files"
        executable = program_files / "ClamAV" / "clamscan.exe"
        executable.parent.mkdir(parents=True)
        executable.write_text("test fixture", encoding="utf-8")
        environment = {
            "ProgramFiles": str(program_files),
            "ProgramFiles(x86)": str(self.root / "Program Files (x86)"),
            "LOCALAPPDATA": str(self.root / "AppData" / "Local"),
        }

        with (
            patch.dict(os.environ, environment, clear=True),
            patch("gguard.clamav.shutil.which", return_value=None),
        ):
            resolved = resolve_clamscan()

        self.assertEqual(resolved, executable.resolve())

    def fake_popen(self, command, **options):
        self.commands.append(command)
        self.popen_options.append(options)
        process = subprocess.Popen(  # nosec B603 - fixture runs the local Python executable
            [sys.executable, str(self.fake_script), *command[1:]],
            **options,
        )
        self.processes.append(process)
        return process

    def scan_named(self, name: str, **kwargs):
        target = self.root / name
        target.write_text("benign fixture content", encoding="utf-8")
        return scan_with_clamav(
            target,
            executable=self.fake_executable,
            _popen=self.fake_popen,
            **kwargs,
        )

    def test_detected_file_uses_exit_code_one_and_keeps_signature_text(self) -> None:
        progress: list[str] = []

        report = self.scan_named("detect fixture.txt", on_progress=progress.append)

        self.assertEqual(report.engine, "clamav")
        self.assertEqual(report.engine_exit_code, 1)
        self.assertEqual(len(report.matches), 1)
        self.assertEqual(report.matches[0].signature_name, "Fixture-Signature")
        self.assertEqual(report.clean, [])
        self.assertTrue(any("FOUND" in line for line in progress))
        self.assertEqual(self.commands[0][-1], str((self.root / "detect fixture.txt").absolute()))
        self.assertIsInstance(self.commands[0], list)
        self.assertFalse(self.popen_options[0]["shell"])
        self.assertIn("--follow-dir-symlinks=0", self.commands[0])
        self.assertIn("--follow-file-symlinks=0", self.commands[0])
        self.assertFalse(
            any(
                argument.startswith(("--remove", "--move", "--copy", "--kill"))
                for argument in self.commands[0]
            )
        )

    def test_clean_file_is_distinct_from_unclassified(self) -> None:
        report = self.scan_named("clean.txt")

        self.assertEqual(report.engine_exit_code, 0)
        self.assertEqual(len(report.clean), 1)
        self.assertEqual(report.unclassified, [])
        self.assertEqual(report.errors, [])

    def test_process_error_is_separate_from_detection(self) -> None:
        report = self.scan_named("error.txt")

        self.assertEqual(report.engine_exit_code, 2)
        self.assertEqual(report.matches, [])
        self.assertEqual(len(report.errors), 1)
        self.assertIn("ClamAV scanning error", report.errors[0].error)
        self.assertTrue(
            any("database unavailable" in item for item in report.engine_diagnostics)
        )

    def test_unknown_exit_code_fails_closed_with_diagnostic(self) -> None:
        report = self.scan_named("unknown.txt")

        self.assertEqual(report.engine_exit_code, 2)
        self.assertEqual(report.matches, [])
        self.assertEqual(len(report.errors), 1)
        self.assertTrue(
            any("código de saída ClamAV inesperado: 7" in item
                for item in report.engine_diagnostics)
        )

    def test_file_without_result_line_is_not_reported_as_clean(self) -> None:
        report = self.scan_named("silent.txt")

        self.assertEqual(report.engine_exit_code, 2)
        self.assertEqual(report.clean, [])
        self.assertEqual(len(report.errors), 1)
        self.assertIn("não informou o resultado", report.errors[0].error)

    def test_result_path_outside_selected_file_is_rejected(self) -> None:
        report = self.scan_named("outside.txt")

        self.assertEqual(report.engine_exit_code, 2)
        self.assertEqual(report.matches, [])
        self.assertEqual(len(report.errors), 1)
        self.assertTrue(
            any("fora do caminho selecionado" in item
                for item in report.engine_diagnostics)
        )

    def test_cancellation_terminates_only_the_started_child_and_marks_partial(self) -> None:
        cancel_event = threading.Event()

        def cancel_after_result(_result: FileScanResult) -> None:
            cancel_event.set()

        report = self.scan_named(
            "cancel.txt",
            cancel_event=cancel_event,
            on_result=cancel_after_result,
        )

        self.assertTrue(report.cancelled)
        self.assertIsNone(report.engine_exit_code)
        self.assertEqual(len(report.clean), 1)
        self.assertEqual(len(self.commands), 1)
        self.assertIsNotNone(self.processes[0].poll())

    def test_missing_explicit_executable_fails_without_fallback(self) -> None:
        target = self.root / "target.txt"
        target.write_text("benign", encoding="utf-8")

        with self.assertRaises(ClamAVError):
            scan_with_clamav(
                target,
                executable=self.root / "missing-clamscan.exe",
                _popen=self.fake_popen,
            )

        self.assertEqual(self.commands, [])

    def test_symbolic_link_target_is_skipped(self) -> None:
        target = self.root / "real.txt"
        target.write_text("benign", encoding="utf-8")
        link = self.root / "link.txt"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("criação de link simbólico não permitida neste ambiente")

        report = scan_with_clamav(
            link,
            executable=self.fake_executable,
            _popen=self.fake_popen,
        )

        self.assertEqual(report.skipped_symlinks, 1)
        self.assertEqual(report.results, [])
        self.assertEqual(self.commands, [])

    def test_cli_selects_clamav_only_when_explicitly_requested(self) -> None:
        target = self.root / "target.txt"
        target.write_text("benign", encoding="utf-8")
        report = ScanReport(
            results=[FileScanResult(target, ScanStatus.CLEAN)],
            target=target,
            engine="clamav",
            engine_executable=str(self.fake_executable),
            engine_exit_code=0,
        )
        output = io.StringIO()

        with (
            patch("gguard.cli.scan_with_clamav", return_value=report) as clam_scan,
            patch("gguard.cli.scan_path") as sha_scan,
            contextlib.redirect_stdout(output),
        ):
            exit_code = main(
                [
                    "scan",
                    str(target),
                    "--engine",
                    "clamav",
                    "--clamav-executable",
                    str(self.fake_executable),
                ]
            )

        self.assertEqual(exit_code, 0)
        clam_scan.assert_called_once_with(
            target,
            executable=self.fake_executable,
        )
        sha_scan.assert_not_called()
        self.assertIn("SEM DETECÇÃO CLAMAV", output.getvalue())
        self.assertIn("atualize-as diretamente", output.getvalue())

    def test_cli_preserves_official_clamav_exit_codes(self) -> None:
        target = self.root / "target.txt"
        target.write_text("benign", encoding="utf-8")
        for code in (0, 1, 2):
            with self.subTest(code=code):
                result = (
                    FileScanResult(target, ScanStatus.MATCH, signature_name="Fixture")
                    if code == 1
                    else FileScanResult(target, ScanStatus.ERROR, error="fixture error")
                    if code == 2
                    else FileScanResult(target, ScanStatus.CLEAN)
                )
                report = ScanReport(
                    results=[result],
                    target=target,
                    engine="clamav",
                    engine_exit_code=code,
                )
                with (
                    patch("gguard.cli.scan_with_clamav", return_value=report),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    exit_code = main(
                        ["scan", str(target), "--engine", "clamav"]
                    )

                self.assertEqual(exit_code, code)

    def test_clamav_unavailable_does_not_fall_back_to_sha256(self) -> None:
        target = self.root / "target.txt"
        target.write_text("benign", encoding="utf-8")
        output = io.StringIO()

        with (
            patch(
                "gguard.cli.scan_with_clamav",
                side_effect=ClamAVError("ClamAV não disponível"),
            ),
            patch("gguard.cli.scan_path") as sha_scan,
            contextlib.redirect_stdout(output),
        ):
            exit_code = main(["scan", str(target), "--engine", "clamav"])

        self.assertEqual(exit_code, 2)
        self.assertIn("ClamAV não disponível", output.getvalue())
        sha_scan.assert_not_called()

    def test_clamav_rejects_sha256_signature_option_instead_of_ignoring_it(self) -> None:
        target = self.root / "target.txt"
        target.write_text("benign", encoding="utf-8")
        output = io.StringIO()

        with (
            patch("gguard.cli.scan_with_clamav") as clam_scan,
            contextlib.redirect_stdout(output),
        ):
            exit_code = main(
                [
                    "scan",
                    str(target),
                    "--engine",
                    "clamav",
                    "--signatures",
                    str(self.root / "signatures.json"),
                ]
            )

        self.assertEqual(exit_code, 2)
        self.assertIn("--signatures só pode", output.getvalue())
        clam_scan.assert_not_called()

    def test_clamav_info_command_prints_versions_and_unknown_state(self) -> None:
        from gguard.clamav import ClamAVDatabaseInfo

        status = ClamAVStatus(
            executable="C:/ClamAV/clamscan.exe",
            engine_version="1.5.5",
            daily_version="28209",
            daily_build_time="Sat Dec 12 03:27:29 2026",
            database_directory="C:/ClamAV/database",
            databases=(
                ClamAVDatabaseInfo("main", "63", "16 Dec 2025 23:18 +0000"),
                ClamAVDatabaseInfo("daily", "28209", "12 Dec 2026 06:27 +0000"),
                ClamAVDatabaseInfo("bytecode", error="arquivo não encontrado"),
            ),
        )
        output = io.StringIO()
        with (
            patch("gguard.cli.inspect_clamav", return_value=status),
            patch(
                "gguard.cli.database_age_label",
                side_effect=lambda value: (
                    "há 2 dias" if value else "idade desconhecida"
                ),
            ),
            contextlib.redirect_stdout(output),
        ):
            exit_code = main(["clamav-info"])

        self.assertEqual(exit_code, 0)
        self.assertIn("Versão do mecanismo: 1.5.5", output.getvalue())
        self.assertIn("Base main: versão 63", output.getvalue())
        self.assertIn("idade do metadado: há 2 dias", output.getvalue())
        self.assertIn("Base bytecode: não foi possível determinar", output.getvalue())
        self.assertIn("Idade do metadado bytecode: idade desconhecida", output.getvalue())
        self.assertIn("não as atualiza", output.getvalue())

    def test_sha256_rejects_clamav_executable_option_instead_of_ignoring_it(self) -> None:
        target = self.root / "target.txt"
        target.write_text("benign", encoding="utf-8")
        output = io.StringIO()

        with (
            patch("gguard.cli.scan_path") as sha_scan,
            contextlib.redirect_stdout(output),
        ):
            exit_code = main(
                [
                    "scan",
                    str(target),
                    "--clamav-executable",
                    str(self.fake_executable),
                ]
            )

        self.assertEqual(exit_code, 2)
        self.assertIn("--clamav-executable só pode", output.getvalue())
        sha_scan.assert_not_called()

    def test_inspect_clamav_reads_engine_and_each_local_database_version(self) -> None:
        binary = self.root / "install" / "clamscan.exe"
        database_directory = binary.parent / "database"
        database_directory.mkdir(parents=True)
        binary.write_text("fixture", encoding="utf-8")
        (binary.parent / "sigtool.exe").write_text("fixture", encoding="utf-8")
        for name in ("main", "daily", "bytecode"):
            (database_directory / f"{name}.cvd").write_text("fixture", encoding="utf-8")
        calls: list[tuple[list[str], dict[str, object]]] = []

        def fake_run(command, **options):
            calls.append((command, options))
            if command[-1] == "--version":
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout="ClamAV 1.5.5/28209/Sat Dec 12 03:27:29 2026\n",
                    stderr="",
                )
            name = Path(command[-1]).stem
            metadata = {
                "main": ("63", "16 Dec 2025 23:18 +0000"),
                "daily": ("28209", "12 Dec 2026 06:27 +0000"),
                "bytecode": ("339", "11 Sep 2025 08:29 -0400"),
            }[name]
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=(
                    f"File: {command[-1]}\n"
                    f"Build time: {metadata[1]}\n"
                    f"Version: {metadata[0]}\n"
                ),
                stderr="",
            )

        status = inspect_clamav(binary, _run=fake_run)

        self.assertEqual(status.engine_version, "1.5.5")
        self.assertEqual(status.daily_version, "28209")
        self.assertEqual(status.daily_build_time, "Sat Dec 12 03:27:29 2026")
        self.assertEqual(
            [(database.name, database.version) for database in status.databases],
            [("main", "63"), ("daily", "28209"), ("bytecode", "339")],
        )
        self.assertEqual(len(calls), 4)
        self.assertTrue(all(isinstance(command, list) for command, _ in calls))
        self.assertTrue(all(options["shell"] is False for _, options in calls))
        self.assertTrue(all(options["timeout"] > 0 for _, options in calls))

    def test_inspect_clamav_marks_unavailable_metadata_unknown(self) -> None:
        binary = self.root / "install" / "clamscan.exe"
        database_directory = binary.parent / "database"
        database_directory.mkdir(parents=True)
        binary.write_text("fixture", encoding="utf-8")
        (binary.parent / "sigtool.exe").write_text("fixture", encoding="utf-8")
        (database_directory / "main.cvd").write_text("fixture", encoding="utf-8")

        def fake_run(command, **options):
            if command[-1] == "--version":
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout="ClamAV output with unknown format\n",
                    stderr="",
                )
            return subprocess.CompletedProcess(
                command,
                0,
                stdout="File: main.cvd\nVersion: 63\n",
                stderr="",
            )

        status = inspect_clamav(binary, _run=fake_run)

        self.assertIsNone(status.engine_version)
        self.assertIsNone(status.daily_version)
        self.assertIsNone(status.daily_build_time)
        self.assertEqual(status.databases[0].version, "63")
        self.assertIsNone(status.databases[0].build_time)
        self.assertIn("não encontrado", status.databases[1].error)
        self.assertTrue(status.diagnostics)

    def test_inspect_clamav_timeout_returns_explicit_unknowns(self) -> None:
        binary = self.root / "install" / "clamscan.exe"
        binary.parent.mkdir(parents=True)
        binary.write_text("fixture", encoding="utf-8")

        def timeout_run(*_args, **_kwargs):
            raise subprocess.TimeoutExpired("clamscan --version", timeout=15)

        status = inspect_clamav(binary, _run=timeout_run)

        self.assertIsNone(status.engine_version)
        self.assertIsNone(status.daily_version)
        self.assertTrue(any("não foi possível consultar" in item for item in status.diagnostics))


if __name__ == "__main__":
    unittest.main()
