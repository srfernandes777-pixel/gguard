import hashlib
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from gguard.guard import (
    RealTimeGuard,
    default_watch_folders,
    is_temporary_name,
    read_detection_log,
)
from gguard.models import ScanStatus
from gguard.signatures import SignatureRecord

FIXTURE = b"fixture benigna da guarda GGUARD"
DIGEST = hashlib.sha256(FIXTURE).hexdigest()
RECORD = SignatureRecord(
    identifier="TESTE-GUARDA",
    name="Teste da guarda",
    description="Fixture benigna.",
    source="Testes",
    sha256=(DIGEST,),
    reviewed_at="2026-01-01",
    revision=1,
)


class FakeObserver:
    def __init__(self) -> None:
        self.scheduled: list[str] = []
        self.started = False
        self.stopped = False

    def schedule(self, _handler: object, path: str, recursive: bool) -> None:
        assert recursive
        self.scheduled.append(path)

    def start(self) -> None:
        self.started = True

    def stop(self) -> None:
        self.stopped = True

    def join(self, _timeout: float) -> None:
        return None


class GuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.events: list = []
        self.log = self.root / "log" / "deteccoes.jsonl"
        self.observer = FakeObserver()
        self.guard = RealTimeGuard(
            {DIGEST: RECORD},
            self.events.append,
            settle_seconds=1.0,
            detection_log=self.log,
            observer_factory=lambda: self.observer,
        )

    def _settle(self, start: float = 1000.0) -> None:
        # Primeira passada registra o tamanho; segunda confirma que está estável.
        self.guard.process_pending(now=start)
        self.guard.process_pending(now=start + 5)

    def _notify(self, path: Path) -> None:
        self.guard.notify_path(path)
        with self.guard._lock:
            self.guard._pending[path].last_event = 0.0

    def test_detects_matching_file_and_logs_it(self) -> None:
        target = self.root / "baixado.exe"
        target.write_bytes(FIXTURE)
        self._notify(target)
        self._settle()

        self.assertEqual(len(self.events), 1)
        event = self.events[0]
        self.assertTrue(event.is_detection)
        self.assertEqual(event.result.signature, RECORD)
        self.assertEqual(self.guard.stats.detections, 1)
        entries = read_detection_log(self.log)
        self.assertEqual(entries[0]["signature_id"], "TESTE-GUARDA")
        self.assertEqual(entries[0]["path"], str(target))

    def test_unknown_file_is_unclassified_and_not_logged(self) -> None:
        target = self.root / "foto.jpg"
        target.write_bytes(b"outra coisa")
        self._notify(target)
        self._settle()

        self.assertEqual([e.result.status for e in self.events], [ScanStatus.UNCLASSIFIED])
        self.assertFalse(self.log.exists())

    def test_waits_while_file_is_still_growing(self) -> None:
        target = self.root / "grande.bin"
        target.write_bytes(b"a")
        self._notify(target)
        self.guard.process_pending(now=1000.0)
        target.write_bytes(b"ab")
        self.guard.process_pending(now=1005.0)
        self.assertEqual(self.events, [])
        self.guard.process_pending(now=1010.0)
        self.assertEqual(len(self.events), 1)

    def test_same_unchanged_file_is_not_rescanned(self) -> None:
        target = self.root / "repetido.txt"
        target.write_bytes(FIXTURE)
        self._notify(target)
        self._settle()
        self._notify(target)
        self._settle(2000.0)
        self.assertEqual(len(self.events), 1)

    def test_temporary_download_names_are_ignored(self) -> None:
        for name in ("a.crdownload", "b.part", "~$doc.docx", "c.TMP"):
            self.assertTrue(is_temporary_name(Path(name)), name)
        self.assertFalse(is_temporary_name(Path("setup.exe")))
        self.guard.notify_path(self.root / "x.crdownload")
        self.assertEqual(self.guard._pending, {})

    def test_deleted_file_is_dropped_silently(self) -> None:
        target = self.root / "sumiu.txt"
        target.write_bytes(b"x")
        self._notify(target)
        target.unlink()
        self._settle()
        self.assertEqual(self.events, [])
        self.assertEqual(self.guard._pending, {})

    def test_large_file_is_reported_as_skipped(self) -> None:
        self.guard._max_file_size = 4
        target = self.root / "enorme.iso"
        target.write_bytes(b"0123456789")
        self._notify(target)
        self._settle()
        self.assertEqual(self.events[0].note, "ignorado pelo tamanho")
        self.assertEqual(self.guard.stats.skipped, 1)

    def test_start_watches_existing_folders_only(self) -> None:
        missing = self.root / "nao-existe"
        watched = self.guard.start([self.root, missing, self.root])
        self.addCleanup(self.guard.stop)
        self.assertEqual(watched, [self.root.resolve()])
        self.assertTrue(self.observer.started)
        self.assertTrue(self.guard.is_running)
        self.guard.stop()
        self.assertTrue(self.observer.stopped)
        self.assertFalse(self.guard.is_running)

    def test_start_without_valid_folders_fails(self) -> None:
        with self.assertRaises(ValueError):
            self.guard.start([self.root / "nada"])

    def test_default_folders_use_existing_user_folders(self) -> None:
        (self.root / "Downloads").mkdir()
        (self.root / "Desktop").mkdir()
        self.assertEqual(
            default_watch_folders(self.root),
            [self.root / "Downloads", self.root / "Desktop"],
        )

    def test_corrupted_log_lines_are_ignored(self) -> None:
        self.log.parent.mkdir(parents=True)
        self.log.write_text(
            "não é json\n" + json.dumps({"path": "a"}) + "\n", encoding="utf-8"
        )
        self.assertEqual(read_detection_log(self.log), [{"path": "a"}])


@unittest.skipIf(os.environ.get("GGUARD_SKIP_WATCHDOG") == "1", "watchdog desativado")
class RealObserverTests(unittest.TestCase):
    def test_real_observer_catches_renamed_download(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            events: list = []
            guard = RealTimeGuard({DIGEST: RECORD}, events.append, settle_seconds=0.3)
            guard.start([root])
            try:
                partial = root / "instalador.exe.crdownload"
                partial.write_bytes(FIXTURE)
                time.sleep(0.2)
                partial.rename(root / "instalador.exe")
                deadline = time.monotonic() + 10
                while not events and time.monotonic() < deadline:
                    time.sleep(0.1)
            finally:
                guard.stop()
            self.assertTrue(events, "a guarda não analisou o arquivo renomeado")
            self.assertTrue(events[0].is_detection)
            self.assertEqual(events[0].result.path.name, "instalador.exe")



class WholeComputerTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.disk = self.root / "disco"
        self.downloads = self.disk / "Users" / "eu" / "Downloads"
        self.downloads.mkdir(parents=True)
        self.events: list = []
        self.guard = RealTimeGuard(
            {},
            self.events.append,
            settle_seconds=1.0,
            observer_factory=FakeObserver,
            whole_computer=True,
            drive_lister=lambda: {self.disk: "fixed"},
        )
        self.guard.start([self.downloads])
        self.addCleanup(self.guard.stop)

    def test_watches_disks_and_main_folders(self) -> None:
        self.assertEqual(self.guard.broad_roots, [self.disk])
        self.assertIn(self.downloads, self.guard.watched_folders)

    def wanted(self, *parts: str) -> bool:
        path = self.disk.joinpath(*parts)
        self.guard.notify_path(path)
        with self.guard._lock:
            return path in self.guard._pending

    def test_broad_filter_keeps_dangerous_types_only(self) -> None:
        self.assertTrue(self.wanted("Users", "eu", "AppData", "Roaming", "x", "upd.exe"))
        self.assertTrue(self.wanted("Users", "eu", "AppData", "Local", "Temp", "a.vbs"))
        self.assertTrue(self.wanted("ProgramData", "x", "hack_tool.dat"))
        self.assertFalse(self.wanted("Users", "eu", "AppData", "Local", "x", "dados.db"))
        self.assertFalse(self.wanted("Users", "eu", "Pictures", "foto.jpg"))
        self.assertFalse(
            self.wanted("Users", "eu", "AppData", "Local", "Google", "Cache", "f_01.exe")
        )
        self.assertFalse(self.wanted("projeto", "node_modules", "pkg", "install.js"))

    def test_main_folders_still_get_everything(self) -> None:
        self.assertTrue(self.wanted("Users", "eu", "Downloads", "foto.jpg"))

    def test_locked_system_files_do_not_raise_alerts(self) -> None:
        from gguard.models import FileScanResult

        self.guard._emit(
            FileScanResult(self.disk / "pagefile.exe", ScanStatus.ERROR, error="negado")
        )
        self.assertEqual(self.events, [])
        self.assertEqual(self.guard.stats.skipped, 1)
        self.guard._emit(
            FileScanResult(self.downloads / "x.exe", ScanStatus.ERROR, error="negado")
        )
        self.assertEqual(len(self.events), 1)


class InitialScanTests(unittest.TestCase):
    def test_existing_risky_files_are_checked_when_guard_starts(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir).resolve()
            (folder / "KMSpico Activator.exe").write_bytes(b"")
            (folder / "sub").mkdir()
            (folder / "sub" / "ok_tool.exe").write_bytes(b"x")
            (folder / "foto.jpg").write_bytes(b"x")  # não é de risco: fora
            (folder / "node_modules").mkdir()
            (folder / "node_modules" / "crack.exe").write_bytes(b"x")  # pasta-barulho
            events: list = []
            summaries: list = []
            guard = RealTimeGuard(
                {},
                events.append,
                observer_factory=FakeObserver,
                on_drive=summaries.append,
                initial_scan=True,
            )
            with patch.dict(os.environ, {"APPDATA": "", "PROGRAMDATA": ""}):
                guard.start([folder])
                deadline = time.monotonic() + 10
                while not summaries:
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.05)
            guard.stop()
            summary = summaries[0]
            self.assertEqual(summary.kind, "verificacao-inicial")
            checked = sorted(result.path.name for result in summary.report.results)
            self.assertEqual(checked, ["KMSpico Activator.exe", "ok_tool.exe"])
            self.assertEqual(summary.alerts, 1)
            self.assertEqual([e.source for e in events], ["inicial"])
            self.assertTrue(events[0].is_suspicious)


if __name__ == "__main__":
    unittest.main()
