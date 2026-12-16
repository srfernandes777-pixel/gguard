import hashlib
import os
import tempfile
import time
import unittest
from pathlib import Path

from gguard.drives import DriveMonitor, scan_drive
from gguard.guard import RealTimeGuard
from gguard.models import ScanStatus
from gguard.signatures import SignatureRecord


def make_hidden(path: Path) -> None:
    """Pasta oculta de verdade: no Windows o ponto no nome não esconde nada."""
    if os.name == "nt":
        import ctypes

        ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x2)  # FILE_ATTRIBUTE_HIDDEN

class DriveMonitorTests(unittest.TestCase):
    def test_reports_new_removable_and_new_fixed_drives(self) -> None:
        current = {Path("C:/"): "fixed", Path("E:/"): "removable"}
        added: list[Path] = []
        removed: list[Path] = []
        monitor = DriveMonitor(added.append, removed.append, lister=lambda: dict(current))
        already = monitor.start()
        self.addCleanup(monitor.stop)
        self.assertEqual(already, {Path("E:/")})

        current[Path("F:/")] = "removable"
        current[Path("G:/")] = "fixed"  # HD externo por USB
        monitor.poll()
        self.assertEqual(added, [Path("F:/"), Path("G:/")])

        del current[Path("E:/")]
        monitor.poll()
        self.assertEqual(removed, [Path("E:/")])
        monitor.poll()
        self.assertEqual(len(added), 2)

    def test_lister_failure_does_not_crash(self) -> None:
        def broken() -> dict[Path, str]:
            raise OSError("falhou")

        monitor = DriveMonitor(lambda _p: None, lambda _p: None, lister=broken)
        self.assertEqual(monitor.start(), set())
        monitor.poll()
        monitor.stop()


class DriveScanTests(unittest.TestCase):
    def test_scan_drive_combines_root_rules_and_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / ".Fotos").mkdir()
            make_hidden(root / ".Fotos")
            (root / ".Fotos.lnk").write_bytes(b"L")
            (root / "jogo.vbs").write_text("x", encoding="utf-8")
            (root / "musica.mp3").write_bytes(b"ID3")
            seen = []
            report = scan_drive(root, {}, seen.append)
            by_name = {result.path.name: result.status for result in report.results}
            self.assertEqual(by_name[".Fotos"], ScanStatus.SUSPICIOUS)
            self.assertEqual(by_name["jogo.vbs"], ScanStatus.SUSPICIOUS)
            self.assertEqual(by_name["musica.mp3"], ScanStatus.UNCLASSIFIED)
            self.assertEqual(len(seen), len(report.results))


class GuardDriveTests(unittest.TestCase):
    def test_guard_scans_and_watches_a_new_drive(self) -> None:
        payload = b"fixture benigna do pendrive"
        digest = hashlib.sha256(payload).hexdigest()
        record = SignatureRecord("PEN", "Teste pendrive", "d", "s", (digest,), "2026-01-01", 1)
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as pen:
            pen_root = Path(pen).resolve()
            (pen_root / "virus.bin").write_bytes(payload)
            drives: dict[Path, str] = {}
            events = []
            drive_events = []
            guard = RealTimeGuard(
                {digest: record},
                events.append,
                settle_seconds=0.2,
                watch_removable=True,
                on_drive=drive_events.append,
                drive_lister=lambda: dict(drives),
            )
            guard.start([Path(home)])
            try:
                drives[pen_root] = "removable"
                guard._drive_monitor.poll()
                deadline = time.monotonic() + 10
                while not any(e.kind == "verificada" for e in drive_events):
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.05)
                self.assertIn(pen_root, guard.watched_folders)
                scanned = [e for e in drive_events if e.kind == "verificada"][0]
                self.assertEqual(scanned.alerts, 1)
                self.assertTrue(events[0].is_detection)
                self.assertEqual(events[0].source, "pendrive")

                # Arquivo novo no pendrive: a guarda em tempo real aplica as regras.
                (pen_root / "abrir.hta").write_text("x", encoding="utf-8")
                deadline = time.monotonic() + 10
                while not any(e.result.path.name == "abrir.hta" for e in events):
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.05)
                live = [e for e in events if e.result.path.name == "abrir.hta"][0]
                self.assertTrue(live.is_suspicious)
                self.assertTrue(live.is_urgent)

                del drives[pen_root]
                guard._drive_monitor.poll()
                self.assertNotIn(pen_root, guard.watched_folders)
                self.assertEqual(drive_events[-1].kind, "removida")
            finally:
                guard.stop()


if __name__ == "__main__":
    unittest.main()
