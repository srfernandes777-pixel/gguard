import os
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from gguard import audit
from gguard.guard import RealTimeGuard
from gguard.schedule import (
    ScheduleConfig,
    Scheduler,
    last_slot,
    load_state,
    next_slot,
)
from gguard.service import EventReader, GuardService, ServiceOptions, ServicePaths, read_json

WEEKLY_SUNDAY_NOON = ScheduleConfig(True, "semanal", 6, 12, "pastas")
# 16/12/2026 é uma quarta-feira.
WEDNESDAY = datetime(2026, 12, 16, 16, 30)


def wait_until(predicate, timeout=20.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.1)
    return predicate()


class FakeObserver:
    def schedule(self, *args, **kwargs):
        return object()

    def unschedule(self, watch) -> None:
        pass

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass

    def join(self, timeout=None) -> None:
        pass


class SlotTests(unittest.TestCase):
    def test_weekly_slot_is_last_sunday_noon(self) -> None:
        self.assertEqual(last_slot(WEEKLY_SUNDAY_NOON, WEDNESDAY), datetime(2026, 12, 13, 12))
        self.assertEqual(next_slot(WEEKLY_SUNDAY_NOON, WEDNESDAY), datetime(2026, 12, 20, 12))
        sunday_morning = datetime(2026, 12, 20, 9)
        self.assertEqual(last_slot(WEEKLY_SUNDAY_NOON, sunday_morning), datetime(2026, 12, 13, 12))
        self.assertEqual(
            last_slot(WEEKLY_SUNDAY_NOON, datetime(2026, 12, 20, 12)), datetime(2026, 12, 20, 12)
        )

    def test_daily_slot(self) -> None:
        daily = ScheduleConfig(True, "diaria", 0, 18, "pastas")
        self.assertEqual(last_slot(daily, WEDNESDAY), datetime(2026, 12, 15, 18))
        self.assertEqual(next_slot(daily, WEDNESDAY), datetime(2026, 12, 16, 18))

    def test_bad_values_are_normalized_and_described(self) -> None:
        config = ScheduleConfig(True, "mensal", 9, 30, "lua").normalized()
        self.assertEqual((config.frequency, config.weekday, config.hour, config.scope),
                         ("semanal", 6, 23, "pastas"))
        self.assertEqual(WEEKLY_SUNDAY_NOON.describe(), "todo domingo às 12h · pastas vigiadas")
        self.assertEqual(
            ScheduleConfig(True, "semanal", 2, 9, "computador").describe(),
            "toda quarta às 09h · computador inteiro",
        )
        self.assertEqual(ScheduleConfig(enabled=False).describe(), "desligada")


class SchedulerTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "agenda.json"
        self.now = WEDNESDAY
        self.battery = False

    def scheduler(self) -> Scheduler:
        return Scheduler(self.path, clock=lambda: self.now, battery=lambda: self.battery)

    def test_first_time_waits_for_the_next_slot(self) -> None:
        scheduler = self.scheduler()
        self.assertFalse(scheduler.due(WEEKLY_SUNDAY_NOON))  # não dispara de surpresa
        self.assertIsNotNone(load_state(self.path).since)
        self.now = datetime(2026, 12, 20, 12, 1)
        self.assertTrue(self.scheduler().due(WEEKLY_SUNDAY_NOON))

    def test_missed_slot_runs_when_pc_comes_back_then_waits_a_week(self) -> None:
        self.scheduler().due(WEEKLY_SUNDAY_NOON)
        # PC desligado no domingo; ligou na segunda de manhã.
        self.now = datetime(2026, 12, 21, 8, 5)
        scheduler = self.scheduler()
        self.assertTrue(scheduler.due(WEEKLY_SUNDAY_NOON))
        status = scheduler.status(WEEKLY_SUNDAY_NOON)
        self.assertTrue(status["atrasada"])
        scheduler.mark_done("10 arquivo(s), 0 alerta(s), ~1 min")
        self.assertFalse(scheduler.due(WEEKLY_SUNDAY_NOON))
        status = self.scheduler().status(WEEKLY_SUNDAY_NOON)
        self.assertEqual(status["proxima"], "2026-12-27T12:00")
        self.assertEqual(status["resumo"], "10 arquivo(s), 0 alerta(s), ~1 min")
        self.assertFalse(status["atrasada"])

    def test_on_battery_waits_up_to_three_days(self) -> None:
        self.scheduler().due(WEEKLY_SUNDAY_NOON)
        self.battery = True
        self.now = datetime(2026, 12, 20, 13)
        self.assertFalse(self.scheduler().due(WEEKLY_SUNDAY_NOON))
        self.now = datetime(2026, 12, 23, 13)
        self.assertTrue(self.scheduler().due(WEEKLY_SUNDAY_NOON))

    def test_turning_off_and_on_starts_counting_again(self) -> None:
        self.scheduler().due(WEEKLY_SUNDAY_NOON)
        self.now += timedelta(days=30)
        off = ScheduleConfig(enabled=False)
        scheduler = self.scheduler()
        self.assertFalse(scheduler.due(off))
        self.assertIsNone(scheduler.status(off)["proxima"])
        self.assertFalse(scheduler.due(WEEKLY_SUNDAY_NOON))  # religou: espera o próximo

    def test_corrupted_state_file_is_ignored(self) -> None:
        self.path.write_text("{lixo", encoding="utf-8")
        self.assertFalse(self.scheduler().due(WEEKLY_SUNDAY_NOON))


@patch.dict(os.environ, {"APPDATA": "", "PROGRAMDATA": ""})  # sem pasta Inicializar real
class GuardScheduledScanTests(unittest.TestCase):
    def test_full_scan_alerts_with_its_own_source_and_counts_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            downloads = root / "Downloads"
            disk = root / "Disco"
            (downloads / "sub").mkdir(parents=True)
            (disk / "Programas").mkdir(parents=True)
            (disk / "node_modules").mkdir()
            (downloads / "foto.jpg").write_bytes(b"jpg")
            (downloads / "sub" / "boleto.pdf.exe").write_bytes(b"MZ")
            (disk / "Programas" / "KMSpico Activator.exe").write_bytes(b"MZ2")
            (disk / "Programas" / "leia.txt").write_bytes(b"texto")  # fora do filtro amplo
            (disk / "node_modules" / "crack.exe").write_bytes(b"MZ3")  # pasta ignorada
            events: list = []
            drives: list = []
            guard = RealTimeGuard(
                {},
                events.append,
                on_drive=drives.append,
                observer_factory=FakeObserver,
                watch_removable=False,
                initial_scan=False,
                drive_lister=lambda: {disk: "fixed"},
            )
            guard.start([downloads])
            try:
                folders_only = guard.run_scheduled_scan(whole=False)
                self.assertEqual(folders_only.analyzed_count, 2)
                self.assertEqual(folders_only.alerts, 1)
                events.clear()
                whole = guard.run_scheduled_scan(whole=True)
            finally:
                guard.stop()
            self.assertEqual(whole.analyzed_count, 3)
            self.assertEqual(
                sorted(event.result.path.name for event in events),
                ["KMSpico Activator.exe", "boleto.pdf.exe"],
            )
            self.assertTrue(all(event.source == "agendada" for event in events))
            self.assertEqual(drives[-1].kind, "verificacao-agendada")

    def test_cancel_stops_and_marks_report(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            for index in range(5):
                (folder / f"a{index}.exe").write_bytes(b"x")
            guard = RealTimeGuard(
                {}, None, observer_factory=FakeObserver, watch_removable=False,
                initial_scan=False,
            )
            guard.start([folder])
            cancel = threading.Event()
            cancel.set()
            try:
                event = guard.run_scheduled_scan(cancel=cancel)
            finally:
                guard.stop()
            assert event.report is not None
            self.assertTrue(event.report.cancelled)
            self.assertEqual(event.analyzed_count, 0)


@patch.dict(os.environ, {"APPDATA": "", "PROGRAMDATA": ""})
class ServiceScheduleTests(unittest.TestCase):
    def test_scan_now_command_runs_audits_and_updates_state(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            watched = root / "Downloads"
            watched.mkdir()
            (watched / "boleto.pdf.exe").write_bytes(b"MZ")
            paths = ServicePaths(root / "dados")
            service = GuardService(
                paths, lambda: ServiceOptions([watched], watch_removable=False)
            )
            thread = threading.Thread(target=service.run)
            thread.start()
            try:
                self.assertTrue(wait_until(lambda: (read_json(paths.state) or {}).get("rodando")))
                reader = EventReader(paths)
                reader.read_new()
                paths.command.write_text('{"id": "v1", "acao": "verificar"}', encoding="utf-8")

                def audited() -> bool:
                    entries = audit.read_entries(path=paths.audit)
                    return any(entry.action == "verificacao" for entry in entries)

                self.assertTrue(wait_until(audited))
                found: list[dict] = []
                self.assertTrue(
                    wait_until(
                        lambda: found.extend(
                            e for e in reader.read_new()
                            if e.get("acao") == "verificacao-agendada"
                        )
                        or bool(found)
                    )
                )
                self.assertEqual(found[0]["analisados"], 1)
                self.assertEqual(len(found[0]["alertas"]), 1)
                self.assertTrue(
                    wait_until(
                        lambda: ((read_json(paths.state) or {}).get("agendada") or {}).get(
                            "ultima"
                        )
                        is not None
                    )
                )
                entry = [
                    e for e in audit.read_entries(path=paths.audit) if e.action == "verificacao"
                ][-1]
                self.assertIn("Verificação manual: 1 arquivo(s), 1 alerta(s)", entry.line())
            finally:
                service.request_stop()
                thread.join(15)

    def test_due_schedule_starts_scan_only_once(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            watched = root / "Downloads"
            watched.mkdir()
            paths = ServicePaths(root / "dados")
            now = [WEDNESDAY]
            scheduler = Scheduler(paths.schedule, clock=lambda: now[0], battery=lambda: False)
            service = GuardService(
                paths,
                lambda: ServiceOptions([watched], watch_removable=False),
                scheduler=scheduler,
            )
            service._start_guard()
            try:
                self.assertFalse(service.maybe_run_schedule())  # 1ª vez: só começa a contar
                now[0] = datetime(2026, 12, 20, 12, 30)
                self.assertTrue(service.maybe_run_schedule())
                assert service._scan_thread is not None
                service._scan_thread.join(10)
                self.assertFalse(service.maybe_run_schedule())  # já feita
                self.assertIsNotNone(load_state(paths.schedule).last_run)
            finally:
                service._stop_guard()



@patch.dict(os.environ, {"APPDATA": "", "PROGRAMDATA": ""})
class IgnoredFoldersTests(unittest.TestCase):
    def test_ignored_folder_is_skipped_everywhere(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            downloads = Path(temp) / "Downloads"
            presets = downloads / "FL Studio" / "Presets"
            presets.mkdir(parents=True)
            (presets / "Crack Patcher.exe").write_bytes(b"MZ")
            (downloads / "KMSpico.exe").write_bytes(b"MZ")
            events: list = []
            guard = RealTimeGuard(
                {},
                events.append,
                observer_factory=FakeObserver,
                watch_removable=False,
                initial_scan=False,
                ignored_folders=[downloads / "FL Studio"],
            )
            guard.start([downloads])
            try:
                self.assertTrue(guard.is_ignored(presets / "Crack Patcher.exe"))
                self.assertFalse(guard.is_ignored(downloads / "KMSpico.exe"))
                self.assertFalse(guard.is_ignored(Path(temp) / "Downloads2" / "x.exe"))
                # Mesmo caminho escrito resolvido (como a guarda vê as pastas vigiadas).
                self.assertTrue(guard.is_ignored(presets.resolve() / "Crack Patcher.exe"))
                event = guard.run_scheduled_scan()
                guard.notify_path(presets / "Crack Patcher.exe")
                self.assertNotIn(presets / "Crack Patcher.exe", guard._pending)
                candidates = list(guard._initial_candidates(downloads))
            finally:
                guard.stop()
            self.assertEqual([e.result.path.name for e in events], ["KMSpico.exe"])
            self.assertEqual(event.analyzed_count, 1)
            self.assertEqual([p.name for p in candidates], ["KMSpico.exe"])


if __name__ == "__main__":
    unittest.main()
