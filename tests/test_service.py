import json
import os
import signal
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from gguard.models import FileScanResult, HeuristicFinding, ScanStatus
from gguard.service import (
    EVENTS_MAX_BYTES,
    EventReader,
    EventWriter,
    GuardService,
    InstanceLock,
    ServiceClient,
    ServiceOptions,
    ServicePaths,
    is_locked,
    launch_detached,
    read_json,
    result_from_dict,
    result_to_dict,
)


def wait_until(predicate, timeout=20.0, step=0.1) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(step)
    return predicate()


class PiecesTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.paths = ServicePaths(Path(temp.name))

    def test_lock_is_exclusive_and_released(self) -> None:
        first = InstanceLock(self.paths.lock)
        self.assertTrue(first.acquire())
        self.assertTrue(is_locked(self.paths.lock))
        self.assertFalse(InstanceLock(self.paths.lock).acquire())
        first.release()
        self.assertFalse(is_locked(self.paths.lock))

    def test_result_round_trip(self) -> None:
        result = FileScanResult(
            Path("C:/x/boleto.pdf.exe"),
            ScanStatus.SUSPICIOUS,
            sha256="a" * 64,
            findings=(HeuristicFinding("extensao-dupla", "alta", "Título", "Detalhe"),),
            origin="https://exemplo.test",
        )
        self.assertEqual(result_from_dict(json.loads(json.dumps(result_to_dict(result)))), result)

    def test_reader_gets_only_new_complete_lines_with_accents(self) -> None:
        writer = EventWriter(self.paths)
        reader = EventReader(self.paths)
        writer.write({"tipo": "arquivo", "texto": "ação €"})
        self.assertEqual([e["texto"] for e in reader.read_new()], ["ação €"])
        self.assertEqual(reader.read_new(), [])
        with self.paths.events.open("a", encoding="utf-8") as stream:
            stream.write('{"seq": 99, "tipo": "arq')  # linha ainda sendo escrita
        self.assertEqual(reader.read_new(), [])
        with self.paths.events.open("a", encoding="utf-8") as stream:
            stream.write('uivo"}\n')
        self.assertEqual([e["seq"] for e in reader.read_new()], [99])

    def test_reader_survives_rotation(self) -> None:
        writer = EventWriter(self.paths)
        reader = EventReader(self.paths)
        writer.write({"tipo": "x"})
        reader.read_new()
        writer.write({"tipo": "antes-da-rotacao", "lixo": "y" * (EVENTS_MAX_BYTES + 10)})
        writer.write({"tipo": "depois-da-rotacao"})
        kinds = [event["tipo"] for event in reader.read_new()]
        self.assertEqual(kinds, ["antes-da-rotacao", "depois-da-rotacao"])
        self.assertTrue(self.paths.old_events.exists())

    def test_sequence_continues_after_restart(self) -> None:
        EventWriter(self.paths).write({"tipo": "a"})
        self.assertEqual(EventWriter(self.paths).write({"tipo": "b"}), 2)

    def test_old_events_are_not_replayed(self) -> None:
        writer = EventWriter(self.paths)
        for _ in range(3):
            writer.write({"tipo": "a"})
        self.assertEqual(len(EventReader(self.paths, last_seq=2).read_new()), 1)


class InProcessServiceTests(unittest.TestCase):
    """O serviço numa thread: eventos, comandos, painel e desligamento limpo."""

    def test_service_writes_alerts_obeys_commands_and_stops_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            watched = root / "Downloads"
            watched.mkdir()
            paths = ServicePaths(root / "dados")
            panel_launches: list[int] = []
            service = GuardService(
                paths,
                lambda: ServiceOptions([watched], watch_removable=False),
                launch_panel=lambda: panel_launches.append(1),
            )
            codes: list[int] = []
            thread = threading.Thread(target=lambda: codes.append(service.run()))
            thread.start()
            try:
                self.assertTrue(wait_until(lambda: (read_json(paths.state) or {}).get("rodando")))
                self.assertTrue(is_locked(paths.lock))
                (watched / "KMSpico Activator.exe").write_bytes(b"x")
                reader = EventReader(paths)
                found: list[dict] = []
                self.assertTrue(
                    wait_until(
                        lambda: found.extend(
                            e for e in reader.read_new() if e.get("tipo") == "arquivo"
                        )
                        or bool(found)
                    )
                )
                self.assertEqual(found[0]["resultado"]["status"], "suspicious")
                # Sem painel aberto: o serviço pede para abrir um (logo após gravar).
                self.assertTrue(wait_until(lambda: panel_launches == [1], 5))

                # Uma segunda instância não sobe enquanto esta está viva.
                second = GuardService(paths, lambda: ServiceOptions([watched]))
                self.assertEqual(second.run(), 3)

                paths.command.write_text('{"id": "1", "acao": "parar"}', encoding="utf-8")
                thread.join(15)
            finally:
                service.request_stop()
                thread.join(15)
            self.assertEqual(codes, [0])
            self.assertFalse(is_locked(paths.lock))
            self.assertFalse(read_json(paths.state)["rodando"])


@unittest.skipIf(os.environ.get("GGUARD_SKIP_PROCESS_TESTS") == "1", "sem subprocessos")
class RealProcessTests(unittest.TestCase):
    """Serviço de verdade, em outro processo: o cenário de produção."""

    def test_client_starts_receives_recovers_and_stops_service(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            watched = root / "Downloads"
            watched.mkdir()
            data = root / "dados"
            settings = root / "config.ini"
            settings.write_text(
                f"[guard]\nfolders={watched.as_posix()}\nremovable=false\nwhole=false\n",
                encoding="utf-8",
            )
            paths = ServicePaths(data)
            panel = InstanceLock(paths.panel_lock)  # "painel aberto": serviço não abre outro
            self.assertTrue(panel.acquire())
            events: list = []
            processes: list = []

            def launcher(command):
                processes.append(launch_detached(command))
                return processes[-1]

            with patch.dict(os.environ, {"GGUARD_DATA_DIR": str(data)}):
                client = ServiceClient(
                    events.append,
                    lambda _event: None,
                    paths=paths,
                    settings_file=str(settings),
                    launcher=launcher,
                    start_timeout=30,
                )
                try:
                    client.start()
                    self.assertTrue(client.is_running)
                    # Também aparecem as pastas protegidas contra ransomware (Documentos…),
                    # que existem no Windows; o que importa é a pasta configurada.
                    self.assertIn(watched.resolve(), client.watched_folders)

                    (watched / "Teste.pdf.exe.bat").write_bytes(b"x")
                    self.assertTrue(
                        wait_until(lambda: client.poll() is None and bool(events), 30)
                    )
                    self.assertTrue(events[0].is_suspicious)

                    # Derruba o serviço à força: o cliente percebe e reinicia.
                    old_pid = int(read_json(paths.state)["pid"])
                    hard_kill = getattr(signal, "SIGKILL", signal.SIGTERM)
                    os.kill(old_pid, hard_kill)
                    self.assertTrue(wait_until(lambda: not is_locked(paths.lock), 15))
                    message = client.poll()
                    self.assertIn("reiniciada", message or "")
                    self.assertTrue(
                        wait_until(
                            lambda: client.check().alive
                            and int(client.status.state.get("pid", 0)) != old_pid,
                            30,
                        )
                    )
                finally:
                    client.stop()
                    for process in processes:
                        process.wait(15)
                    panel.release()  # Windows: soltar antes de apagar a pasta
            self.assertFalse(is_locked(paths.lock))
            self.assertEqual(len(processes), 2)  # o original e o reiniciado



class ProcessSerializationTests(unittest.TestCase):
    def test_ransomware_event_keeps_processes_across_processes(self) -> None:
        from gguard.service import event_to_objects

        data = {
            "seq": 1,
            "t": "2026-12-16T14:00:00",
            "tipo": "arquivo",
            "fonte": "guarda",
            "resultado": {
                "path": "C:/Users/x/Documents",
                "status": "suspicious",
                "findings": [
                    {"rule": "ransomware", "severity": "alta", "title": "t", "detail": "d"}
                ],
            },
            "processos": [
                {"pid": 7, "name": "cifrador.exe", "exe": "C:/t/c.exe", "written_per_second": 1.0}
            ],
        }
        event = event_to_objects(json.loads(json.dumps(data)))
        self.assertTrue(event.is_ransomware)
        self.assertEqual(event.processes[0].pid, 7)
        self.assertTrue(event.is_urgent)


class PanelLaunchRightAfterBootTests(unittest.TestCase):
    def test_first_alert_opens_panel_even_right_after_boot(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            launches: list[int] = []
            service = GuardService(
                ServicePaths(Path(temp_dir)),
                lambda: ServiceOptions([]),
                launch_panel=lambda: launches.append(1),
            )
            # Relógio monotônico do Windows conta desde o boot: 5 s após ligar o PC.
            with patch("gguard.service.time.monotonic", return_value=5.0):
                service._maybe_launch_panel()
                service._maybe_launch_panel()  # segundo alerta logo depois: espera
            self.assertEqual(launches, [1])


if __name__ == "__main__":
    unittest.main()
