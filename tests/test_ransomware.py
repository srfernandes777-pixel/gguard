import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from gguard import audit
from gguard.guard import RealTimeGuard
from gguard.quarantine import Quarantine, TrustedHashes
from gguard.ransomware import (
    CANARY_TEXT,
    CanaryManager,
    RansomwareDetector,
    SuspectProcess,
    appended_extension,
    is_ransom_note,
    shannon_entropy,
    terminate_process,
    top_writing_processes,
)

TEXT = ("Relatório mensal de vendas, região sul, linha de produtos.\n" * 400).encode()
FAKE_SUSPECT = SuspectProcess(
    4242, "cifrador.exe", r"C:\Users\x\AppData\Local\Temp\cifrador.exe", 9e6
)


def wait_until(predicate, timeout=10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()


class RulesTests(unittest.TestCase):
    def test_entropy(self) -> None:
        self.assertLess(shannon_entropy(TEXT), 5)
        self.assertGreater(shannon_entropy(os.urandom(8192)), 7.8)

    def test_ransom_notes(self) -> None:
        for name in (
            "HOW_TO_DECRYPT_FILES.txt",
            "_readme.txt",
            "COMO_RECUPERAR_ARQUIVOS.txt",
            "restore-my-files.html",
            "!!!READ_ME!!!.txt",
            "Decrypt-Instructions.hta",
        ):
            self.assertTrue(is_ransom_note(name), name)
        for name in (
            "README.md",
            "readme.txt",
            "How to install.txt",
            "Recover photos guide.pdf",
            "Relatório.docx",
            "notas.txt",
        ):
            self.assertFalse(is_ransom_note(name), name)

    def test_appended_extension(self) -> None:
        folder = Path("C:/docs")
        self.assertEqual(
            appended_extension(folder / "foto.jpg", folder / "foto.jpg.locked"), ".locked"
        )
        self.assertEqual(
            appended_extension(folder / "a.docx", folder / "a.docx.id-8A2F.[x@y].wncry"),
            ".id-8a2f.[x@y].wncry",
        )
        self.assertIsNone(appended_extension(folder / "a.docx", folder / "a.docx.bak"))
        self.assertIsNone(appended_extension(folder / "a.txt", folder / "a.txt.zip"))
        self.assertIsNone(appended_extension(folder / "a.txt", folder / "b.txt"))
        self.assertIsNone(appended_extension(folder / "a.txt", Path("D:/a.txt.locked")))


class DetectorTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.now = 1000.0
        self.alerts: list = []
        self.detector = RansomwareDetector(
            self.alerts.append, find_suspects=lambda: [FAKE_SUSPECT], clock=lambda: self.now
        )

    def settle(self) -> None:
        time.sleep(0.2)  # a entrega do alerta roda numa thread à parte

    def rename_many(self, count: int, extension: str = ".locked") -> None:
        for index in range(count):
            source = self.root / f"doc{index}.docx"
            self.detector.observe(
                "moved", self.root, source, source.with_name(source.name + extension)
            )
            self.now += 0.5

    def test_appended_extensions_trigger(self) -> None:
        self.rename_many(6)
        self.settle()
        self.assertEqual(len(self.alerts), 1)
        alert = self.alerts[0]
        self.assertIn(".locked", alert.reasons[0])
        self.assertEqual(alert.suspects, (FAKE_SUSPECT,))
        self.assertIn("cifrador.exe", alert.detail())

    def test_below_threshold_or_slow_is_quiet(self) -> None:
        self.rename_many(5)
        self.settle()
        self.assertEqual(self.alerts, [])
        self.now += 120  # janela de 30 s já passou
        self.rename_many(5)
        self.settle()
        self.assertEqual(self.alerts, [])

    def test_text_files_turning_random_trigger(self) -> None:
        for index in range(6):
            target = self.root / f"planilha{index}.csv"
            target.write_bytes(os.urandom(8192))
            self.detector.observe("modified", self.root, target)
        self.settle()
        self.assertEqual(len(self.alerts), 1)
        self.assertIn("embaralhado", self.alerts[0].reasons[0])

    def test_cooldown_avoids_alert_storm(self) -> None:
        self.rename_many(30)
        self.settle()
        self.assertEqual(len(self.alerts), 1)

    def test_ransom_note_triggers_immediately(self) -> None:
        self.detector.observe("created", self.root, self.root / "COMO_RECUPERAR_ARQUIVOS.txt")
        self.settle()
        self.assertEqual(len(self.alerts), 1)

    def test_canary(self) -> None:
        canary = self.root / "!gguard-isca.docx"
        canary.write_bytes(CANARY_TEXT.encode())
        self.detector.set_canaries([canary])
        self.detector.observe("created", self.root, canary)  # criação: normal
        self.detector.observe("modified", self.root, canary)  # só atributo: ignora
        self.settle()
        self.assertEqual(self.alerts, [])
        canary.write_bytes(os.urandom(4096))  # conteúdo trocado: ransomware
        self.detector.observe("modified", self.root, canary)
        self.settle()
        self.assertEqual(len(self.alerts), 1)
        self.now += 10
        self.detector.observe("deleted", self.root, canary)
        self.settle()
        self.assertEqual(len(self.alerts), 2)


class FalsePositiveTests(unittest.TestCase):
    """Coisas normais do dia a dia que NÃO podem virar alerta de ransomware."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.alerts: list = []
        self.detector = RansomwareDetector(self.alerts.append, find_suspects=lambda: [])

    def tearDown(self) -> None:
        time.sleep(0.15)
        self.assertEqual(self.alerts, [])

    def test_unzipping_many_files(self) -> None:
        for index in range(300):
            self.detector.observe("created", self.root, self.root / f"arquivo{index}.txt")

    def test_git_checkout_rewriting_source_files(self) -> None:
        for index in range(200):
            target = self.root / f"modulo{index}.py"
            target.write_bytes(TEXT)
            self.detector.observe("modified", self.root, target)

    def test_compressing_and_backups(self) -> None:
        for index in range(50):
            source = self.root / f"relatorio{index}.txt"
            for extra in (".zip", ".bak", ".7z", ".old"):
                self.detector.observe(
                    "moved", self.root, source, source.with_name(source.name + extra)
                )

    def test_editing_photos_and_videos(self) -> None:
        for index in range(50):
            target = self.root / f"foto{index}.jpg"
            target.write_bytes(os.urandom(8192))  # JPEG já é “aleatório”: não conta
            self.detector.observe("modified", self.root, target)

    def test_renaming_files_normally(self) -> None:
        for index in range(50):
            self.detector.observe(
                "moved",
                self.root,
                self.root / f"IMG_{index}.jpg",
                self.root / f"Férias {index}.jpg",
            )


class EndToEndTests(unittest.TestCase):
    """Guarda real + monitor real de arquivos + “ransomware” simulado."""

    def make_guard(self, folder: Path, events: list, canaries: CanaryManager | None = None):
        guard = RealTimeGuard(
            {},
            events.append,
            settle_seconds=0.3,
            ransomware_protection=True,
            canaries=canaries,
            suspect_finder=lambda: [FAKE_SUSPECT],
        )
        guard.start([folder])
        self.addCleanup(guard.stop)
        return guard

    def test_simulated_ransomware_is_caught(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir).resolve()
            for index in range(10):
                (folder / f"contrato{index}.txt").write_bytes(TEXT)
            events: list = []
            self.make_guard(folder, events)
            time.sleep(0.5)
            for index in range(10):  # “cifra” e renomeia, como um ransomware
                original = folder / f"contrato{index}.txt"
                original.write_bytes(os.urandom(len(TEXT)))
                original.rename(original.with_name(original.name + ".locked"))
            (folder / "COMO_RECUPERAR_ARQUIVOS.txt").write_text("pague", encoding="utf-8")
            self.assertTrue(wait_until(lambda: any(e.is_ransomware for e in events)))
            alert = next(e for e in events if e.is_ransomware)
            self.assertTrue(alert.is_urgent)
            self.assertEqual(alert.processes, (FAKE_SUSPECT,))
            self.assertEqual(alert.result.path, folder)

    def test_canaries_are_created_hidden_and_detect_rename(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir).resolve() / "Documentos"
            folder.mkdir()
            manager = CanaryManager(Path(temp_dir) / "iscas.json")
            events: list = []
            self.make_guard(folder, events, canaries=manager)
            canaries = manager.known()
            self.assertEqual(len(canaries), 3)
            self.assertTrue(all(path.exists() for path in canaries))
            time.sleep(1.0)
            self.assertEqual([e for e in events if e.is_ransomware], [])  # criação não alerta
            canaries[0].rename(canaries[0].with_name(canaries[0].name + ".crypt"))
            self.assertTrue(wait_until(lambda: any(e.is_ransomware for e in events)))
            self.assertEqual(manager.remove_all(), 2)  # a renomeada já não está no lugar

    def test_protected_only_folder_is_watched_but_not_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir).resolve()
            downloads, pictures = root / "Downloads", root / "Pictures"
            downloads.mkdir()
            pictures.mkdir()
            events: list = []
            guard = RealTimeGuard(
                {},
                events.append,
                settle_seconds=0.3,
                ransomware_protection=True,
                protected_folders=[pictures],
                suspect_finder=lambda: [],
            )
            guard.start([downloads])
            self.addCleanup(guard.stop)
            self.assertEqual(guard.protected_only_folders, [pictures])
            (pictures / "crack.exe").write_bytes(b"x")  # não é analisado em Imagens…
            (downloads / "crack.exe").write_bytes(b"x")  # …mas em Downloads sim
            self.assertTrue(wait_until(lambda: any(e.is_alert for e in events)))
            time.sleep(1.0)
            self.assertEqual([e.result.path.parent for e in events if e.is_alert], [downloads])
            for index in range(8):
                (pictures / f"f{index}.png").write_bytes(b"x")
                (pictures / f"f{index}.png").rename(pictures / f"f{index}.png.enc")
            self.assertTrue(wait_until(lambda: any(e.is_ransomware for e in events)))


class ProcessTests(unittest.TestCase):
    def test_finds_the_process_writing_the_most(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            script = (
                "import os, sys, time\n"
                "end = time.time() + 4\n"
                "with open(sys.argv[1], 'wb') as f:\n"
                "    while time.time() < end:\n"
                "        f.write(os.urandom(1 << 20)); f.flush(); os.fsync(f.fileno())\n"
            )
            writer = subprocess.Popen([sys.executable, "-c", script, str(Path(temp_dir) / "x")])
            try:
                time.sleep(0.8)
                suspects = top_writing_processes(sample_seconds=1.0, limit=5)
            finally:
                writer.kill()
                writer.wait(10)  # Windows: o arquivo precisa estar fechado antes de apagar
            self.assertIn(writer.pid, [suspect.pid for suspect in suspects])

    def test_terminate_process(self) -> None:
        sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        self.assertTrue(terminate_process(sleeper.pid).startswith("encerrado"))
        sleeper.wait(5)
        self.assertIn("já tinha terminado", terminate_process(sleeper.pid))
        self.assertTrue(terminate_process(os.getpid()).startswith("recusado"))


class AuditTests(unittest.TestCase):
    def test_actions_and_alerts_are_audited_with_reasons(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            data = Path(temp_dir)
            log = data / "auditoria.jsonl"
            target = data / "boleto.pdf.exe"
            target.write_bytes(b"conteudo")
            quarantine = Quarantine(data / "quarentena")
            entry = quarantine.isolate(target, "Suspeito: Extensão dupla")
            quarantine.restore(entry.identifier)
            TrustedHashes(data / "confiaveis.json").add(entry.sha256)
            quarantine.isolate(target, "de novo")
            quarantine.delete(quarantine.entries()[0].identifier)

            events: list = []
            guard = RealTimeGuard(
                {}, events.append, settle_seconds=0.2, detection_log=data / "deteccoes.jsonl"
            )
            watched = data / "Downloads"
            watched.mkdir()
            guard.start([watched])
            (watched / "KMSpico Activator.exe").write_bytes(b"x")
            self.assertTrue(wait_until(lambda: any(e.is_alert for e in events)))
            guard.stop()

            actions = [item.action for item in audit.read_entries(path=log)]
            self.assertEqual(
                list(reversed(actions)),
                ["isolar", "restaurar", "confiar", "isolar", "excluir", "alerta"],
            )
            alert = audit.read_entries(path=log)[0]
            self.assertEqual(alert.raw["motivo"]["tipo"], "heuristica")
            self.assertIn("nome-suspeito", alert.raw["motivo"]["regras"])
            self.assertEqual(alert.source, "guarda")
            self.assertIn("Alerta", alert.line())

    def test_corrupted_lines_are_ignored_and_failures_never_raise(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            log = Path(temp_dir) / "auditoria.jsonl"
            log.write_text("lixo\n" + json.dumps({"acao": "isolar"}) + "\n", encoding="utf-8")
            self.assertEqual([e.action for e in audit.read_entries(path=log)], ["isolar"])
            blocker = Path(temp_dir) / "arquivo"
            blocker.write_text("x", encoding="utf-8")
            audit.record("isolar", path=blocker / "auditoria.jsonl")  # pasta impossível

    def test_concurrent_writers(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            log = Path(temp_dir) / "auditoria.jsonl"
            threads = [
                threading.Thread(
                    target=lambda: [audit.record("alerta", path=log) for _ in range(50)]
                )
                for _ in range(4)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(len(audit.read_entries(limit=0, path=log)), 200)


if __name__ == "__main__":
    unittest.main()
