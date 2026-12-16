import hashlib
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from gguard import audit, integrity
from gguard.quarantine import (
    Quarantine,
    QuarantineError,
    TrustedHashes,
    run_integrity_check,
)

DIGEST = hashlib.sha256(b"meu programa").hexdigest()


class IntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.data = Path(temp.name)
        integrity.forget_cached_keys()
        self.addCleanup(integrity.forget_cached_keys)

    def trusted(self) -> TrustedHashes:
        return TrustedHashes(self.data / "confiaveis.json")

    def test_sign_and_verify(self) -> None:
        signature = integrity.sign({"a": 1, "b": [2, 3]}, self.data)
        self.assertTrue(integrity.verify({"b": [2, 3], "a": 1}, signature, self.data))
        self.assertFalse(integrity.verify({"a": 2, "b": [2, 3]}, signature, self.data))
        self.assertFalse(integrity.verify({"a": 1}, None, self.data))

    def test_new_installation_signs_and_activates(self) -> None:
        self.assertEqual(run_integrity_check(self.data), [])
        self.assertTrue(integrity.migrated(self.data))
        self.trusted().add(DIGEST)
        self.assertTrue(self.trusted().contains(DIGEST))
        self.assertEqual(run_integrity_check(self.data), [])

    def test_edited_trusted_list_is_ignored_and_reported(self) -> None:
        run_integrity_check(self.data)
        self.trusted().add(DIGEST)
        path = self.data / "confiaveis.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["sha256"].append("b" * 64)  # alguém “confia” num vírus por fora
        path.write_text(json.dumps(data), encoding="utf-8")
        trusted = self.trusted()
        self.assertFalse(trusted.contains("b" * 64))
        self.assertFalse(trusted.contains(DIGEST))  # a lista inteira deixa de valer
        self.assertTrue(trusted.tampered)
        problems = run_integrity_check(self.data)
        self.assertEqual(len(problems), 1)
        self.assertIn("confiáveis", problems[0])
        actions = [entry.action for entry in audit.read_entries(path=self.data / "auditoria.jsonl")]
        self.assertIn("integridade", actions)

    def test_signature_removed_after_activation_counts_as_tampering(self) -> None:
        run_integrity_check(self.data)
        (self.data / "confiaveis.json").write_text(
            json.dumps({"sha256": ["c" * 64]}), encoding="utf-8"
        )
        self.assertFalse(self.trusted().contains("c" * 64))

    def test_legacy_data_is_migrated_once(self) -> None:
        (self.data / "confiaveis.json").write_text(
            json.dumps({"sha256": [DIGEST]}), encoding="utf-8"
        )
        quarantine = self.data / "quarentena"
        quarantine.mkdir()
        legacy = {
            "identifier": "abc123",
            "original_path": str(self.data / "a.exe"),
            "sha256": "d" * 64,
            "size": 1,
            "quarantined_at": "2026-12-15T10:00:00",
            "reason": "teste",
        }
        (quarantine / "abc123.json").write_text(json.dumps(legacy), encoding="utf-8")
        (quarantine / "abc123.gquar").write_bytes(b"x")
        self.assertEqual(run_integrity_check(self.data), [])
        self.assertTrue(self.trusted().contains(DIGEST))  # continua confiável
        meta = json.loads((quarantine / "abc123.json").read_text(encoding="utf-8"))
        self.assertIn("assinatura", meta)
        self.assertFalse(Quarantine(quarantine).entries()[0].tampered)

    def test_changed_restore_destination_is_refused(self) -> None:
        run_integrity_check(self.data)
        target = self.data / "Downloads" / "nota.exe"
        target.parent.mkdir()
        target.write_bytes(b"virus de teste")
        quarantine = Quarantine(self.data / "quarentena")
        entry = quarantine.isolate(target, "Suspeito")
        meta_path = self.data / "quarentena" / f"{entry.identifier}.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        startup = self.data / "Start Menu" / "Programs" / "Startup" / "nota.exe"
        meta["original_path"] = str(startup)  # manda “restaurar” para Inicializar
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        tampered = Quarantine(self.data / "quarentena").get(entry.identifier)
        self.assertTrue(tampered.tampered)
        with self.assertRaises(QuarantineError) as raised:
            Quarantine(self.data / "quarentena").restore(entry.identifier)
        self.assertIn("alterados fora do GGUARD", str(raised.exception))
        self.assertFalse(startup.exists())
        self.assertIn("quarentena", run_integrity_check(self.data)[0])
        Quarantine(self.data / "quarentena").delete(entry.identifier)  # excluir continua permitido
        self.assertEqual(Quarantine(self.data / "quarentena").entries(), [])

    def test_deleted_key_blocks_and_reports(self) -> None:
        run_integrity_check(self.data)
        self.trusted().add(DIGEST)
        integrity.key_path(self.data).unlink()
        integrity.forget_cached_keys()
        self.assertFalse(self.trusted().contains(DIGEST))
        problems = run_integrity_check(self.data)
        self.assertTrue(any("apagada" in problem for problem in problems))

    def test_unreadable_key_is_not_silently_replaced(self) -> None:
        integrity.key_path(self.data).write_bytes(b"lixo-que-nao-e-chave")
        integrity.forget_cached_keys()
        self.assertIsNone(integrity.load_key(self.data))
        self.assertEqual(integrity.key_path(self.data).read_bytes(), b"lixo-que-nao-e-chave")
        problems = run_integrity_check(self.data)
        self.assertTrue(any("não pôde ser aberta" in problem for problem in problems))

    def test_concurrent_first_use_creates_a_single_key(self) -> None:
        keys: list = []
        threads = [
            threading.Thread(target=lambda: keys.append(integrity.load_key(self.data)))
            for _ in range(8)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(set(keys)), 1)


class ServiceIntegrityTests(unittest.TestCase):
    def test_service_reports_problems_in_its_state(self) -> None:
        from gguard.service import GuardService, ServiceOptions, ServicePaths, read_json

        with tempfile.TemporaryDirectory() as temp_dir:
            data = Path(temp_dir) / "dados"
            integrity.forget_cached_keys()
            run_integrity_check(data)
            TrustedHashes(data / "confiaveis.json").add(DIGEST)
            (data / "confiaveis.json").write_text(
                json.dumps({"sha256": ["e" * 64]}), encoding="utf-8"
            )
            watched = Path(temp_dir) / "Downloads"
            watched.mkdir()
            service = GuardService(
                ServicePaths(data),
                lambda: ServiceOptions([watched], watch_removable=False, processes=False),
            )
            thread = threading.Thread(target=service.run)
            thread.start()
            try:
                deadline = time.monotonic() + 10
                state = {}
                while time.monotonic() < deadline:
                    state = read_json(data / "guarda-estado.json") or {}
                    if state.get("rodando"):
                        break
                    time.sleep(0.05)
                self.assertTrue(state.get("integridade"))
            finally:
                service.request_stop()
                thread.join(10)


if __name__ == "__main__":
    unittest.main()
