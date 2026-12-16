import hashlib
import io
import os
import tempfile
import threading
import unittest
import urllib.error
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from gguard import audit
from gguard.feeds import (
    EMPTY_SHA256,
    FeedDatabase,
    FeedEntry,
    FeedError,
    FeedUpdater,
    SignatureBook,
    _allowed_url,
    delete_auth_key,
    download,
    export_url,
    iter_file_entries,
    load_auth_key,
    parse_lines,
    save_auth_key,
)
from gguard.models import ScanStatus
from gguard.scanner import scan_path

KEY = "abcdef0123456789abcdef0123456789abcdef01234567"
MALWARE_BYTES = b"conteudo de teste que finge ser malware"
MALWARE_SHA = hashlib.sha256(MALWARE_BYTES).hexdigest()
OTHER_SHA = "b" * 64

RECENT_CSV = f"""################################################################
# MalwareBazaar recent malware samples (CSV)                   #
# Last updated: 2026-12-16 10:00:00 UTC                        #
################################################################
#
# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess","mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"
"2026-12-16 09:58:01", "{MALWARE_SHA}", "0123", "4567", "abuse_ch", "fatura.exe", "exe", "application/x-dosexec", "AgentTesla", "n/a", "61.2", "x", "y", "z"
"2026-12-16 09:57:00", "{OTHER_SHA}", "0123", "4567", "anon", "doc.js", "js", "text/plain", "n/a", "n/a", "n/a", "n/a", "n/a", "n/a"
"2026-12-16 09:56:00", "{EMPTY_SHA256}", "0", "0", "anon", "vazio", "unknown", "x", "n/a", "n/a", "n/a", "n/a", "n/a", "n/a"
# Number of entries: 3
"""  # noqa: E501 (cópia fiel do formato do MalwareBazaar)

FULL_TXT = f"""# MalwareBazaar full SHA256 dump
# Last updated: 2026-12-16
{"c" * 64}
{"D" * 64}

{MALWARE_SHA}
"""


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def fake_opener(payload: bytes, seen: list | None = None):
    def opener(request, timeout):
        if seen is not None:
            seen.append(request)
        return FakeResponse(payload)

    return opener


class ParseTests(unittest.TestCase):
    def test_recent_csv_reads_hash_family_and_type(self) -> None:
        entries = list(parse_lines(RECENT_CSV.splitlines()))
        self.assertEqual([entry.sha256 for entry in entries][:2], [MALWARE_SHA, OTHER_SHA])
        self.assertEqual(entries[0].family, "AgentTesla")
        self.assertEqual(entries[0].file_type, "exe")
        self.assertEqual(entries[0].first_seen, "2026-12-16 09:58:01")
        self.assertIsNone(entries[1].family)  # "n/a" não vira nome de família

    def test_plain_text_one_hash_per_line(self) -> None:
        entries = list(parse_lines(FULL_TXT.splitlines()))
        self.assertEqual(
            [entry.sha256 for entry in entries], ["c" * 64, "d" * 64, MALWARE_SHA]
        )

    def test_html_answer_is_an_error_not_an_empty_list(self) -> None:
        with self.assertRaises(FeedError) as caught:
            list(parse_lines(["<!DOCTYPE html>", "<html>login</html>"]))
        self.assertIn("HTML", str(caught.exception))

    def test_json_error_about_key(self) -> None:
        with self.assertRaises(FeedError) as caught:
            list(parse_lines(['{"query_status": "unknown_auth_key"}']))
        self.assertIn("chave", str(caught.exception))

    def test_zip_with_txt_inside(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sha256_full.txt.zip"
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("full_sha256.txt", FULL_TXT)
            entries = list(iter_file_entries(path))
        self.assertEqual(len(entries), 3)

    def test_zip_without_lists_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "estranho.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("programa.exe", b"MZ")
            with self.assertRaises(FeedError):
                list(iter_file_entries(path))


class DatabaseTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.database = FeedDatabase(self.folder / "feed.sqlite3")
        self.addCleanup(self.database.close)

    def test_add_and_lookup_builds_signature_record(self) -> None:
        received = self.database.add_entries(parse_lines(RECENT_CSV.splitlines()), "teste")
        self.assertEqual(received, 2)  # o SHA de arquivo vazio é descartado
        self.assertEqual(len(self.database), 2)
        record = self.database.lookup(MALWARE_SHA.upper())
        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record.name, "AgentTesla (MalwareBazaar)")
        self.assertEqual(record.source, "MalwareBazaar (abuse.ch)")
        self.assertEqual(record.reviewed_at, "2026-12-16")
        self.assertIn(MALWARE_SHA, record.source_url or "")
        self.assertIsNone(self.database.lookup(EMPTY_SHA256))
        generic = self.database.lookup(OTHER_SHA)
        assert generic is not None
        self.assertEqual(generic.name, "Malware conhecido (MalwareBazaar)")

    def test_later_list_without_family_keeps_the_known_family(self) -> None:
        self.database.add_entries([FeedEntry(MALWARE_SHA, family="AgentTesla")], "a")
        self.database.add_entries([FeedEntry(MALWARE_SHA)], "b")
        record = self.database.lookup(MALWARE_SHA)
        assert record is not None
        self.assertTrue(record.name.startswith("AgentTesla"))

    def test_empty_list_changes_nothing(self) -> None:
        self.database.add_entries([FeedEntry(OTHER_SHA)], "a")
        with self.assertRaises(FeedError):
            self.database.add_entries([FeedEntry(EMPTY_SHA256)], "b")
        self.assertEqual(len(self.database), 1)

    def test_broken_list_midway_rolls_back(self) -> None:
        def entries():
            yield FeedEntry("e" * 64)
            raise FeedError("quebrou no meio")

        with self.assertRaises(FeedError):
            self.database.add_entries(entries(), "a")
        self.assertEqual(len(self.database), 0)

    def test_unavailable_database_never_breaks_lookup(self) -> None:
        blocker = self.folder / "arquivo"
        blocker.write_text("x")
        broken = FeedDatabase(blocker / "sub" / "feed.sqlite3")
        self.assertIsNone(broken.lookup(MALWARE_SHA))
        self.assertEqual(len(broken), 0)


class SignatureBookTests(unittest.TestCase):
    def test_scan_finds_file_listed_online(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            database = FeedDatabase(folder / "feed.sqlite3")
            database.add_entries(parse_lines(RECENT_CSV.splitlines()), "teste")
            sample = folder / "amostras" / "fatura.exe"
            sample.parent.mkdir()
            sample.write_bytes(MALWARE_BYTES)
            book = SignatureBook({}, database)
            report = scan_path(sample.parent, book)
            database.close()  # Windows: fechar antes de apagar a pasta
        self.assertEqual(report.results[0].status, ScanStatus.MATCH)
        self.assertEqual(report.results[0].signature_name, "AgentTesla (MalwareBazaar)")

    def test_local_signature_wins_and_garbage_keys_are_ignored(self) -> None:
        from gguard.signatures import SignatureRecord

        local = SignatureRecord("local", "Local", "d", "s", (OTHER_SHA,), "2026-01-01", 1)
        database = FeedDatabase(Path(tempfile.mkdtemp()) / "feed.sqlite3")
        self.addCleanup(database.close)
        database.add_entries([FeedEntry(OTHER_SHA, family="Outro")], "a")
        book = SignatureBook({OTHER_SHA: local}, database)
        self.assertIs(book.get(OTHER_SHA), local)
        self.assertIsNone(book.get("nao-e-hash"))
        self.assertNotIn("c" * 64, book)


class KeyTests(unittest.TestCase):
    def test_roundtrip_and_delete(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            self.assertIsNone(load_auth_key(folder))
            save_auth_key(f"  {KEY}\n", folder)
            self.assertEqual(load_auth_key(folder), KEY)
            raw = (folder / "chave-abusech.bin").read_bytes()
            if os.name == "nt":
                self.assertNotIn(KEY.encode(), raw)  # protegida pelo DPAPI
            delete_auth_key(folder)
            self.assertIsNone(load_auth_key(folder))
            delete_auth_key(folder)  # apagar de novo não dá erro

    def test_invalid_key_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            for bad in ("", "curta", "tem espaço no meio da chave 123456", "a/b" * 10):
                with self.assertRaises(FeedError):
                    save_auth_key(bad, Path(temp))


class DownloadTests(unittest.TestCase):
    def test_url_has_key_in_path_and_only_abuse_ch_is_allowed(self) -> None:
        url = export_url(KEY, "recent.csv")
        self.assertEqual(url, f"https://mb-api.abuse.ch/v2/files/exports/{KEY}/recent.csv")
        self.assertTrue(_allowed_url(url))
        self.assertFalse(_allowed_url("http://mb-api.abuse.ch/x"))
        self.assertFalse(_allowed_url("https://abuse.ch.evil.com/x"))
        self.assertFalse(_allowed_url("https://evilabuse.ch/x"))

    def test_http_errors_become_friendly_messages_without_the_key(self) -> None:
        cases = {403: "recusou a chave", 410: "não existe mais", 429: "HTTP 429"}
        for code, expected in cases.items():

            def opener(request, timeout, code=code):
                raise urllib.error.HTTPError(request.full_url, code, "x", {}, None)

            with tempfile.TemporaryDirectory() as temp, self.assertRaises(FeedError) as caught:
                download(KEY, "recent.csv", Path(temp) / "x", opener=opener)
            self.assertIn(expected, str(caught.exception))
            self.assertNotIn(KEY, str(caught.exception))

    def test_403_from_proxy_or_cloudflare_is_not_blamed_on_the_key(self) -> None:
        bodies = {
            b"<html><body>Acesso bloqueado pela politica da empresa</body></html>": "rede/proxy",
            b"<!DOCTYPE html><title>Attention Required! | Cloudflare</title>": "Cloudflare",
            f'{{"query_status": "unknown_auth_key {KEY}"}}'.encode(): "recusou a chave",
            b'{"status": 403, "message": "Email address not confirmed"}': "confirmar o seu e-mail",
        }
        for body, expected in bodies.items():

            def opener(request, timeout, body=body):
                raise urllib.error.HTTPError(request.full_url, 403, "x", {}, io.BytesIO(body))

            with tempfile.TemporaryDirectory() as temp, self.assertRaises(FeedError) as caught:
                download(KEY, "recent.csv", Path(temp) / "x", opener=opener)
            self.assertIn(expected, str(caught.exception))
            self.assertNotIn(KEY, str(caught.exception))

    def test_network_error_message_is_redacted(self) -> None:
        def opener(request, timeout):
            raise urllib.error.URLError(f"falhou em {request.full_url}")

        with tempfile.TemporaryDirectory() as temp, self.assertRaises(FeedError) as caught:
            download(KEY, "recent.csv", Path(temp) / "x", opener=opener)
        self.assertNotIn(KEY, str(caught.exception))
        self.assertIn("***", str(caught.exception))

    def test_cancel_stops_download(self) -> None:
        cancel = threading.Event()
        cancel.set()
        with tempfile.TemporaryDirectory() as temp, self.assertRaises(FeedError):
            download(
                KEY, "recent.csv", Path(temp) / "x", opener=fake_opener(b"x" * 10), cancel=cancel
            )


class UpdaterTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.database = FeedDatabase(self.folder / "feed.sqlite3")
        self.addCleanup(self.database.close)
        self.now = 1_000_000.0

    def updater(self, payload: bytes = RECENT_CSV.encode(), seen=None) -> FeedUpdater:
        return FeedUpdater(
            self.database,
            folder=self.folder,
            opener=fake_opener(payload, seen),
            clock=lambda: self.now,
        )

    def test_without_key_it_explains_where_to_get_one(self) -> None:
        updater = self.updater()
        self.assertFalse(updater.due())
        with self.assertRaises(FeedError) as caught:
            updater.update()
        self.assertIn("auth.abuse.ch", str(caught.exception))

    def test_recent_update_then_waits_six_hours(self) -> None:
        save_auth_key(KEY, self.folder)
        seen: list = []
        updater = self.updater(seen=seen)
        self.assertTrue(updater.due())
        result = updater.update()
        self.assertEqual((result.kind, result.received, result.total), ("recente", 2, 2))
        self.assertTrue(seen[0].full_url.endswith("/recent.csv"))
        self.assertIn("lista recente", result.describe().lower())
        self.assertFalse(updater.due())
        self.now += 6 * 3600
        self.assertTrue(updater.due())
        status = self.database.status(self.folder)
        self.assertEqual(status.count, 2)
        self.assertTrue(status.has_key)
        self.assertIn("2 hashes", status.describe())

    def test_respects_abuse_ch_minimum_interval(self) -> None:
        save_auth_key(KEY, self.folder)
        updater = self.updater()
        updater.update()
        self.now += 60
        with self.assertRaises(FeedError) as caught:
            updater.update()
        self.assertIn("esperar", str(caught.exception))

    def test_full_download_uses_zip_export(self) -> None:
        save_auth_key(KEY, self.folder)
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("full_sha256.txt", FULL_TXT)
        seen: list = []
        result = self.updater(buffer.getvalue(), seen).update(full=True)
        self.assertEqual((result.kind, result.total), ("completa", 3))
        self.assertTrue(seen[0].full_url.endswith("/sha256_full.txt.zip"))

    def test_error_is_recorded_and_retry_waits_an_hour(self) -> None:
        save_auth_key(KEY, self.folder)
        updater = self.updater(b"<html>erro</html>")
        with self.assertRaises(FeedError):
            updater.update()
        self.assertIn("HTML", self.database.status(self.folder).last_error or "")
        self.assertFalse(updater.due())
        self.now += 3600
        self.assertTrue(updater.due())
        self.assertEqual(len(self.database), 0)

    def test_import_file_works_without_key(self) -> None:
        path = self.folder / "baixado.csv"
        path.write_text(RECENT_CSV, encoding="utf-8")
        result = self.updater().import_file(path)
        self.assertEqual((result.kind, result.total), ("importacao", 2))
        self.assertIsNotNone(self.database.status(self.folder).last_import)


class ServiceFeedTests(unittest.TestCase):
    def test_service_updates_in_background_and_audits(self) -> None:
        from gguard.service import GuardService, ServiceOptions, ServicePaths

        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            database = FeedDatabase(folder / "feed.sqlite3")
            save_auth_key(KEY, folder)
            updater = FeedUpdater(
                database, folder=folder, opener=fake_opener(RECENT_CSV.encode())
            )
            paths = ServicePaths(folder)
            service = GuardService(paths, lambda: ServiceOptions([]), feed_updater=updater)
            self.assertTrue(service.maybe_update_feed())
            assert service._feed_thread is not None
            service._feed_thread.join(10)
            self.assertEqual(service._feed_count, 2)
            self.assertFalse(service.maybe_update_feed())  # já está em dia
            entries = audit.read_entries(path=paths.audit)
            self.assertEqual(entries[-1].action, "assinaturas")
            self.assertEqual(entries[-1].outcome, "ok")
            database.close()  # Windows: fechar antes de apagar a pasta


class CliFeedTests(unittest.TestCase):
    def test_import_and_status(self) -> None:
        from gguard.cli import main
        from gguard.feeds import forget_shared_databases

        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            listing = folder / "lista.txt"
            listing.write_text(FULL_TXT, encoding="utf-8")
            with patch.dict(os.environ, {"GGUARD_DATA_DIR": str(folder / "dados")}):
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(main(["assinaturas", "importar", str(listing)]), 0)
                    self.assertEqual(main(["assinaturas", "status"]), 0)
                    self.assertEqual(main(["assinaturas", "atualizar"]), 2)  # sem chave
                forget_shared_databases()
            text = output.getvalue()
            self.assertIn("Importação: 3 hashes", text)
            self.assertIn("3 hashes de malware", text)
            self.assertIn("auth.abuse.ch", text)


if __name__ == "__main__":
    unittest.main()
