import hashlib
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from gguard.hashcache import HashCache
from gguard.models import ScanStatus
from gguard.scanner import _hash_file, scan_path


class HashCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.cache = HashCache(self.root / "cache.sqlite3")
        self.addCleanup(self.cache.close)
        self.calls = 0

    def counting_hasher(self, path, cancel=None):
        self.calls += 1
        return _hash_file(path, cancel)

    def test_unchanged_file_is_not_read_again(self) -> None:
        target = self.root / "a.bin"
        target.write_bytes(b"conteudo")
        expected = hashlib.sha256(b"conteudo").hexdigest()
        self.assertEqual(self.cache.hash_file(target, self.counting_hasher), expected)
        self.assertEqual(self.cache.hash_file(target, self.counting_hasher), expected)
        self.assertEqual(self.calls, 1)
        self.assertEqual(self.cache.hits, 1)

    def test_changed_file_is_read_again(self) -> None:
        target = self.root / "a.bin"
        target.write_bytes(b"um")
        self.cache.hash_file(target, self.counting_hasher)
        target.write_bytes(b"outro conteudo")
        digest = self.cache.hash_file(target, self.counting_hasher)
        self.assertEqual(digest, hashlib.sha256(b"outro conteudo").hexdigest())
        self.assertEqual(self.calls, 2)

    def test_same_size_and_forged_date_expires(self) -> None:
        target = self.root / "a.bin"
        target.write_bytes(b"AAAA")
        stat = target.stat()
        self.cache.hash_file(target, self.counting_hasher)
        target.write_bytes(b"BBBB")  # mesmo tamanho…
        os.utime(target, ns=(stat.st_atime_ns, stat.st_mtime_ns))  # …e data falsificada
        # Dentro do prazo, o cache acredita (limitação conhecida e documentada).
        self.assertEqual(
            self.cache.hash_file(target, self.counting_hasher),
            hashlib.sha256(b"AAAA").hexdigest(),
        )
        # Depois do prazo, relê e descobre o conteúdo novo.
        with patch("gguard.hashcache.time.time", return_value=time.time() + 8 * 86400):
            self.assertEqual(
                self.cache.hash_file(target, self.counting_hasher),
                hashlib.sha256(b"BBBB").hexdigest(),
            )

    def test_cache_survives_reopen(self) -> None:
        target = self.root / "a.bin"
        target.write_bytes(b"x")
        self.cache.hash_file(target, self.counting_hasher)
        self.cache.close()
        reopened = HashCache(self.root / "cache.sqlite3")
        self.addCleanup(reopened.close)
        reopened.hash_file(target, self.counting_hasher)
        self.assertEqual(self.calls, 1)
        self.assertEqual(len(reopened), 1)

    def test_unusable_cache_falls_back_to_reading(self) -> None:
        blocker = self.root / "arquivo-no-lugar-da-pasta"
        blocker.write_text("x", encoding="utf-8")
        broken = HashCache(blocker / "cache.sqlite3")
        target = self.root / "a.bin"
        target.write_bytes(b"x")
        for _ in range(2):
            self.assertEqual(
                broken.hash_file(target, self.counting_hasher),
                hashlib.sha256(b"x").hexdigest(),
            )
        self.assertEqual(self.calls, 2)

    def test_verdict_is_recomputed_with_new_signatures(self) -> None:
        from gguard.signatures import SignatureRecord

        target = self.root / "ferramenta.bin"
        target.write_bytes(b"payload de teste")
        digest = hashlib.sha256(b"payload de teste").hexdigest()
        first = scan_path(target, {}, hash_cache=self.cache, heuristics=False)
        self.assertEqual(first.results[0].status, ScanStatus.UNCLASSIFIED)
        record = SignatureRecord("T", "Teste", "d", "s", (digest,), "2026-01-01", 1)
        second = scan_path(target, {digest: record}, hash_cache=self.cache, heuristics=False)
        self.assertEqual(second.results[0].status, ScanStatus.MATCH)
        self.assertEqual(self.cache.hits, 1)


if __name__ == "__main__":
    unittest.main()
