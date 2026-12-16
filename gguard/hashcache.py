"""Cache persistente de SHA-256 do GGUARD.

Guarda o SHA-256 de cada arquivo junto com o tamanho e a data de modificação
(em nanossegundos). Se o arquivo não mudou, o hash é reaproveitado sem ler o
conteúdo de novo — isso deixa a verificação inicial, a guarda e as verificações
manuais muito mais rápidas em pastas grandes (projetos, bibliotecas, Documentos).

O cache guarda só o **hash**, nunca o veredito: a classificação (assinatura,
regras de suspeita, lista de confiáveis) é sempre refeita na hora, então uma
base de assinaturas nova vale imediatamente para arquivos já vistos.
"""

from __future__ import annotations

import os
import sqlite3
import threading
import time
from collections.abc import Callable
from pathlib import Path
from threading import Event

from .paths import data_dir

MAX_ENTRIES = 200_000
# Um vírus pode trocar o conteúdo mantendo tamanho e data falsificada; por isso
# nenhuma entrada vale para sempre: depois deste prazo o arquivo é relido.
MAX_AGE_SECONDS = 7 * 24 * 3600
_PRUNE_EVERY = 500

Hasher = Callable[[Path, Event | None], str | None]


def default_cache_path() -> Path:
    return data_dir() / "cache-hashes.sqlite3"


class HashCache:
    """Cache thread-safe; erros de disco nunca impedem a análise."""

    def __init__(self, path: Path | None = None, max_age: float = MAX_AGE_SECONDS) -> None:
        self.path = path or default_cache_path()
        self.max_age = max_age
        self._lock = threading.Lock()
        self._connection: sqlite3.Connection | None = None
        self._unavailable = False
        self._writes = 0
        self.hits = 0
        self.misses = 0

    # ------------------------------------------------------------ conexão
    def _connect(self) -> sqlite3.Connection | None:
        if self._connection is not None:
            return self._connection
        if self._unavailable:
            return None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            connection = sqlite3.connect(
                str(self.path), timeout=5, check_same_thread=False, isolation_level=None
            )
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=NORMAL")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS hashes ("
                " path TEXT PRIMARY KEY,"
                " size INTEGER NOT NULL,"
                " mtime_ns INTEGER NOT NULL,"
                " sha256 TEXT NOT NULL,"
                " checked_at REAL NOT NULL)"
            )
        except (sqlite3.Error, OSError):
            # Disco cheio, pasta bloqueada…: segue sem cache, sem tentar a cada arquivo.
            self._unavailable = True
            return None
        self._connection = connection
        return connection

    def close(self) -> None:
        with self._lock:
            if self._connection is not None:
                try:
                    self._connection.close()
                except sqlite3.Error:
                    pass
                self._connection = None

    @staticmethod
    def _key(path: Path) -> str:
        return os.path.normcase(str(path))

    # ------------------------------------------------------------ uso
    def lookup(self, path: Path, size: int, mtime_ns: int) -> str | None:
        with self._lock:
            connection = self._connect()
            if connection is None:
                return None
            try:
                row = connection.execute(
                    "SELECT size, mtime_ns, sha256, checked_at FROM hashes WHERE path = ?",
                    (self._key(path),),
                ).fetchone()
            except sqlite3.Error:
                return None
        fresh = row is not None and time.time() - float(row[3]) <= self.max_age
        if row is not None and fresh and row[0] == size and row[1] == mtime_ns:
            self.hits += 1
            return str(row[2])
        self.misses += 1
        return None

    def store(self, path: Path, size: int, mtime_ns: int, digest: str) -> None:
        with self._lock:
            connection = self._connect()
            if connection is None:
                return
            try:
                connection.execute(
                    "INSERT OR REPLACE INTO hashes (path, size, mtime_ns, sha256, checked_at)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (self._key(path), size, mtime_ns, digest, time.time()),
                )
                self._writes += 1
                if self._writes % _PRUNE_EVERY == 0:
                    self._prune(connection)
            except sqlite3.Error:
                pass

    def forget(self, path: Path) -> None:
        with self._lock:
            connection = self._connect()
            if connection is None:
                return
            try:
                connection.execute("DELETE FROM hashes WHERE path = ?", (self._key(path),))
            except sqlite3.Error:
                pass

    def __len__(self) -> int:
        with self._lock:
            connection = self._connect()
            if connection is None:
                return 0
            try:
                return int(connection.execute("SELECT COUNT(*) FROM hashes").fetchone()[0])
            except sqlite3.Error:
                return 0

    @staticmethod
    def _prune(connection: sqlite3.Connection) -> None:
        """Mantém o cache abaixo de MAX_ENTRIES apagando os mais antigos."""
        count = connection.execute("SELECT COUNT(*) FROM hashes").fetchone()[0]
        excess = int(count) - MAX_ENTRIES
        if excess > 0:
            connection.execute(
                "DELETE FROM hashes WHERE path IN "
                "(SELECT path FROM hashes ORDER BY checked_at ASC LIMIT ?)",
                (excess,),
            )

    def hash_file(
        self,
        path: Path,
        hasher: Hasher,
        cancel_event: Event | None = None,
    ) -> str | None:
        """SHA-256 de ``path``, do cache se o arquivo não mudou.

        Lê tamanho/data antes e depois de calcular: se o arquivo mudou durante a
        leitura, o hash é devolvido mas não vai para o cache.
        """
        before = path.stat()
        cached = self.lookup(path, before.st_size, before.st_mtime_ns)
        if cached is not None:
            return cached
        digest = hasher(path, cancel_event)
        if digest is None:
            return None
        try:
            after = path.stat()
        except OSError:
            return digest
        if after.st_size == before.st_size and after.st_mtime_ns == before.st_mtime_ns:
            self.store(path, before.st_size, before.st_mtime_ns, digest)
        return digest
