"""Assinaturas online do GGUARD: hashes reais de malware do MalwareBazaar (abuse.ch).

O MalwareBazaar publica os SHA-256 de amostras de malware enviadas por
pesquisadores do mundo todo. Desde 2025 os downloads exigem uma **Auth-Key**
gratuita (https://auth.abuse.ch/); os links antigos sem chave respondem 410.

Como funciona aqui:

* a chave fica em ``chave-abusech.bin`` na pasta de dados, protegida pelo
  Windows (DPAPI, só o seu usuário abre) — nunca no registro, em log ou em erro;
* ``recent.csv`` traz as amostras das últimas 48 h (com o nome da família, ex.:
  AgentTesla); a guarda baixa de novo a cada 6 h e os hashes se acumulam;
* ``sha256_full.txt.zip`` é a base completa (centenas de milhares de hashes,
  dezenas de MB) — opcional, só quando você pedir;
* sem internet ou com a rede da empresa bloqueando, dá para baixar o arquivo no
  navegador e **importar** (CSV, TXT ou ZIP);
* os hashes vão para um SQLite (``assinaturas-online.sqlite3``); a consulta é
  feita na hora em cada arquivo, então uma atualização vale sem reiniciar nada.

Uma correspondência aqui é um alerta vermelho como qualquer assinatura, mas o
GGUARD continua sem apagar nem isolar nada sozinho.
"""

from __future__ import annotations

import atexit
import contextlib
import csv
import io
import logging
import os
import re
import sqlite3
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import IO

from . import __version__
from .integrity import _dpapi
from .paths import data_dir
from .signatures import SignatureMap, SignatureRecord, load_signatures

_LOG = logging.getLogger("gguard.feeds")

SOURCE_NAME = "MalwareBazaar (abuse.ch)"
AUTH_PORTAL = "https://auth.abuse.ch/"
EXPORT_BASE = "https://mb-api.abuse.ch/v2/files/exports/{key}/{name}"
RECENT_EXPORT = "recent.csv"
FULL_EXPORT = "sha256_full.txt.zip"
KEY_FILE = "chave-abusech.bin"
DB_FILE = "assinaturas-online.sqlite3"

# O abuse.ch pede: "recentes" no máximo a cada 5 min, base completa 1x por hora.
RECENT_INTERVAL_SECONDS = 6 * 3600
FULL_MIN_INTERVAL_SECONDS = 3600
RECENT_MIN_INTERVAL_SECONDS = 5 * 60
RETRY_AFTER_ERROR_SECONDS = 3600

MAX_DOWNLOAD_BYTES = 400 * 1024 * 1024
MAX_UNZIPPED_BYTES = 1024 * 1024 * 1024
DOWNLOAD_TIMEOUT_SECONDS = 60
_BATCH = 5000

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
_SHA256 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
_KEY_PATTERN = re.compile(r"^[A-Za-z0-9_\-]{16,128}$")
_DPAPI_MAGIC = b"GGAK1"
_RAW_MAGIC = b"GGAR1"
_NO_FAMILY = {"", "n/a", "na", "none", "null", "unknown", "-"}
_ALLOWED_HOSTS = ("abuse.ch",)


class FeedError(Exception):
    """Falha ao baixar ou ler a lista; a mensagem nunca contém a chave."""


@dataclass(frozen=True)
class FeedEntry:
    sha256: str
    family: str | None = None
    first_seen: str | None = None
    file_type: str | None = None


@dataclass(frozen=True)
class FeedStatus:
    count: int
    last_recent: float | None
    last_full: float | None
    last_import: float | None
    last_error: str | None
    has_key: bool

    @property
    def last_update(self) -> float | None:
        values = [v for v in (self.last_recent, self.last_full, self.last_import) if v]
        return max(values) if values else None

    def describe(self) -> str:
        if self.count == 0:
            text = "Nenhum hash online ainda."
        else:
            text = f"{self.count:,} hashes de malware".replace(",", ".")
            if self.last_update:
                moment = datetime.fromtimestamp(self.last_update).strftime("%d/%m/%Y %H:%M")
                text += f" · atualizado em {moment}"
        if not self.has_key:
            text += " · sem chave do abuse.ch (só importação manual)"
        if self.last_error:
            text += f" · último erro: {self.last_error}"
        return text


# ------------------------------------------------------------------ chave
def key_path(folder: Path | None = None) -> Path:
    return (folder or data_dir()) / KEY_FILE


def valid_key(key: str) -> bool:
    return bool(_KEY_PATTERN.fullmatch(key.strip()))


def save_auth_key(key: str, folder: Path | None = None) -> None:
    key = key.strip()
    if not valid_key(key):
        raise FeedError(
            "chave inválida: copie a Auth-Key inteira do portal auth.abuse.ch "
            "(só letras, números, hífen e sublinhado)"
        )
    raw = key.encode("ascii")
    protected = _dpapi(raw, protect=True)
    payload = _DPAPI_MAGIC + protected if protected else _RAW_MAGIC + raw
    path = key_path(folder)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
    except OSError as error:
        raise FeedError(f"não consegui salvar a chave: {error.strerror or error}") from None


def load_auth_key(folder: Path | None = None) -> str | None:
    try:
        stored = key_path(folder).read_bytes()
    except OSError:
        return None
    raw: bytes | None = None
    if stored.startswith(_DPAPI_MAGIC):
        raw = _dpapi(stored[len(_DPAPI_MAGIC):], protect=False)
    elif stored.startswith(_RAW_MAGIC):
        raw = stored[len(_RAW_MAGIC):]
    if not raw:
        return None
    try:
        key = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    return key if valid_key(key) else None


def delete_auth_key(folder: Path | None = None) -> None:
    with contextlib.suppress(FileNotFoundError):
        key_path(folder).unlink()


def _redact(text: str, key: str | None) -> str:
    if key:
        text = text.replace(key, "***").replace(urllib.parse.quote(key, safe=""), "***")
    return text


# ------------------------------------------------------------------ leitura
def _clean_family(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip().strip('"').strip()
    if value.lower() in _NO_FAMILY:
        return None
    return value[:80]


def parse_lines(lines: Iterable[str]) -> Iterator[FeedEntry]:
    """Lê CSV do MalwareBazaar (cabeçalho em comentário) ou TXT de um hash por linha."""
    header: list[str] | None = None
    checked_start = False
    for raw_line in lines:
        line = raw_line.strip().lstrip("﻿")
        if not line:
            continue
        if not checked_start:
            checked_start = True
            lowered = line.lower()
            if lowered.startswith(("<!doctype", "<html", "<?xml")):
                raise FeedError("o servidor devolveu uma página HTML em vez da lista")
            if line.startswith("{"):
                raise FeedError(_api_message(line))
        if line.startswith("#"):
            if "sha256_hash" in line:
                row = next(csv.reader([line.lstrip("#").strip()], skipinitialspace=True))
                header = [cell.strip().lower() for cell in row]
            continue
        if header is not None and "," in line:
            row = next(csv.reader([line], skipinitialspace=True))
            fields = dict(zip(header, (cell.strip() for cell in row), strict=False))
            digest = fields.get("sha256_hash", "")
            if not _SHA256.fullmatch(digest):
                match = _SHA256.search(line)
                if match is None:
                    continue
                digest = match.group(0)
            yield FeedEntry(
                sha256=digest.lower(),
                family=_clean_family(fields.get("signature")),
                first_seen=(fields.get("first_seen_utc") or None),
                file_type=_clean_family(fields.get("file_type_guess")),
            )
            continue
        match = _SHA256.search(line)
        if match is not None:
            yield FeedEntry(sha256=match.group(0).lower())


def _api_message(text: str) -> str:
    lowered = text.lower()
    if "auth" in lowered and ("unknown" in lowered or "invalid" in lowered or "key" in lowered):
        return "o abuse.ch recusou a chave (Auth-Key inválida ou desativada)"
    return "o servidor devolveu uma mensagem em vez da lista"


def iter_file_entries(path: Path) -> Iterator[FeedEntry]:
    """Aceita .csv, .txt ou .zip (com um .csv/.txt dentro)."""
    try:
        with path.open("rb") as handle:
            magic = handle.read(4)
    except OSError as error:
        raise FeedError(f"não consegui abrir o arquivo: {error.strerror or error}") from None
    if magic.startswith(b"PK"):
        yield from _iter_zip(path)
        return
    with path.open("r", encoding="utf-8", errors="replace", newline="") as text:
        yield from parse_lines(text)


def _iter_zip(path: Path) -> Iterator[FeedEntry]:
    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as error:
        raise FeedError(f"ZIP inválido: {error}") from None
    with archive:
        members = [
            info
            for info in archive.infolist()
            if not info.is_dir() and info.filename.lower().endswith((".txt", ".csv"))
        ]
        if not members:
            raise FeedError("o ZIP não tem nenhum .txt ou .csv dentro")
        total = sum(info.file_size for info in members)
        if total > MAX_UNZIPPED_BYTES:
            raise FeedError("o ZIP descompactado ficaria grande demais; arquivo recusado")
        for info in members:
            try:
                with archive.open(info) as member:
                    text = io.TextIOWrapper(member, encoding="utf-8", errors="replace")
                    yield from parse_lines(_limited(text, info.file_size))
            except (zipfile.BadZipFile, RuntimeError) as error:
                raise FeedError(f"não consegui ler {info.filename}: {error}") from None


def _limited(text: IO[str], declared: int) -> Iterator[str]:
    # Um ZIP pode mentir o tamanho; corta se passar muito do que declarou.
    read = 0
    limit = min(MAX_UNZIPPED_BYTES, max(declared, 1) * 2 + 1024 * 1024)
    for line in text:
        read += len(line)
        if read > limit:
            raise FeedError("o conteúdo do ZIP é maior do que o declarado; arquivo recusado")
        yield line


# ------------------------------------------------------------------ banco
class FeedDatabase:
    """SQLite thread-safe; se o disco falhar, a guarda segue só com a base local."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or (data_dir() / DB_FILE)
        self._lock = threading.Lock()
        self._connection: sqlite3.Connection | None = None
        self._unavailable = False

    def _connect(self) -> sqlite3.Connection | None:
        if self._connection is not None:
            return self._connection
        if self._unavailable:
            return None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            connection = sqlite3.connect(
                str(self.path), timeout=30, check_same_thread=False, isolation_level=None
            )
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=NORMAL")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS hashes ("
                " sha256 TEXT PRIMARY KEY,"
                " family TEXT,"
                " first_seen TEXT,"
                " file_type TEXT,"
                " source TEXT NOT NULL) WITHOUT ROWID"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)"
            )
        except (sqlite3.Error, OSError):
            self._unavailable = True
            return None
        self._connection = connection
        return connection

    def close(self) -> None:
        with self._lock:
            if self._connection is not None:
                with contextlib.suppress(sqlite3.Error):
                    self._connection.close()
                self._connection = None

    # ---------------------------------------------------------- consulta
    def lookup(self, digest: str) -> SignatureRecord | None:
        digest = digest.lower()
        with self._lock:
            connection = self._connect()
            if connection is None:
                return None
            try:
                row = connection.execute(
                    "SELECT family, first_seen, file_type FROM hashes WHERE sha256 = ?",
                    (digest,),
                ).fetchone()
            except sqlite3.Error:
                return None
        if row is None:
            return None
        family, first_seen, file_type = row
        return make_record(digest, family, first_seen, file_type)

    def __len__(self) -> int:
        with self._lock:
            connection = self._connect()
            if connection is None:
                return 0
            try:
                return int(connection.execute("SELECT COUNT(*) FROM hashes").fetchone()[0])
            except sqlite3.Error:
                return 0

    # ---------------------------------------------------------- escrita
    def add_entries(self, entries: Iterable[FeedEntry], source: str) -> int:
        """Grava tudo numa transação; devolve quantos hashes válidos vieram."""
        with self._lock:
            connection = self._connect()
            if connection is None:
                raise FeedError("o banco de assinaturas online não está acessível")
            received = 0
            batch: list[tuple[str, str | None, str | None, str | None, str]] = []
            try:
                connection.execute("BEGIN")
                for entry in entries:
                    if entry.sha256 == EMPTY_SHA256:
                        continue  # arquivo vazio nunca é "malware"
                    batch.append(
                        (entry.sha256, entry.family, entry.first_seen, entry.file_type, source)
                    )
                    received += 1
                    if len(batch) >= _BATCH:
                        self._flush(connection, batch)
                if batch:
                    self._flush(connection, batch)
                if received == 0:
                    connection.execute("ROLLBACK")
                    raise FeedError("a lista veio sem nenhum SHA-256 (nada foi alterado)")
                connection.execute("COMMIT")
            except BaseException:
                with contextlib.suppress(sqlite3.Error):
                    connection.execute("ROLLBACK")
                raise
            return received

    @staticmethod
    def _flush(
        connection: sqlite3.Connection,
        batch: list[tuple[str, str | None, str | None, str | None, str]],
    ) -> None:
        connection.executemany(
            "INSERT INTO hashes (sha256, family, first_seen, file_type, source)"
            " VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(sha256) DO UPDATE SET"
            " family = COALESCE(excluded.family, hashes.family),"
            " first_seen = COALESCE(hashes.first_seen, excluded.first_seen),"
            " file_type = COALESCE(excluded.file_type, hashes.file_type)",
            batch,
        )
        batch.clear()

    def clear(self) -> None:
        with self._lock:
            connection = self._connect()
            if connection is None:
                return
            connection.execute("DELETE FROM hashes")
            connection.execute("DELETE FROM meta")

    def get_meta(self, key: str) -> str | None:
        with self._lock:
            connection = self._connect()
            if connection is None:
                return None
            try:
                row = connection.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
            except sqlite3.Error:
                return None
        return None if row is None else str(row[0])

    def set_meta(self, key: str, value: str | None) -> None:
        with self._lock:
            connection = self._connect()
            if connection is None:
                return
            with contextlib.suppress(sqlite3.Error):
                if value is None:
                    connection.execute("DELETE FROM meta WHERE key = ?", (key,))
                else:
                    connection.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, value)
                    )

    def _meta_time(self, key: str) -> float | None:
        value = self.get_meta(key)
        try:
            return float(value) if value else None
        except ValueError:
            return None

    def status(self, folder: Path | None = None) -> FeedStatus:
        return FeedStatus(
            count=len(self),
            last_recent=self._meta_time("ultimo_recente"),
            last_full=self._meta_time("ultima_completa"),
            last_import=self._meta_time("ultima_importacao"),
            last_error=self.get_meta("ultimo_erro"),
            has_key=load_auth_key(folder) is not None,
        )


def make_record(
    digest: str,
    family: str | None = None,
    first_seen: str | None = None,
    file_type: str | None = None,
) -> SignatureRecord:
    name = f"{family} (MalwareBazaar)" if family else "Malware conhecido (MalwareBazaar)"
    details = "Hash listado no MalwareBazaar, base pública de amostras de malware"
    if file_type:
        details += f"; tipo: {file_type}"
    if first_seen:
        details += f"; visto pela 1ª vez em {first_seen} (UTC)"
    reviewed = None
    if first_seen and re.match(r"\d{4}-\d{2}-\d{2}", first_seen):
        reviewed = first_seen[:10]
    return SignatureRecord(
        identifier=f"malwarebazaar-{digest[:16]}",
        name=name,
        description=details + ".",
        source=SOURCE_NAME,
        sha256=(digest,),
        reviewed_at=reviewed,
        revision=None,
        source_url=f"https://bazaar.abuse.ch/sample/{digest}/",
    )


# ------------------------------------------------------------------ assinaturas
class SignatureBook(dict[str, SignatureRecord]):
    """Base local (JSON) + hashes online; usada no lugar de um ``SignatureMap``."""

    def __init__(self, local: SignatureMap, feed: FeedDatabase | None = None) -> None:
        super().__init__(local)
        self.feed = feed

    def get(self, key: str, default: SignatureRecord | None = None) -> SignatureRecord | None:  # type: ignore[override]
        record = super().get(key)
        if record is not None:
            return record
        if self.feed is not None and isinstance(key, str) and _SHA256.fullmatch(key):
            found = self.feed.lookup(key)
            if found is not None:
                return found
        return default

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and self.get(key) is not None


_SHARED_DB: dict[str, FeedDatabase] = {}
_SHARED_LOCK = threading.Lock()


def shared_database(path: Path | None = None) -> FeedDatabase:
    """Uma conexão por arquivo e por processo (a guarda consulta em várias threads)."""
    target = path or (data_dir() / DB_FILE)
    key = os.path.normcase(str(target))
    with _SHARED_LOCK:
        database = _SHARED_DB.get(key)
        if database is None:
            database = FeedDatabase(target)
            _SHARED_DB[key] = database
        return database


def forget_shared_databases() -> None:
    with _SHARED_LOCK:
        for database in _SHARED_DB.values():
            database.close()
        _SHARED_DB.clear()


atexit.register(forget_shared_databases)  # fecha o SQLite ao sair do programa


def load_all_signatures(path: Path, *, online: bool = True) -> SignatureBook:
    """Carrega o JSON local e junta os hashes online (se o banco existir/abrir)."""
    return SignatureBook(load_signatures(path), shared_database() if online else None)


# ------------------------------------------------------------------ download
class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        if not _allowed_url(newurl):
            raise FeedError("o servidor tentou redirecionar para fora do abuse.ch; recusado")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _allowed_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    return parsed.scheme == "https" and any(
        host == allowed or host.endswith("." + allowed) for allowed in _ALLOWED_HOSTS
    )


def export_url(key: str, name: str) -> str:
    return EXPORT_BASE.format(key=urllib.parse.quote(key, safe=""), name=name)


Opener = Callable[[urllib.request.Request, float], IO[bytes]]


def _default_opener(request: urllib.request.Request, timeout: float) -> IO[bytes]:
    opener = urllib.request.build_opener(_SafeRedirect())
    return opener.open(request, timeout=timeout)  # noqa: S310 (URL validada antes)


def download(
    key: str,
    name: str,
    target: Path,
    *,
    opener: Opener | None = None,
    cancel: threading.Event | None = None,
    on_progress: Callable[[int], None] | None = None,
) -> None:
    url = export_url(key, name)
    if not _allowed_url(url):
        raise FeedError("endereço da lista fora do abuse.ch; recusado")
    request = urllib.request.Request(  # noqa: S310 (só https://*.abuse.ch)
        url,
        headers={"User-Agent": f"GGUARD/{__version__}", "Auth-Key": key},
    )
    try:
        response = (opener or _default_opener)(request, DOWNLOAD_TIMEOUT_SECONDS)
        with response, target.open("wb") as output:
            received = 0
            while True:
                if cancel is not None and cancel.is_set():
                    raise FeedError("download cancelado")
                chunk = response.read(256 * 1024)
                if not chunk:
                    break
                received += len(chunk)
                if received > MAX_DOWNLOAD_BYTES:
                    raise FeedError("o download passou do limite de tamanho; recusado")
                output.write(chunk)
                if on_progress is not None:
                    on_progress(received)
    except urllib.error.HTTPError as error:
        body = ""
        with contextlib.suppress(Exception):
            body = error.read(4096).decode("utf-8", "replace")
        raise FeedError(_redact(_http_message(error.code, body), key)) from None
    except urllib.error.URLError as error:
        reason = _redact(str(error.reason), key)
        raise FeedError(f"sem conexão com o abuse.ch ({reason})") from None
    except (TimeoutError, OSError) as error:
        raise FeedError(f"falha de rede: {_redact(str(error), key)}") from None


def _http_message(code: int, body: str = "") -> str:
    lowered = body.lower()
    if code in (401, 403) and ("<html" in lowered or "<!doctype" in lowered):
        if "cloudflare" in lowered or "cf-ray" in lowered:
            return (
                f"bloqueado pela proteção anti-robô do site (HTTP {code}, Cloudflare), "
                "não pela chave; tente mais tarde ou use Importar arquivo…"
            )
        return (
            f"bloqueado no caminho (HTTP {code}): parece a rede/proxy (ex.: da empresa), "
            "não o abuse.ch; use outra rede ou Importar arquivo…"
        )
    if "email" in lowered and "not confirmed" in lowered:
        return (
            "a chave está certa, mas o abuse.ch pede para confirmar o seu e-mail primeiro: "
            "abra o e-mail que eles mandaram (veja o spam) e clique no link"
        )
    if code in (401, 403):
        detail = " ".join(body.split())[:120]
        suffix = f" — resposta: {detail}" if detail else ""
        return f"o abuse.ch recusou a chave (HTTP {code}); confira a Auth-Key{suffix}"
    if code in (404, 410):
        return f"o endereço da lista não existe mais (HTTP {code}); atualize o GGUARD"
    if code == 429:
        return "muitas atualizações seguidas (HTTP 429); tente mais tarde"
    return f"o servidor respondeu HTTP {code}"


# ------------------------------------------------------------------ atualização
@dataclass(frozen=True)
class UpdateResult:
    kind: str  # "recente" | "completa" | "importacao"
    received: int
    total: int

    def describe(self) -> str:
        label = {
            "recente": "Lista recente",
            "completa": "Base completa",
            "importacao": "Importação",
        }.get(self.kind, self.kind)
        received = f"{self.received:,}".replace(",", ".")
        total = f"{self.total:,}".replace(",", ".")
        return f"{label}: {received} hashes lidos; base online com {total} no total."


class FeedUpdater:
    def __init__(
        self,
        database: FeedDatabase | None = None,
        *,
        folder: Path | None = None,
        opener: Opener | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.database = database if database is not None else shared_database()
        self.folder = folder
        self._opener = opener
        self._clock = clock
        self._busy = threading.Lock()

    def due(self) -> bool:
        """Tem chave e a lista recente está velha (ou o último erro já esfriou)?"""
        if load_auth_key(self.folder) is None:
            return False
        now = self._clock()
        last = self.database._meta_time("ultimo_recente")
        last_try = self.database._meta_time("ultima_tentativa")
        if last_try and now - last_try < RETRY_AFTER_ERROR_SECONDS and (
            not last or last_try > last
        ):
            return False
        return last is None or now - last >= RECENT_INTERVAL_SECONDS

    def update(
        self,
        *,
        full: bool = False,
        cancel: threading.Event | None = None,
        on_progress: Callable[[int], None] | None = None,
    ) -> UpdateResult:
        key = load_auth_key(self.folder)
        if key is None:
            raise FeedError(
                f"falta a chave do abuse.ch; crie uma grátis em {AUTH_PORTAL} e cole no GGUARD"
            )
        kind = "completa" if full else "recente"
        meta = "ultima_completa" if full else "ultimo_recente"
        minimum = FULL_MIN_INTERVAL_SECONDS if full else RECENT_MIN_INTERVAL_SECONDS
        last = self.database._meta_time(meta)
        now = self._clock()
        if last is not None and now - last < minimum:
            wait = int((minimum - (now - last)) // 60) + 1
            raise FeedError(f"atualizada há pouco; o abuse.ch pede para esperar ~{wait} min")
        if not self._busy.acquire(blocking=False):
            raise FeedError("já existe uma atualização em andamento")
        try:
            self.database.set_meta("ultima_tentativa", str(now))
            with tempfile.TemporaryDirectory(prefix="gguard-feed-") as folder:
                target = Path(folder) / (FULL_EXPORT if full else RECENT_EXPORT)
                try:
                    download(
                        key,
                        FULL_EXPORT if full else RECENT_EXPORT,
                        target,
                        opener=self._opener,
                        cancel=cancel,
                        on_progress=on_progress,
                    )
                    received = self.database.add_entries(
                        iter_file_entries(target), source=f"malwarebazaar-{kind}"
                    )
                except FeedError as error:
                    message = _redact(str(error), key)
                    self.database.set_meta("ultimo_erro", message)
                    raise FeedError(message) from None
            self.database.set_meta(meta, str(self._clock()))
            self.database.set_meta("ultimo_erro", None)
            return UpdateResult(kind, received, len(self.database))
        finally:
            self._busy.release()

    def import_file(self, path: Path) -> UpdateResult:
        if not self._busy.acquire(blocking=False):
            raise FeedError("já existe uma atualização em andamento")
        try:
            received = self.database.add_entries(iter_file_entries(path), source="importacao")
            self.database.set_meta("ultima_importacao", str(self._clock()))
            self.database.set_meta("ultimo_erro", None)
            return UpdateResult("importacao", received, len(self.database))
        finally:
            self._busy.release()

