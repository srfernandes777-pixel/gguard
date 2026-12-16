"""Quarentena e lista de arquivos confiáveis do GGUARD.

Isolar um arquivo = copiar o conteúdo **embaralhado** (XOR) para a pasta de
quarentena, conferir a cópia e só então apagar o original. Embaralhado, o
arquivo não pode ser executado nem aberto por engano, e outros antivírus não
o acusam de novo. Restaurar desfaz o embaralhamento e confere o SHA-256.

Nada aqui é chamado automaticamente: a interface e a CLI sempre pedem
confirmação antes de isolar, restaurar ou excluir.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import uuid
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path

from . import audit, integrity
from .paths import data_dir

XOR_KEY = bytes.fromhex("a7 3c 51 e9 0d 6b c2 94 18 f5 7e 2a b3 46 dd 89")
BLOB_SUFFIX = ".gquar"
META_SUFFIX = ".json"
CHUNK = 1024 * 1024


class QuarantineError(Exception):
    """Falha ao isolar, restaurar ou excluir — o original não foi perdido."""


@dataclass(frozen=True)
class QuarantineEntry:
    identifier: str
    original_path: str
    sha256: str
    size: int
    quarantined_at: str
    reason: str
    # Assinatura não confere: os dados foram editados fora do GGUARD.
    tampered: bool = False

    def signed_fields(self) -> dict[str, object]:
        return {
            "identifier": self.identifier,
            "original_path": self.original_path,
            "sha256": self.sha256,
            "size": self.size,
            "quarantined_at": self.quarantined_at,
            "reason": self.reason,
        }

    @property
    def name(self) -> str:
        return Path(self.original_path).name


def quarantine_dir() -> Path:
    return data_dir() / "quarentena"


def _discard(path: Path) -> None:
    """Remove um arquivo temporário sem deixar uma falha de limpeza esconder o erro real."""
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _xor(chunk: bytes, offset: int) -> bytes:
    key = XOR_KEY
    length = len(key)
    start = offset % length
    rotated = key[start:] + key[:start]
    repeated = (rotated * (len(chunk) // length + 1))[: len(chunk)]
    size = len(chunk)
    mixed = int.from_bytes(chunk, "little") ^ int.from_bytes(repeated, "little")
    return mixed.to_bytes(size, "little")


def _copy_transformed(source: Path, destination: Path) -> tuple[str, str, int]:
    """Copia aplicando XOR; devolve (sha256 da origem, sha256 do resultado, tamanho)."""
    source_hash = hashlib.sha256()
    result_hash = hashlib.sha256()
    total = 0
    with source.open("rb") as reader, destination.open("xb") as writer:
        while chunk := reader.read(CHUNK):
            transformed = _xor(chunk, total)
            source_hash.update(chunk)
            result_hash.update(transformed)
            writer.write(transformed)
            total += len(chunk)
        writer.flush()
        os.fsync(writer.fileno())
    return source_hash.hexdigest(), result_hash.hexdigest(), total


class Quarantine:
    def __init__(self, folder: Path | None = None) -> None:
        self.folder = folder or quarantine_dir()
        self._lock = threading.Lock()

    def _blob(self, identifier: str) -> Path:
        return self.folder / f"{identifier}{BLOB_SUFFIX}"

    def _meta(self, identifier: str) -> Path:
        return self.folder / f"{identifier}{META_SUFFIX}"

    # ------------------------------------------------------------- isolar
    def isolate(self, path: Path, reason: str) -> QuarantineEntry:
        source = Path(path)
        if source.is_symlink() or not source.is_file():
            raise QuarantineError(f"não é um arquivo comum: {source}")
        with self._lock:
            self.folder.mkdir(parents=True, exist_ok=True)
            identifier = uuid.uuid4().hex
            blob = self._blob(identifier)
            try:
                digest, _, size = _copy_transformed(source, blob)
            except OSError as error:
                _discard(blob)
                raise QuarantineError(
                    f"não foi possível copiar para a quarentena: {error}"
                ) from error

            entry = QuarantineEntry(
                identifier=identifier,
                original_path=str(source.resolve()),
                sha256=digest,
                size=size,
                quarantined_at=datetime.now().isoformat(timespec="seconds"),
                reason=reason[:500],
            )
            try:
                self._write_meta(entry)
                source.unlink()
            except OSError as error:
                # O original continua onde estava: desfaz a cópia.
                _discard(blob)
                _discard(self._meta(identifier))
                self._audit("isolar", source, reason, f"falhou: {error}", digest)
                raise QuarantineError(
                    f"o arquivo está em uso ou protegido e continua no lugar: {error}"
                ) from error
            self._audit("isolar", source, reason, "ok", digest, {"id": identifier})
            return entry

    # ------------------------------------------------------------- consultar
    def entries(self) -> list[QuarantineEntry]:
        found: list[QuarantineEntry] = []
        try:
            metas = sorted(self.folder.glob(f"*{META_SUFFIX}"))
        except OSError:
            return found
        integrity_folder = self.folder.parent
        for meta in metas:
            try:
                data = json.loads(meta.read_text(encoding="utf-8"))
                entry = QuarantineEntry(
                    **{key: data[key] for key in QuarantineEntry.__dataclass_fields__
                       if key != "tampered"}
                )
            except (OSError, ValueError, KeyError, TypeError):
                continue
            signature = data.get("assinatura")
            if signature is None and not integrity.migrated(integrity_folder):
                self._write_meta(entry)  # item da versão antiga: assina uma vez
            elif not integrity.verify(entry.signed_fields(), signature, integrity_folder):
                entry = replace(entry, tampered=True)
            if self._blob(entry.identifier).is_file():
                found.append(entry)
        return sorted(found, key=lambda item: item.quarantined_at, reverse=True)

    def _write_meta(self, entry: QuarantineEntry) -> None:
        payload = {
            **entry.signed_fields(),
            "assinatura": integrity.sign(entry.signed_fields(), self.folder.parent),
        }
        self._meta(entry.identifier).write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )

    def get(self, identifier: str) -> QuarantineEntry:
        for entry in self.entries():
            if entry.identifier == identifier or entry.identifier.startswith(identifier):
                return entry
        raise QuarantineError(f"item de quarentena não encontrado: {identifier}")

    # ------------------------------------------------------------- restaurar
    def restore(self, identifier: str, destination: Path | None = None) -> Path:
        """Devolve o arquivo ao lugar original (ou a ``destination``)."""
        with self._lock:
            entry = self.get(identifier)
            if entry.tampered:
                self._audit(
                    "restaurar",
                    Path(entry.original_path),
                    entry.reason,
                    "recusado: dados da quarentena alterados fora do GGUARD",
                    entry.sha256,
                )
                raise QuarantineError(
                    "os dados deste item foram alterados fora do GGUARD (a assinatura "
                    "não confere). Por segurança, ele não será restaurado — o destino "
                    "pode ter sido trocado. Você ainda pode excluí-lo."
                )
            target = Path(destination) if destination else Path(entry.original_path)
            if target.exists():
                raise FileExistsError(str(target))
            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                _, restored_digest, _ = _copy_transformed(self._blob(entry.identifier), target)
            except OSError as error:
                _discard(target)
                raise QuarantineError(f"não foi possível restaurar: {error}") from error
            if restored_digest != entry.sha256:
                _discard(target)
                raise QuarantineError("a cópia em quarentena está corrompida; nada foi restaurado")
            self._remove_files(entry.identifier)
            self._audit("restaurar", target, entry.reason, "ok", entry.sha256)
            return target

    def delete(self, identifier: str) -> QuarantineEntry:
        """Exclui definitivamente o item da quarentena."""
        with self._lock:
            entry = self.get(identifier)
            self._remove_files(entry.identifier)
            self._audit("excluir", Path(entry.original_path), entry.reason, "ok", entry.sha256)
            return entry

    def _audit(
        self,
        action: str,
        target: Path,
        reason: str,
        outcome: str,
        digest: str | None,
        details: dict[str, str] | None = None,
    ) -> None:
        audit.record(
            action,
            target=target,
            reason=reason,
            source="quarentena",
            outcome=outcome,
            details={"sha256": digest, **(details or {})},
            path=self.folder.parent / "auditoria.jsonl",
        )

    def _remove_files(self, identifier: str) -> None:
        self._blob(identifier).unlink(missing_ok=True)
        self._meta(identifier).unlink(missing_ok=True)


def free_name(path: Path) -> Path:
    """``arquivo (restaurado).ext``, ``arquivo (restaurado 2).ext``…"""
    for index in range(1, 1000):
        label = "restaurado" if index == 1 else f"restaurado {index}"
        candidate = path.with_name(f"{path.stem} ({label}){path.suffix}")
        if not candidate.exists():
            return candidate
    raise QuarantineError("não há nome livre para restaurar o arquivo")


# SHA-256 de um arquivo vazio: igual para TODO arquivo vazio, então confiar
# nele confiaria em qualquer arquivo vazio. Nunca entra na lista.
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


class TrustedHashes:
    """SHA-256 de arquivos que o usuário marcou como confiáveis."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path
        self._cache: frozenset[str] = frozenset()
        self._stamp: int | None = None
        self.tampered = False
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        return self._path or data_dir() / "confiaveis.json"

    def _load(self) -> frozenset[str]:
        try:
            stamp = self.path.stat().st_mtime_ns
        except OSError:
            self._cache, self._stamp = frozenset(), None
            return self._cache
        if stamp != self._stamp:
            self._stamp = stamp
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self._cache = frozenset()
                return self._cache
            if not isinstance(data, dict):
                data = {}
            raw = sorted(
                value.lower()
                for value in data.get("sha256", [])
                if isinstance(value, str) and len(value) == 64
            )
            values = frozenset(raw) - {EMPTY_SHA256}
            folder = self.path.parent
            signature = data.get("assinatura")
            if signature is None and not integrity.migrated(folder):
                self.tampered = False
                self._save(values)  # lista da versão antiga: assina uma vez
            elif not integrity.verify({"sha256": raw}, signature, folder):
                # Editada fora do GGUARD: não confia em nada da lista (seguro).
                if not self.tampered:
                    audit.record(
                        "integridade",
                        target=self.path,
                        reason="lista de confiáveis alterada fora do GGUARD; ignorada",
                        source="confiaveis",
                        outcome="ignorada",
                        path=folder / "auditoria.jsonl",
                    )
                self.tampered = True
                values = frozenset()
            else:
                self.tampered = False
            self._cache = values
        return self._cache

    def contains(self, digest: str | None) -> bool:
        if not digest:
            return False
        with self._lock:
            return digest.lower() in self._load()

    def all(self) -> frozenset[str]:
        with self._lock:
            return self._load()

    def _save(self, values: frozenset[str]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        ordered = sorted(values)
        payload = {
            "sha256": ordered,
            "assinatura": integrity.sign({"sha256": ordered}, self.path.parent),
        }
        temporary.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(temporary, self.path)
        self._stamp = None
        self.tampered = False

    def add(self, digest: str) -> None:
        if digest.lower() == EMPTY_SHA256:
            return  # arquivo vazio: confiar nele confiaria em todos os vazios
        with self._lock:
            self._save(self._load() | {digest.lower()})
        audit.record(
            "confiar",
            reason="marcado pelo usuário",
            source="confiaveis",
            details={"sha256": digest.lower()},
            path=self.path.parent / "auditoria.jsonl",
        )

    def remove(self, digest: str) -> None:
        with self._lock:
            self._save(self._load() - {digest.lower()})
        audit.record(
            "desconfiar",
            source="confiaveis",
            details={"sha256": digest.lower()},
            path=self.path.parent / "auditoria.jsonl",
        )


DEFAULT_TRUSTED = TrustedHashes()


def run_integrity_check(folder: Path | None = None) -> list[str]:
    """Confere a integridade dos dados do GGUARD; devolve os problemas encontrados.

    Na primeira vez (dados de versões antigas, sem assinatura), assina tudo e
    ativa a verificação. Depois disso, qualquer alteração feita fora do GGUARD
    é apontada aqui e registrada na auditoria.
    """
    base = folder or data_dir()
    problems: list[str] = []
    if integrity.key_exists(base) and integrity.load_key(base, create=False) is None:
        problems.append(
            "A chave de integridade não pôde ser aberta (dados copiados de outro "
            "usuário ou PC?). A lista de confiáveis será ignorada."
        )
    if not integrity.migrated(base):
        integrity.load_key(base)
        TrustedHashes(base / "confiaveis.json").all()
        Quarantine(base / "quarentena").entries()
        integrity.mark_migrated(base)
        return problems
    if not integrity.key_exists(base):
        problems.append(
            "A chave de integridade foi apagada: confiáveis e quarentena não podem "
            "ser conferidos e ficam bloqueados por segurança."
        )
    trusted = TrustedHashes(base / "confiaveis.json")
    trusted.all()
    if trusted.tampered:
        problems.append(
            "A lista de arquivos confiáveis foi alterada fora do GGUARD e está sendo "
            "ignorada (nenhum arquivo é tratado como confiável)."
        )
    tampered = [entry.name for entry in Quarantine(base / "quarentena").entries() if entry.tampered]
    if tampered:
        problems.append(
            f"{len(tampered)} item(ns) da quarentena com dados alterados fora do GGUARD "
            f"({', '.join(tampered[:3])}); a restauração deles está bloqueada."
        )
    for problem in problems:
        audit.record(
            "integridade",
            reason=problem,
            source="verificacao",
            outcome="problema",
            path=base / "auditoria.jsonl",
        )
    return problems
