import json
import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import TypeAlias
from urllib.parse import urlparse


@dataclass(frozen=True)
class SignatureRecord:
    identifier: str
    name: str
    description: str
    source: str
    sha256: tuple[str, ...]
    reviewed_at: str | None
    revision: int | None
    source_url: str | None = None
    legacy: bool = False


SignatureMap: TypeAlias = dict[str, SignatureRecord]
_SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_VERSIONED_FIELDS = {
    "id",
    "name",
    "description",
    "source",
    "sha256",
    "reviewed_at",
    "revision",
    "source_url",
}


class SignatureFormatError(ValueError):
    """O arquivo de assinaturas não segue o formato esperado."""


def _object_without_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise SignatureFormatError(f"chave JSON duplicada: {key}")
        result[key] = value
    return result


def _validate_digest(digest: object, label: str) -> str:
    if not isinstance(digest, str) or not _SHA256_PATTERN.fullmatch(digest):
        raise SignatureFormatError(f"{label} tem um SHA-256 inválido")
    return digest.lower()


def _load_legacy(entries: object) -> SignatureMap:
    if not isinstance(entries, list):
        raise SignatureFormatError('"signatures" deve ser uma lista')

    signatures: SignatureMap = {}
    for index, entry in enumerate(entries):
        label = f"assinatura legada na posição {index}"
        if not isinstance(entry, dict) or set(entry) != {"sha256", "name"}:
            raise SignatureFormatError(
                f"{label} deve conter somente os campos \"sha256\" e \"name\""
            )
        digest = _validate_digest(entry["sha256"], label)
        name = entry["name"]
        if not isinstance(name, str) or not name.strip():
            raise SignatureFormatError(f"{label} tem um nome vazio ou inválido")
        if digest in signatures:
            raise SignatureFormatError(
                f"{label} repete o SHA-256 já cadastrado "
                f"em {signatures[digest].identifier}"
            )

        signatures[digest] = SignatureRecord(
            identifier=f"legado-{digest}",
            name=name.strip(),
            description="Registro legado; descrição e proveniência não informadas.",
            source="Não informada (formato legado)",
            sha256=(digest,),
            reviewed_at=None,
            revision=None,
            legacy=True,
        )
    return signatures


def _load_versioned(entries: object) -> SignatureMap:
    if not isinstance(entries, list):
        raise SignatureFormatError('"signatures" deve ser uma lista')

    signatures: SignatureMap = {}
    identifiers: set[str] = set()
    for index, entry in enumerate(entries):
        label = f"assinatura na posição {index}"
        if not isinstance(entry, dict):
            raise SignatureFormatError(f"{label} deve ser um objeto JSON")
        unknown = set(entry) - _VERSIONED_FIELDS
        missing = (_VERSIONED_FIELDS - {"source_url"}) - set(entry)
        if unknown or missing:
            details = []
            if missing:
                details.append(f"campos obrigatórios ausentes: {', '.join(sorted(missing))}")
            if unknown:
                details.append(f"campos desconhecidos: {', '.join(sorted(unknown))}")
            raise SignatureFormatError(f"{label}: {'; '.join(details)}")

        identifier = entry["id"]
        if not isinstance(identifier, str) or not _IDENTIFIER_PATTERN.fullmatch(identifier):
            raise SignatureFormatError(
                f"{label} tem um id inválido; use até 64 caracteres "
                "alfanuméricos, ponto, hífen ou sublinhado"
            )
        if identifier in identifiers:
            raise SignatureFormatError(f"id duplicado: {identifier}")
        identifiers.add(identifier)

        text_fields = ("name", "description", "source")
        for field in text_fields:
            value = entry[field]
            if not isinstance(value, str) or not value.strip():
                raise SignatureFormatError(f"{label} tem o campo \"{field}\" vazio ou inválido")

        reviewed_at = entry["reviewed_at"]
        if not isinstance(reviewed_at, str) or not _DATE_PATTERN.fullmatch(reviewed_at):
            raise SignatureFormatError(f"{label} tem uma data reviewed_at inválida")
        try:
            date.fromisoformat(reviewed_at)
        except ValueError as error:
            raise SignatureFormatError(
                f"{label} tem uma data reviewed_at inválida; use AAAA-MM-DD"
            ) from error
        revision = entry["revision"]
        if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
            raise SignatureFormatError(f"{label} tem revision inválida; use inteiro positivo")

        raw_digests = entry["sha256"]
        if not isinstance(raw_digests, list) or not raw_digests:
            raise SignatureFormatError(f"{label}: \"sha256\" deve ser uma lista não vazia")
        digests = tuple(
            _validate_digest(digest, f"{label}, hash na posição {hash_index}")
            for hash_index, digest in enumerate(raw_digests)
        )
        if len(set(digests)) != len(digests):
            raise SignatureFormatError(f"{label} contém SHA-256 duplicado no mesmo registro")

        source_url = entry.get("source_url")
        if source_url is not None:
            try:
                parsed_url = urlparse(source_url) if isinstance(source_url, str) else None
            except ValueError as error:
                raise SignatureFormatError(
                    f"{label} tem source_url inválida; informe uma URL HTTPS pública"
                ) from error
            if (
                parsed_url is None
                or parsed_url.scheme != "https"
                or not parsed_url.hostname
                or parsed_url.username is not None
                or parsed_url.password is not None
                or "\\" in source_url
                or any(
                    character.isspace() or ord(character) < 32
                    for character in source_url
                )
            ):
                raise SignatureFormatError(
                    f"{label} tem source_url inválida; informe uma URL HTTPS pública"
                )
            try:
                _ = parsed_url.port
            except ValueError as error:
                raise SignatureFormatError(
                    f"{label} tem uma porta inválida em source_url"
                ) from error

        record = SignatureRecord(
            identifier=identifier,
            name=entry["name"].strip(),
            description=entry["description"].strip(),
            source=entry["source"].strip(),
            sha256=digests,
            reviewed_at=reviewed_at,
            revision=revision,
            source_url=source_url,
        )
        for digest in digests:
            existing = signatures.get(digest)
            if existing is not None:
                if existing.identifier == identifier:
                    reason = "repetido no mesmo registro"
                else:
                    reason = (
                        f"conflito entre os registros {existing.identifier} "
                        f"e {identifier}"
                    )
                raise SignatureFormatError(
                    f"SHA-256 duplicado ({reason}): {digest}"
                )
            signatures[digest] = record

    return signatures


def load_signatures(path: Path) -> SignatureMap:
    try:
        with path.open("r", encoding="utf-8") as signature_file:
            data = json.load(
                signature_file,
                object_pairs_hook=_object_without_duplicate_keys,
            )
    except json.JSONDecodeError as error:
        raise SignatureFormatError(
            f"JSON inválido na linha {error.lineno}, coluna {error.colno}: {error.msg}"
        ) from error

    if not isinstance(data, dict):
        raise SignatureFormatError("o arquivo deve conter um objeto JSON")

    if "schema_version" not in data:
        if set(data) != {"signatures"}:
            raise SignatureFormatError(
                'o formato legado deve conter somente a chave "signatures"'
            )
        return _load_legacy(data["signatures"])

    if set(data) != {"schema_version", "signatures"}:
        raise SignatureFormatError(
            'o formato versionado deve conter somente "schema_version" e "signatures"'
        )
    schema_version = data["schema_version"]
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version != 1
    ):
        raise SignatureFormatError(
            f"schema_version não suportada: {schema_version!r}; versão aceita: 1"
        )
    return _load_versioned(data["signatures"])
