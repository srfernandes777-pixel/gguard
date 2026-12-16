import json
import os
import re
import tempfile
from datetime import date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .models import FileScanResult, HeuristicFinding, ScanReport, ScanStatus
from .signatures import SignatureRecord

_REPORT_FIELDS = {
    "schema_version",
    "generated_at",
    "target",
    "engine",
    "engine_executable",
    "engine_exit_code",
    "engine_diagnostics",
    "status",
    "partial",
    "summary",
    "warnings",
    "results",
}
_RESULT_FIELDS = {
    "path",
    "status",
    "sha256",
    "signature",
    "error",
    "signature_name",
    "findings",
    "origin",
}
_OPTIONAL_RESULT_FIELDS = {"signature_name", "findings", "origin"}
_FINDING_FIELDS = {"rule", "severity", "title", "detail"}
_SIGNATURE_FIELDS = {
    "id",
    "name",
    "description",
    "source",
    "sha256",
    "reviewed_at",
    "revision",
    "source_url",
    "legacy",
}
_SUMMARY_FIELDS = {
    "analyzed",
    "matches",
    "clean",
    "unclassified",
    "errors",
    "skipped_symlinks",
}
_SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
_MAX_REPORT_BYTES = 25 * 1024 * 1024
_MAX_REPORT_RESULTS = 100_000


class ReportFormatError(ValueError):
    """O relatório JSON não segue o schema v1 suportado pelo GGUARD."""


def _object_without_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ReportFormatError(f"chave JSON duplicada: {key}")
        result[key] = value
    return result


def _require_object(value: object, label: str, fields: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ReportFormatError(f"{label} deve ser um objeto JSON")
    missing = fields - set(value)
    unknown = set(value) - fields
    if missing or unknown:
        details = []
        if missing:
            details.append(f"campos ausentes: {', '.join(sorted(missing))}")
        if unknown:
            details.append(f"campos não suportados: {', '.join(sorted(unknown))}")
        raise ReportFormatError(f"{label}: {'; '.join(details)}")
    return value


def _require_string(
    value: object,
    label: str,
    *,
    allow_empty: bool = False,
    max_length: int = 4096,
) -> str:
    if (
        not isinstance(value, str)
        or "\x00" in value
        or any(0xD800 <= ord(character) <= 0xDFFF for character in value)
        or len(value) > max_length
        or (not allow_empty and not value.strip())
    ):
        raise ReportFormatError(f"{label} deve ser um texto válido")
    return value


def _require_optional_string(
    value: object,
    label: str,
    *,
    allow_empty: bool = False,
) -> str | None:
    return (
        None
        if value is None
        else _require_string(value, label, allow_empty=allow_empty)
    )


def _require_nonnegative_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ReportFormatError(f"{label} deve ser um inteiro não negativo")
    return value


def _signature_from_dict(value: object, index: int) -> SignatureRecord | None:
    if value is None:
        return None
    label = f"assinatura do resultado {index}"
    data = _require_object(value, label, _SIGNATURE_FIELDS)
    identifier = _require_string(data["id"], f"{label}.id")
    name = _require_string(data["name"], f"{label}.name")
    description = _require_string(
        data["description"],
        f"{label}.description",
        allow_empty=True,
    )
    source = _require_string(
        data["source"],
        f"{label}.source",
        allow_empty=True,
    )
    digests = data["sha256"]
    if not isinstance(digests, list) or not digests or len(digests) > 1000:
        raise ReportFormatError(f"{label}.sha256 deve ser uma lista não vazia")
    normalized_digests: list[str] = []
    for digest in digests:
        if not isinstance(digest, str) or not _SHA256_PATTERN.fullmatch(digest):
            raise ReportFormatError(f"{label}.sha256 contém um hash inválido")
        normalized_digests.append(digest.lower())
    reviewed_at = _require_optional_string(data["reviewed_at"], f"{label}.reviewed_at")
    if reviewed_at is not None:
        try:
            if date.fromisoformat(reviewed_at).isoformat() != reviewed_at:
                raise ValueError
        except ValueError as error:
            raise ReportFormatError(f"{label}.reviewed_at não é uma data ISO válida") from error
    revision = data["revision"]
    if revision is not None:
        if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
            raise ReportFormatError(f"{label}.revision deve ser um inteiro positivo ou nulo")
    source_url = _require_optional_string(data["source_url"], f"{label}.source_url")
    if source_url is not None:
        try:
            parsed_url = urlparse(source_url)
        except ValueError as error:
            raise ReportFormatError(f"{label}.source_url é inválido") from error
        if parsed_url.scheme != "https" or not parsed_url.netloc:
            raise ReportFormatError(f"{label}.source_url deve ser um URL HTTPS")
    legacy = data["legacy"]
    if not isinstance(legacy, bool):
        raise ReportFormatError(f"{label}.legacy deve ser booleano")
    return SignatureRecord(
        identifier=identifier,
        name=name,
        description=description,
        source=source,
        sha256=tuple(normalized_digests),
        reviewed_at=reviewed_at,
        revision=revision,
        source_url=source_url,
        legacy=legacy,
    )


def _findings_from_list(value: object, label: str) -> tuple[HeuristicFinding, ...]:
    if not isinstance(value, list) or len(value) > 50:
        raise ReportFormatError(f"{label}.findings deve ser uma lista")
    findings = []
    for index, item in enumerate(value):
        item_label = f"{label}.findings[{index}]"
        data = _require_object(item, item_label, _FINDING_FIELDS)
        severity = _require_string(data["severity"], f"{item_label}.severity")
        if severity not in {"alta", "media"}:
            raise ReportFormatError(f"{item_label}.severity deve ser alta ou media")
        findings.append(
            HeuristicFinding(
                rule=_require_string(data["rule"], f"{item_label}.rule"),
                severity=severity,
                title=_require_string(data["title"], f"{item_label}.title"),
                detail=_require_string(data["detail"], f"{item_label}.detail", max_length=4096),
            )
        )
    return tuple(findings)


def load_report_json(path: Path) -> ScanReport:
    """Lê um relatório GGUARD v1 sem executar conteúdo e valida a estrutura inteira."""
    source = Path(path)
    try:
        with source.open("rb") as report_file:
            contents_bytes = report_file.read(_MAX_REPORT_BYTES + 1)
        if len(contents_bytes) > _MAX_REPORT_BYTES:
            raise ReportFormatError(
                f"relatório excede o limite de {_MAX_REPORT_BYTES // (1024 * 1024)} MiB"
            )
        contents = contents_bytes.decode("utf-8")
        payload = json.loads(contents, object_pairs_hook=_object_without_duplicate_keys)
    except ReportFormatError:
        raise
    except (OSError, UnicodeError, ValueError, RecursionError) as error:
        raise ReportFormatError(f"não foi possível ler o relatório JSON: {error}") from error

    if not isinstance(payload, dict):
        raise ReportFormatError("relatório deve ser um objeto JSON")
    schema_version = payload.get("schema_version")
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version != 1
    ):
        raise ReportFormatError("versão de relatório não suportada; versão aceita: 1")
    data = _require_object(payload, "relatório", _REPORT_FIELDS)
    generated_at = _require_string(data["generated_at"], "generated_at")
    try:
        datetime.fromisoformat(generated_at)
    except ValueError as error:
        raise ReportFormatError("generated_at não é uma data/hora ISO válida") from error

    target_value = _require_optional_string(data["target"], "target")
    engine = _require_string(data["engine"], "engine")
    if engine not in {"sha256", "clamav"}:
        raise ReportFormatError(f"motor de relatório não suportado: {engine}")
    engine_executable = _require_optional_string(
        data["engine_executable"],
        "engine_executable",
    )
    engine_exit_code = data["engine_exit_code"]
    if engine_exit_code is not None and (
        isinstance(engine_exit_code, bool) or not isinstance(engine_exit_code, int)
    ):
        raise ReportFormatError("engine_exit_code deve ser inteiro ou nulo")
    diagnostics = data["engine_diagnostics"]
    if not isinstance(diagnostics, list) or any(
        not isinstance(item, str) or "\x00" in item or len(item) > 65536
        for item in diagnostics
    ):
        raise ReportFormatError("engine_diagnostics deve ser uma lista de textos")
    status_text = _require_string(data["status"], "status")
    if status_text not in {"complete", "interrupted"}:
        raise ReportFormatError("status deve ser complete ou interrupted")
    partial = data["partial"]
    if not isinstance(partial, bool) or partial != (status_text == "interrupted"):
        raise ReportFormatError("status e partial são inconsistentes")

    raw_results = data["results"]
    if not isinstance(raw_results, list) or len(raw_results) > _MAX_REPORT_RESULTS:
        raise ReportFormatError(
            f"results deve ser uma lista com no máximo {_MAX_REPORT_RESULTS} itens"
        )
    results: list[FileScanResult] = []
    for index, value in enumerate(raw_results):
        label = f"resultado {index}"
        if not isinstance(value, dict):
            raise ReportFormatError(f"{label} deve ser um objeto JSON")
        missing_fields = (_RESULT_FIELDS - _OPTIONAL_RESULT_FIELDS) - set(value)
        unknown_fields = set(value) - _RESULT_FIELDS
        if missing_fields or unknown_fields:
            details = []
            if missing_fields:
                details.append(
                    f"campos ausentes: {', '.join(sorted(missing_fields))}"
                )
            if unknown_fields:
                details.append(
                    f"campos não suportados: {', '.join(sorted(unknown_fields))}"
                )
            raise ReportFormatError(f"{label}: {'; '.join(details)}")
        result_data = value
        result_path = _require_string(
            result_data["path"],
            f"{label}.path",
            max_length=32768,
        )
        status_value = _require_string(result_data["status"], f"{label}.status")
        try:
            result_status = ScanStatus(status_value)
        except ValueError as error:
            raise ReportFormatError(f"{label}.status não é suportado") from error
        digest = result_data["sha256"]
        if digest is not None and (
            not isinstance(digest, str) or not _SHA256_PATTERN.fullmatch(digest)
        ):
            raise ReportFormatError(f"{label}.sha256 é inválido")
        signature = _signature_from_dict(result_data["signature"], index)
        signature_name = _require_optional_string(
            result_data.get("signature_name"),
            f"{label}.signature_name",
        )
        findings = _findings_from_list(result_data.get("findings", []), label)
        origin = _require_optional_string(result_data.get("origin"), f"{label}.origin")
        if result_status is ScanStatus.SUSPICIOUS and not findings:
            raise ReportFormatError(f"{label} suspeito precisa conter os sinais encontrados")
        error_text = (
            _require_string(
                result_data["error"],
                f"{label}.error",
                max_length=65536,
            )
            if result_data["error"] is not None
            else None
        )
        if result_status is ScanStatus.MATCH:
            if error_text is not None:
                raise ReportFormatError(f"{label} match não pode conter erro")
        elif signature is not None or signature_name is not None:
            raise ReportFormatError(f"{label} não-match não pode conter assinatura")
        if result_status is ScanStatus.ERROR and error_text is None:
            raise ReportFormatError(f"{label} error precisa conter mensagem técnica")
        if result_status is not ScanStatus.ERROR and error_text is not None:
            raise ReportFormatError(f"{label} não-error não pode conter mensagem de erro")
        results.append(
            FileScanResult(
                path=Path(result_path),
                status=result_status,
                sha256=digest.lower() if isinstance(digest, str) else None,
                signature_name=(
                    signature_name
                    or (signature.name if signature is not None else None)
                ),
                error=error_text,
                signature=signature,
                findings=findings,
                origin=origin,
            )
        )

    raw_summary = data["summary"]
    if isinstance(raw_summary, dict) and "suspicious" in raw_summary:
        summary = _require_object(raw_summary, "summary", _SUMMARY_FIELDS | {"suspicious"})
    else:
        summary = _require_object(raw_summary, "summary", _SUMMARY_FIELDS)
    counts = {
        "analyzed": len(results),
        "matches": sum(item.status is ScanStatus.MATCH for item in results),
        "clean": sum(item.status is ScanStatus.CLEAN for item in results),
        "unclassified": sum(item.status is ScanStatus.UNCLASSIFIED for item in results),
        "errors": sum(item.status is ScanStatus.ERROR for item in results),
    }
    suspicious_count = sum(item.status is ScanStatus.SUSPICIOUS for item in results)
    if "suspicious" in summary:
        counts["suspicious"] = suspicious_count
    elif suspicious_count:
        raise ReportFormatError("summary.suspicious ausente para resultados suspeitos")
    for key, actual in counts.items():
        if _require_nonnegative_integer(summary[key], f"summary.{key}") != actual:
            raise ReportFormatError(f"summary.{key} não corresponde aos resultados")
    skipped_symlinks = _require_nonnegative_integer(
        summary["skipped_symlinks"],
        "summary.skipped_symlinks",
    )
    warnings = data["warnings"]
    if not isinstance(warnings, list) or any(
        not isinstance(item, str) or "\x00" in item or len(item) > 4096
        for item in warnings
    ):
        raise ReportFormatError("warnings deve ser uma lista de textos")
    return ScanReport(
        results=results,
        skipped_symlinks=skipped_symlinks,
        cancelled=partial,
        target=Path(target_value) if target_value is not None else None,
        engine=engine,
        engine_executable=engine_executable,
        engine_exit_code=engine_exit_code,
        engine_diagnostics=list(diagnostics),
    )

def _signature_to_dict(record: SignatureRecord) -> dict[str, Any]:
    return {
        "id": record.identifier,
        "name": record.name,
        "description": record.description,
        "source": record.source,
        "sha256": list(record.sha256),
        "reviewed_at": record.reviewed_at,
        "revision": record.revision,
        "source_url": record.source_url,
        "legacy": record.legacy,
    }


def _result_to_dict(result: FileScanResult) -> dict[str, Any]:
    return {
        "path": str(result.path),
        "status": result.status.value,
        "sha256": result.sha256,
        "signature_name": result.signature_name,
        "signature": (
            _signature_to_dict(result.signature) if result.signature is not None else None
        ),
        "error": result.error,
        "findings": [
            {
                "rule": finding.rule,
                "severity": finding.severity,
                "title": finding.title,
                "detail": finding.detail,
            }
            for finding in result.findings
        ],
        "origin": result.origin,
    }


def report_to_dict(
    report: ScanReport,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    matches = len(report.matches)
    clean = len(report.clean)
    unclassified = len(report.unclassified)
    errors = len(report.errors)
    suspicious = len(report.suspicious)
    partial = report.cancelled
    warnings = []
    if suspicious:
        warnings.append(
            "Suspeito indica sinais de alerta encontrados por regras; não é "
            "confirmação de vírus nem de segurança."
        )
    if unclassified:
        warnings.append(
            "Não classificado não significa seguro; a base local pode estar incompleta."
        )
    if partial:
        warnings.append(
            "Relatório parcial: a análise foi interrompida e arquivos restantes "
            "não foram analisados."
        )
    if report.engine == "clamav":
        warnings.extend(
            (
                "O GGUARD não verifica nem atualiza a atualidade da base local do ClamAV; "
                "consulte e atualize-a diretamente no ClamAV.",
                "A integração não é certificação de segurança nem oferece proteção em tempo real.",
            )
        )
        if clean:
            warnings.append(
                "Sem detecção pelo ClamAV não prova que os arquivos estejam seguros."
            )

    timestamp = generated_at or datetime.now().astimezone()
    return {
        "schema_version": 1,
        "generated_at": timestamp.isoformat(timespec="seconds"),
        "target": str(report.target) if report.target is not None else None,
        "engine": report.engine,
        "engine_executable": report.engine_executable,
        "engine_exit_code": report.engine_exit_code,
        "engine_diagnostics": list(report.engine_diagnostics),
        "status": "interrupted" if partial else "complete",
        "partial": partial,
        "summary": {
            "analyzed": len(report.results),
            "matches": matches,
            "clean": clean,
            "unclassified": unclassified,
            "suspicious": suspicious,
            "errors": errors,
            "skipped_symlinks": report.skipped_symlinks,
        },
        "warnings": warnings,
        "results": [_result_to_dict(result) for result in report.results],
    }


def save_report_json(
    report: ScanReport,
    path: Path,
    *,
    overwrite: bool = False,
) -> Path:
    destination = Path(path)
    contents = json.dumps(
        report_to_dict(report),
        ensure_ascii=False,
        indent=2,
    ) + "\n"
    temporary_path: Path | None = None
    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".gguard-report-",
            suffix=".tmp",
            dir=destination.parent,
        )
        temporary_path = Path(temporary_name)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as report_file:
            report_file.write(contents)
            report_file.flush()
            os.fsync(report_file.fileno())

        if overwrite:
            os.replace(temporary_path, destination)
        else:
            os.link(temporary_path, destination)
            temporary_path.unlink()
        temporary_path = None
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass
    return destination
