"""Auditoria do GGUARD: o que aconteceu, por quê, e o que foi feito.

Cada linha de ``%LOCALAPPDATA%\\GGUARD\\auditoria.jsonl`` registra um alerta ou
uma ação (isolar, restaurar, excluir, confiar, encerrar processo, ligar ou
desligar a guarda), com o motivo (assinatura, regra de suspeita, ClamAV,
ransomware), a origem (guarda, pendrive, verificação manual…) e o resultado.
O arquivo gira ao passar de 5 MB (o anterior vira ``auditoria.1.jsonl``).
"""

from __future__ import annotations

import contextlib
import json
import os
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .models import FileScanResult, ScanStatus
from .paths import data_dir

MAX_BYTES = 5 * 1024 * 1024
_LOCK = threading.Lock()

ACTION_LABELS = {
    "alerta": "Alerta",
    "isolar": "Isolou",
    "restaurar": "Restaurou",
    "excluir": "Excluiu da quarentena",
    "confiar": "Marcou como confiável",
    "ignorar-pasta": "Passou a ignorar a pasta",
    "desconfiar": "Removeu dos confiáveis",
    "encerrar-processo": "Encerrou processo",
    "guarda-ligada": "Guarda ligada",
    "guarda-desligada": "Guarda desligada",
    "guarda-reiniciada": "Guarda reiniciada automaticamente",
    "integridade": "Problema de integridade",
    "assinaturas": "Assinaturas online",
    "verificacao": "Verificação completa",
}


def audit_path() -> Path:
    return data_dir() / "auditoria.jsonl"


def reason_for(result: FileScanResult) -> dict[str, Any]:
    """Motivo estruturado de um resultado: por que ele disparou."""
    if result.status is ScanStatus.MATCH:
        return {"tipo": "assinatura", "descricao": result.signature_name or "lista local"}
    if result.findings:
        return {
            "tipo": "ransomware"
            if any(finding.rule == "ransomware" for finding in result.findings)
            else "heuristica",
            "regras": [finding.rule for finding in result.findings],
            "descricao": "; ".join(finding.title for finding in result.findings),
        }
    if result.status is ScanStatus.ERROR:
        return {"tipo": "erro", "descricao": result.error or "falha de leitura"}
    return {"tipo": "nenhum", "descricao": ""}


def record(
    action: str,
    *,
    target: str | Path | None = None,
    reason: dict[str, Any] | str | None = None,
    source: str | None = None,
    outcome: str = "ok",
    details: dict[str, Any] | None = None,
    path: Path | None = None,
) -> None:
    """Acrescenta uma linha. Nunca levanta erro: auditar não pode quebrar a ação."""
    entry: dict[str, Any] = {
        "quando": datetime.now().isoformat(timespec="seconds"),
        "acao": action,
        "alvo": str(target) if target is not None else None,
        "motivo": {"descricao": reason} if isinstance(reason, str) else reason,
        "fonte": source,
        "resultado": outcome,
        "pid": os.getpid(),
    }
    if details:
        entry["detalhes"] = details
    destination = path or audit_path()
    with _LOCK, contextlib.suppress(OSError):
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists() and destination.stat().st_size > MAX_BYTES:
            os.replace(destination, destination.with_name("auditoria.1.jsonl"))
        with destination.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(entry, ensure_ascii=False) + "\n")


def record_result(
    action: str,
    result: FileScanResult,
    *,
    source: str | None = None,
    outcome: str = "ok",
    details: dict[str, Any] | None = None,
    path: Path | None = None,
) -> None:
    extra = {"sha256": result.sha256, **(details or {})}
    if result.origin:
        extra["origem_download"] = result.origin
    record(
        action,
        target=result.path,
        reason=reason_for(result),
        source=source,
        outcome=outcome,
        details=extra,
        path=path,
    )


@dataclass(frozen=True)
class AuditEntry:
    when: str
    action: str
    target: str | None
    reason: str
    source: str | None
    outcome: str
    raw: dict[str, Any]

    def line(self) -> str:
        label = ACTION_LABELS.get(self.action, self.action)
        when = self.when.replace("T", " ")
        parts = [when, label]
        if self.target:
            parts.append(Path(self.target).name or self.target)
        if self.reason:
            parts.append(f"— {self.reason}")
        if self.source:
            parts.append(f"[{self.source}]")
        if self.outcome != "ok":
            parts.append(f"(resultado: {self.outcome})")
        return "  ".join(parts)


def read_entries(limit: int = 300, path: Path | None = None) -> list[AuditEntry]:
    """Últimas ``limit`` entradas, mais recentes primeiro."""
    source = path or audit_path()
    lines: list[str] = []
    for candidate in (source.with_name("auditoria.1.jsonl"), source):
        with contextlib.suppress(OSError):
            lines.extend(candidate.read_text(encoding="utf-8").splitlines())
    entries: list[AuditEntry] = []
    for line in reversed(lines[-limit:] if limit else lines):
        try:
            data = json.loads(line)
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue
        reason = data.get("motivo") or {}
        entries.append(
            AuditEntry(
                when=str(data.get("quando", "")),
                action=str(data.get("acao", "")),
                target=data.get("alvo"),
                reason=str(reason.get("descricao", "")) if isinstance(reason, dict) else "",
                source=data.get("fonte"),
                outcome=str(data.get("resultado", "ok")),
                raw=data,
            )
        )
    return entries


def format_entries(entries: Iterable[AuditEntry]) -> list[str]:
    return [entry.line() for entry in entries]
