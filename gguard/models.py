from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from .signatures import SignatureRecord


class ScanStatus(str, Enum):
    MATCH = "match"
    CLEAN = "clean"
    UNCLASSIFIED = "unclassified"
    ERROR = "error"
    SUSPICIOUS = "suspicious"


@dataclass(frozen=True)
class HeuristicFinding:
    """Um sinal de comportamento suspeito encontrado por regra (não é confirmação)."""

    rule: str
    severity: str  # "alta" ou "media"
    title: str
    detail: str


@dataclass(frozen=True)
class FileScanResult:
    path: Path
    status: ScanStatus
    sha256: str | None = None
    signature_name: str | None = None
    error: str | None = None
    signature: SignatureRecord | None = None
    findings: tuple[HeuristicFinding, ...] = ()
    origin: str | None = None


@dataclass
class ScanReport:
    results: list[FileScanResult] = field(default_factory=list)
    skipped_symlinks: int = 0
    cancelled: bool = False
    target: Path | None = None
    engine: str = "sha256"
    engine_executable: str | None = None
    engine_exit_code: int | None = None
    engine_diagnostics: list[str] = field(default_factory=list)

    @property
    def matches(self) -> list[FileScanResult]:
        return [result for result in self.results if result.status is ScanStatus.MATCH]

    @property
    def clean(self) -> list[FileScanResult]:
        return [result for result in self.results if result.status is ScanStatus.CLEAN]

    @property
    def unclassified(self) -> list[FileScanResult]:
        return [
            result
            for result in self.results
            if result.status is ScanStatus.UNCLASSIFIED
        ]

    @property
    def suspicious(self) -> list[FileScanResult]:
        return [result for result in self.results if result.status is ScanStatus.SUSPICIOUS]

    @property
    def errors(self) -> list[FileScanResult]:
        return [result for result in self.results if result.status is ScanStatus.ERROR]
