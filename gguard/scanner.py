import hashlib
import os
from collections.abc import Callable, Iterator
from pathlib import Path
from threading import Event

from .fileio import open_for_scan
from .hashcache import HashCache
from .heuristics import analyze_file
from .models import FileScanResult, HeuristicFinding, ScanReport, ScanStatus
from .quarantine import DEFAULT_TRUSTED, TrustedHashes
from .signatures import SignatureMap, SignatureRecord

CHUNK_SIZE = 1024 * 1024
ResultCallback = Callable[[FileScanResult], None]


def _record_result(
    report: ScanReport,
    result: FileScanResult,
    on_result: ResultCallback | None,
) -> None:
    report.results.append(result)
    if on_result is not None:
        on_result(result)


def _iter_files(
    root: Path,
    report: ScanReport,
    on_result: ResultCallback | None,
    cancel_event: Event | None,
) -> Iterator[Path]:
    try:
        with os.scandir(root) as entries:
            for entry in entries:
                if cancel_event is not None and cancel_event.is_set():
                    report.cancelled = True
                    return
                try:
                    if entry.is_symlink():
                        report.skipped_symlinks += 1
                    elif entry.is_dir(follow_symlinks=False):
                        yield from _iter_files(
                            Path(entry.path),
                            report,
                            on_result,
                            cancel_event,
                        )
                    elif entry.is_file(follow_symlinks=False):
                        yield Path(entry.path)
                except OSError as error:
                    _record_result(
                        report,
                        FileScanResult(
                            path=Path(entry.path),
                            status=ScanStatus.ERROR,
                            error=str(error),
                        ),
                        on_result,
                    )
    except OSError as error:
        _record_result(
            report,
            FileScanResult(path=root, status=ScanStatus.ERROR, error=str(error)),
            on_result,
        )


def _hash_file(path: Path, cancel_event: Event | None = None) -> str | None:
    digest = hashlib.sha256()
    with open_for_scan(path) as file_to_scan:
        while cancel_event is None or not cancel_event.is_set():
            chunk = file_to_scan.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    if cancel_event is not None and cancel_event.is_set():
        return None
    return digest.hexdigest()


def classify_file(
    path: Path,
    digest: str,
    signature: SignatureRecord | None,
    *,
    heuristics: bool = True,
    removable: bool = False,
    trusted: TrustedHashes | None = None,
) -> FileScanResult:
    """Monta o resultado: assinatura conhecida > sinais suspeitos > não classificado.

    Arquivos que o usuário marcou como confiáveis nunca geram alerta.
    """
    if (trusted or DEFAULT_TRUSTED).contains(digest):
        return FileScanResult(path=path, status=ScanStatus.UNCLASSIFIED, sha256=digest)
    findings: tuple[HeuristicFinding, ...] = ()
    origin: str | None = None
    if heuristics:
        found, origin = analyze_file(path, removable=removable)
        findings = tuple(found)
    if signature is not None:
        status = ScanStatus.MATCH
    elif findings:
        status = ScanStatus.SUSPICIOUS
    else:
        status = ScanStatus.UNCLASSIFIED
    return FileScanResult(
        path=path,
        status=status,
        sha256=digest,
        signature_name=signature.name if signature else None,
        signature=signature,
        findings=findings,
        origin=origin,
    )


def scan_path(
    path: Path,
    signatures: SignatureMap,
    on_result: ResultCallback | None = None,
    cancel_event: Event | None = None,
    *,
    heuristics: bool = True,
    removable: bool = False,
    hash_cache: HashCache | None = None,
) -> ScanReport:
    """Analisa um arquivo ou pasta recursivamente sem alterar seu conteúdo."""
    root = Path(path)
    if not root.exists() and not root.is_symlink():
        raise FileNotFoundError(f"caminho não encontrado: {root}")

    report = ScanReport(target=root)
    if root.is_symlink():
        report.skipped_symlinks = 1
        return report

    try:
        if root.is_dir():
            files = _iter_files(root, report, on_result, cancel_event)
        elif root.is_file():
            files = iter((root,))
        else:
            raise ValueError(f"o caminho não é um arquivo nem uma pasta: {root}")

        for file_path in files:
            if cancel_event is not None and cancel_event.is_set():
                report.cancelled = True
                break
            try:
                digest = (
                    hash_cache.hash_file(file_path, _hash_file, cancel_event)
                    if hash_cache is not None
                    else _hash_file(file_path, cancel_event)
                )
            except OSError as error:
                _record_result(
                    report,
                    FileScanResult(
                        path=file_path,
                        status=ScanStatus.ERROR,
                        error=str(error),
                    ),
                    on_result,
                )
                continue

            if digest is None:
                report.cancelled = True
                break

            _record_result(
                report,
                classify_file(
                    file_path,
                    digest,
                    signatures.get(digest),
                    heuristics=heuristics,
                    removable=removable,
                ),
                on_result,
            )
    except OSError as error:
        raise OSError(f"não foi possível acessar {root}: {error}") from error

    return report
