"""Detecção de pendrives, cartões de memória e HDs externos.

O monitor consulta as unidades a cada poucos segundos. Uma unidade
"removível" que aparece, ou uma unidade fixa nova (HD/SSD externo por USB),
é informada ao GGUARD, que faz uma varredura completa e passa a vigiá-la.
"""

from __future__ import annotations

import logging
import os
import string
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from threading import Event

from .hashcache import HashCache
from .heuristics import check_drive_root
from .models import FileScanResult, ScanReport, ScanStatus
from .scanner import ResultCallback, scan_path
from .signatures import SignatureMap

_LOG = logging.getLogger(__name__)
DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3
POLL_SECONDS = 2.0

DriveLister = Callable[[], dict[Path, str]]
DriveCallback = Callable[[Path], None]


def list_drives() -> dict[Path, str]:
    """Unidades atuais e seu tipo ("removable" ou "fixed")."""
    if sys.platform == "win32":
        return _list_windows_drives()
    return _list_unix_mounts()


def _list_windows_drives() -> dict[Path, str]:
    import ctypes

    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined,unused-ignore]
    # Sem isso, um leitor de cartão vazio abriria a janela "Não há disco".
    previous_mode = kernel32.SetErrorMode(0x0001)
    drives: dict[Path, str] = {}
    try:
        mask = kernel32.GetLogicalDrives()
        for index, letter in enumerate(string.ascii_uppercase):
            if not mask & (1 << index) or letter in "AB":
                continue
            root = f"{letter}:\\"
            drive_type = kernel32.GetDriveTypeW(root)
            if drive_type not in (DRIVE_REMOVABLE, DRIVE_FIXED):
                continue
            if not os.path.exists(root):  # leitor de cartão sem cartão
                continue
            drives[Path(root)] = "removable" if drive_type == DRIVE_REMOVABLE else "fixed"
    finally:
        kernel32.SetErrorMode(previous_mode)
    return drives


def _list_unix_mounts() -> dict[Path, str]:
    user = os.environ.get("USER") or os.environ.get("USERNAME") or ""
    drives: dict[Path, str] = {}
    for base in (Path("/media") / user, Path("/run/media") / user, Path("/Volumes")):
        try:
            children = list(base.iterdir()) if base.is_dir() else []
        except OSError:
            continue
        for child in children:
            if child.is_dir() and not child.is_symlink():
                drives[child] = "removable"
    return drives


class DriveMonitor:
    """Avisa quando uma unidade externa é conectada ou removida."""

    def __init__(
        self,
        on_added: DriveCallback,
        on_removed: DriveCallback,
        *,
        lister: DriveLister = list_drives,
        poll_seconds: float = POLL_SECONDS,
    ) -> None:
        self._on_added = on_added
        self._on_removed = on_removed
        self._lister = lister
        self._poll_seconds = poll_seconds
        self._stop = Event()
        self._thread: threading.Thread | None = None
        self._baseline_fixed: set[Path] = set()
        self._known: set[Path] = set()

    def _external(self, drives: dict[Path, str]) -> set[Path]:
        return {
            root
            for root, kind in drives.items()
            if kind == "removable" or root not in self._baseline_fixed
        }

    def start(self) -> set[Path]:
        """Começa a monitorar; devolve as unidades externas já conectadas."""
        drives = self._safe_list()
        self._baseline_fixed = {root for root, kind in drives.items() if kind == "fixed"}
        self._known = self._external(drives)
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="gguard-unidades", daemon=True)
        self._thread.start()
        return set(self._known)

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
            self._thread = None

    def _safe_list(self) -> dict[Path, str]:
        try:
            return self._lister()
        except OSError:
            _LOG.exception("falha ao listar unidades")
            return {}

    def poll(self) -> None:
        current = self._external(self._safe_list())
        for root in sorted(current - self._known):
            self._known.add(root)
            self._notify(self._on_added, root)
        for root in sorted(self._known - current):
            self._known.discard(root)
            self._notify(self._on_removed, root)

    def _notify(self, callback: DriveCallback, root: Path) -> None:
        try:
            callback(root)
        except Exception:  # o monitor não pode parar por causa de um callback
            _LOG.exception("falha ao tratar unidade %s", root)

    def _run(self) -> None:
        while not self._stop.wait(self._poll_seconds):
            self.poll()


_SYSTEM_FOLDERS = frozenset({"system volume information", "$recycle.bin"})


def _is_system_noise(result: FileScanResult) -> bool:
    """Pastas do sistema que o Windows bloqueia em toda unidade: não são alerta."""
    return result.status is ScanStatus.ERROR and any(
        part.lower() in _SYSTEM_FOLDERS for part in result.path.parts
    )


def scan_drive(
    root: Path,
    signatures: SignatureMap,
    on_result: ResultCallback | None = None,
    cancel_event: Event | None = None,
    hash_cache: HashCache | None = None,
) -> ScanReport:
    """Varredura completa de uma unidade externa, com as regras de pendrive."""
    report = ScanReport(target=root)

    def forward(result: FileScanResult) -> None:
        if on_result is not None and not _is_system_noise(result):
            on_result(result)

    for path, finding in check_drive_root(root):
        result = FileScanResult(path=path, status=ScanStatus.SUSPICIOUS, findings=(finding,))
        report.results.append(result)
        forward(result)
    files = scan_path(
        root, signatures, forward, cancel_event, removable=True, hash_cache=hash_cache
    )
    report.results.extend(item for item in files.results if not _is_system_noise(item))
    report.skipped_symlinks = files.skipped_symlinks
    report.cancelled = files.cancelled
    return report
