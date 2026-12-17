"""Guarda em tempo real do GGUARD.

Vigia pastas escolhidas pelo usuário e analisa, com o motor SHA-256 local,
todo arquivo criado, alterado, renomeado ou movido para dentro delas. A guarda
continua somente leitura: ela avisa, mas não apaga, move nem bloqueia arquivos.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime
from pathlib import Path

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from . import audit
from .drives import DriveMonitor, list_drives, scan_drive
from .hashcache import HashCache
from .heuristics import (
    ALTA,
    BIDI_CHARACTERS,
    EXECUTABLE_EXTENSIONS,
    MEDIA,
    SCRIPT_EXTENSIONS,
    suspicious_name_words,
)
from .models import FileScanResult, HeuristicFinding, ScanReport, ScanStatus
from .paths import data_dir
from .processes import ProcessAlert, ProcessMonitor
from .ransomware import (
    CANARY_PREFIX,
    CanaryManager,
    RansomwareAlert,
    RansomwareDetector,
    SuspectProcess,
)
from .scanner import _hash_file, classify_file
from .signatures import SignatureMap

# Arquivos ainda em download/gravação: o navegador renomeia ao terminar e a
# guarda analisa o nome final.
TEMPORARY_SUFFIXES = (
    ".crdownload",
    ".part",
    ".partial",
    ".download",
    ".tmp",
    ".temp",
    ".opdownload",
)
DEFAULT_MAX_FILE_SIZE = 512 * 1024 * 1024
DEFAULT_SETTLE_SECONDS = 1.5
MAX_LOCKED_RETRIES = 20
POLL_INTERVAL = 0.25
RECENT_CACHE_LIMIT = 5000

# Na proteção do computador inteiro, fora das pastas principais, só estes tipos
# são analisados (o resto do disco muda o tempo todo e não executa código).
BROAD_EXTENSIONS = (
    EXECUTABLE_EXTENSIONS
    | SCRIPT_EXTENSIONS
    | frozenset(
        {
            ".dll", ".sys", ".ocx", ".drv", ".iso", ".img", ".vhd", ".vhdx",
            ".zip", ".rar", ".7z", ".docm", ".xlsm", ".pptm", ".dotm", ".xlam",
            ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".rtf", ".one", ".chm",
            ".reg", ".appx", ".msix", ".application", ".xll",
        }
    )
)
# Pastas que mudam sem parar e não interessam (cache, sistema, projetos).
BROAD_EXCLUDED_PARTS = frozenset(
    {
        "$recycle.bin", "system volume information", "winsxs", "softwaredistribution",
        "prefetch", "__pycache__", ".git", "node_modules", ".venv", "venv",
        "site-packages", "cache", "cache2", "code cache", "gpucache", "shadercache",
        "dawncache", "inetcache", "webcache", "crashpad", "logs", "temporary internet files",
        "windowsapps", "packages", ".gradle", ".m2", ".cargo", ".rustup", ".nuget",
    }
)

# Documentos comuns ficam fora da verificação inicial (são muitos e raramente
# executam algo); continuam sendo analisados quando chegam ou mudam.
_PLAIN_DOCUMENTS = frozenset({".pdf", ".doc", ".docx", ".xls", ".xlsx", ".rtf"})

GuardCallback = Callable[["GuardEvent"], None]
DriveEventCallback = Callable[["DriveEvent"], None]
_LOG = logging.getLogger(__name__)


def default_watch_folders(home: Path | None = None) -> list[Path]:
    """Pastas por onde costumam chegar arquivos novos (as que existirem)."""
    base = home or Path.home()
    candidates = [base / "Downloads", base / "Desktop", base / "Documents"]
    public_desktop = os.environ.get("PUBLIC")
    if home is None and public_desktop:
        candidates.append(Path(public_desktop) / "Desktop")
    return [folder for folder in candidates if folder.is_dir()]


def default_protected_folders(home: Path | None = None) -> list[Path]:
    """Pastas pessoais protegidas contra ransomware (só as que existirem)."""
    base = home or Path.home()
    names = ("Documents", "Desktop", "Pictures", "Videos", "Music", "Downloads", "OneDrive")
    return [base / name for name in names if (base / name).is_dir()]


def guard_data_dir() -> Path:
    """Pasta de dados do usuário onde a guarda grava o histórico de detecções."""
    return data_dir()


def _default_excluded_prefixes() -> tuple[str, ...]:
    """Caminhos nunca analisados na proteção ampla: Windows e dados do GGUARD."""
    prefixes = [str(data_dir()).lower()]
    windows = os.environ.get("WINDIR") or os.environ.get("SystemRoot")
    if windows:
        prefixes.append(windows.lower().rstrip("\\") + "\\")
    return tuple(prefixes)


@dataclass(frozen=True)
class GuardEvent:
    """Um arquivo analisado (ou que não pôde ser analisado) pela guarda."""

    timestamp: datetime
    result: FileScanResult
    note: str | None = None
    source: str = "guarda"  # "guarda", "pendrive", "inicial", "agendada" ou "processo"
    # Em alertas de ransomware: processos que mais gravavam no disco.
    processes: tuple[SuspectProcess, ...] = ()

    @property
    def is_ransomware(self) -> bool:
        return any(finding.rule == "ransomware" for finding in self.result.findings)

    @property
    def is_detection(self) -> bool:
        """Corresponde a uma assinatura conhecida."""
        return self.result.status is ScanStatus.MATCH

    @property
    def is_suspicious(self) -> bool:
        return self.result.status is ScanStatus.SUSPICIOUS

    @property
    def is_alert(self) -> bool:
        return self.is_detection or self.is_suspicious

    @property
    def is_urgent(self) -> bool:
        """Merece notificação imediata: assinatura ou sinal de gravidade alta."""
        return self.is_detection or any(
            finding.severity == ALTA for finding in self.result.findings
        )

    @property
    def is_error(self) -> bool:
        return self.result.status is ScanStatus.ERROR


@dataclass(frozen=True)
class DriveEvent:
    """Pendrive/HD externo conectado, verificado ou removido."""

    kind: str  # "conectada", "verificada", "removida", "verificacao-inicial/agendada"
    root: Path
    report: ScanReport | None = None
    # Quantos arquivos foram analisados (vindo do serviço, o relatório traz só
    # os alertas; aqui fica o total).
    checked: int | None = None

    @property
    def analyzed_count(self) -> int:
        if self.checked is not None:
            return self.checked
        return len(self.report.results) if self.report is not None else 0

    @property
    def alerts(self) -> int:
        if self.report is None:
            return 0
        return len(self.report.matches) + len(self.report.suspicious)


@dataclass
class _Pending:
    last_event: float
    size: int | None = None
    attempts: int = 0
    generation: int = 0


def is_temporary_name(path: Path) -> bool:
    name = path.name.lower()
    return name.startswith("~$") or name.endswith(TEMPORARY_SUFFIXES)


class _Handler(FileSystemEventHandler):
    def __init__(self, guard: RealTimeGuard) -> None:
        self._guard = guard

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        if event.event_type in ("created", "modified", "moved", "deleted"):
            source = Path(os.fsdecode(event.src_path))
            target = getattr(event, "dest_path", "") or ""
            self._guard.observe_activity(
                event.event_type, source, Path(os.fsdecode(target)) if target else None
            )
        if event.event_type in ("created", "modified", "closed"):
            self._guard.notify_path(Path(os.fsdecode(event.src_path)))
        elif event.event_type == "moved":
            destination = getattr(event, "dest_path", "") or ""
            if destination:
                self._guard.notify_path(Path(os.fsdecode(destination)))


@dataclass
class GuardStats:
    analyzed: int = 0
    detections: int = 0
    suspicious: int = 0
    errors: int = 0
    skipped: int = 0
    started_at: datetime | None = None
    folders: list[Path] = field(default_factory=list)


class RealTimeGuard:
    """Observa pastas e analisa cada arquivo novo ou alterado.

    ``on_event`` é chamado na thread interna da guarda; interfaces gráficas
    devem repassar o evento para a thread principal.
    """

    def __init__(
        self,
        signatures: SignatureMap,
        on_event: GuardCallback | None = None,
        *,
        settle_seconds: float = DEFAULT_SETTLE_SECONDS,
        max_file_size: int = DEFAULT_MAX_FILE_SIZE,
        detection_log: Path | None = None,
        observer_factory: Callable[[], object] = Observer,
        watch_removable: bool = False,
        on_drive: DriveEventCallback | None = None,
        drive_lister: Callable[[], dict[Path, str]] = list_drives,
        ignored_folders: Iterable[Path] = (),
        scan_new_drives: bool = True,
        whole_computer: bool = False,
        initial_scan: bool = False,
        hash_cache: HashCache | None = None,
        ransomware_protection: bool = False,
        protected_folders: Iterable[Path] = (),
        canaries: CanaryManager | None = None,
        suspect_finder: Callable[[], list[SuspectProcess]] | None = None,
        process_protection: bool = False,
        process_monitor_factory: Callable[..., ProcessMonitor] = ProcessMonitor,
    ) -> None:
        self._signatures = signatures
        self._on_event = on_event
        self._settle_seconds = settle_seconds
        self._max_file_size = max_file_size
        self._detection_log = detection_log
        self._observer_factory = observer_factory
        self._observer: object | None = None
        self._worker: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._pending: dict[Path, _Pending] = {}
        self._recent: dict[Path, tuple[int, int]] = {}
        self._watches: dict[Path, object] = {}
        self._handler = _Handler(self)
        self._removable_roots: set[Path] = set()
        self._broad_roots: set[Path] = set()
        self._whole_computer = whole_computer
        self._initial_scan = initial_scan
        self._hash_cache = hash_cache
        self._protected_requested = [Path(folder) for folder in protected_folders]
        self._protect_only: set[Path] = set()
        self._canaries = canaries
        self._process_protection = process_protection
        self._process_monitor_factory = process_monitor_factory
        self._process_monitor: ProcessMonitor | None = None
        self._ransomware: RansomwareDetector | None = (
            RansomwareDetector(self._on_ransomware, find_suspects=suspect_finder)
            if ransomware_protection
            else None
        )
        self._initial_thread: threading.Thread | None = None
        self._excluded_prefixes = _default_excluded_prefixes()
        self._watch_removable = watch_removable
        self._on_drive = on_drive
        self._drive_lister = drive_lister
        self.set_ignored_folders(ignored_folders)
        self._scan_new_drives = scan_new_drives
        self._drive_monitor: DriveMonitor | None = None
        self._drive_scans: dict[Path, threading.Event] = {}
        self.stats = GuardStats()

    # ----------------------------------------------------------------- estado
    @property
    def is_running(self) -> bool:
        return self._worker is not None and self._worker.is_alive()

    def set_signatures(self, signatures: SignatureMap) -> None:
        with self._lock:
            self._signatures = signatures
            self._recent.clear()

    def start(self, folders: Iterable[Path]) -> list[Path]:
        """Começa a vigiar ``folders``; devolve as pastas realmente vigiadas."""
        if self.is_running:
            raise RuntimeError("a guarda já está ativa")
        unique = {Path(folder).expanduser().resolve() for folder in folders}
        valid = sorted(folder for folder in unique if folder.is_dir())
        if not valid and not self._watch_removable and not self._whole_computer:
            raise ValueError("nenhuma pasta válida para vigiar")
        observer = self._observer_factory()
        self._observer = observer
        self._watches.clear()
        self._removable_roots.clear()
        self._broad_roots.clear()
        watched = [folder for folder in valid if self.add_folder(folder)]
        self._protect_only.clear()
        if self._ransomware is not None:
            extra = {
                Path(folder).expanduser().resolve()
                for folder in self._protected_requested
                if Path(folder).is_dir()
            } - set(watched)
            for folder in sorted(extra):
                if self.add_folder(folder):
                    self._protect_only.add(folder)
            if self._canaries is not None:
                # Iscas criadas ANTES de começar a ouvir: a criação não vira alerta.
                self._ransomware.set_canaries(
                    self._canaries.ensure(sorted(set(watched) | self._protect_only))
                )
        if self._whole_computer:
            for root in self._system_roots():
                if self.add_folder(root, broad=True):
                    watched.append(root)
        observer.start()  # type: ignore[attr-defined]
        self._stop.clear()
        self.stats = GuardStats(started_at=datetime.now(), folders=list(watched))
        self._worker = threading.Thread(
            target=self._run, name="gguard-guarda", daemon=True
        )
        self._worker.start()
        if self._watch_removable:
            monitor = DriveMonitor(
                self._drive_added, self._drive_removed, lister=self._drive_lister
            )
            # Unidades já conectadas passam a ser vigiadas, sem varredura completa.
            for root in sorted(monitor.start()):
                self._attach_drive(root, scan=False)
            self._drive_monitor = monitor
        if self._process_protection:
            process_monitor = self._process_monitor_factory(
                on_alert=self._on_process_alert, analyze_file=self._analyze_executable
            )
            process_monitor.start()
            self._process_monitor = process_monitor
        if self._initial_scan:
            self._initial_thread = threading.Thread(
                target=self._run_initial_scan, name="gguard-verificacao-inicial", daemon=True
            )
            self._initial_thread.start()
        return watched

    # ------------------------------------------------------ verificação inicial
    def initial_scan_targets(self) -> list[Path]:
        """Pastas principais + pastas Inicializar (onde vírus voltam no boot)."""
        targets = [
            folder
            for folder in sorted(self._watches)
            if folder not in self._broad_roots and folder not in self._removable_roots
        ]
        for variable, tail in (
            ("APPDATA", ("Microsoft", "Windows", "Start Menu", "Programs", "Startup")),
            ("PROGRAMDATA", ("Microsoft", "Windows", "Start Menu", "Programs", "StartUp")),
        ):
            base = os.environ.get(variable)
            if base:
                startup = Path(base).joinpath(*tail)
                if startup.is_dir() and startup not in targets:
                    targets.append(startup)
        return targets

    def _initial_candidates(self, folder: Path) -> Iterable[Path]:
        if self.is_ignored(folder):
            return
        for current, directories, files in os.walk(folder):
            directories[:] = [
                name
                for name in directories
                if name.lower() not in BROAD_EXCLUDED_PARTS
                and not self.is_ignored(Path(current) / name)
            ]
            for name in files:
                path = Path(current) / name
                if is_temporary_name(path):
                    continue
                # Só o que pode executar código ou tem nome suspeito: é rápido mesmo
                # com Documentos grandes.
                if (
                    path.suffix.lower() in BROAD_EXTENSIONS - _PLAIN_DOCUMENTS
                    or any(character in BIDI_CHARACTERS for character in name)
                    or suspicious_name_words(name)
                ):
                    yield path

    def _run_initial_scan(self) -> None:
        report = ScanReport(target=Path("verificação inicial"))
        for folder in self.initial_scan_targets():
            for path in self._initial_candidates(folder):
                if self._stop.is_set():
                    report.cancelled = True
                    break
                try:
                    if path.is_symlink() or path.stat().st_size > self._max_file_size:
                        continue
                    digest = self._digest(path)
                except OSError:
                    continue
                if digest is None:
                    report.cancelled = True
                    break
                result = classify_file(
                    path,
                    digest,
                    self._signatures.get(digest),
                    removable=self._is_removable(path),
                )
                report.results.append(result)
                if result.status in (ScanStatus.MATCH, ScanStatus.SUSPICIOUS):
                    self._emit(result, source="inicial")
            if report.cancelled:
                break
        if not self._stop.is_set():
            self._emit_drive(DriveEvent("verificacao-inicial", Path(""), report))

    # ------------------------------------------------------- pastas ignoradas
    def set_ignored_folders(self, folders: Iterable[Path]) -> None:
        """Pastas que não são analisadas (o anti-ransomware continua valendo nelas)."""
        normalized = []
        for folder in folders:
            # realpath expande nomes curtos do Windows (RUNNER~1 → runneradmin), que é
            # como os caminhos chegam da guarda (pastas vigiadas já resolvidas).
            for variant in (os.path.abspath(str(folder)), os.path.realpath(str(folder))):
                text = os.path.normcase(variant).rstrip("\\/")
                if text not in normalized:
                    normalized.append(text)
        self._ignored = tuple(normalized)

    @property
    def ignored_folders(self) -> list[Path]:
        return [Path(folder) for folder in self._ignored]

    def is_ignored(self, path: Path) -> bool:
        if not self._ignored:
            return False
        texts = [os.path.normcase(os.path.abspath(str(path)))]
        if "~" in texts[0]:
            texts.append(os.path.normcase(os.path.realpath(str(path))))
        return any(
            text == folder or text.startswith(folder + os.sep)
            for text in texts
            for folder in self._ignored
        )

    # -------------------------------------------------- verificação agendada
    def _scheduled_candidates(self, whole: bool) -> Iterable[tuple[Path, bool]]:
        """(arquivo, completo?) — pastas vigiadas inteiras; nos discos, só tipos de risco."""
        seen_roots: list[Path] = []
        for folder in self.initial_scan_targets():
            seen_roots.append(folder)
            if self.is_ignored(folder):
                continue
            for current, directories, files in os.walk(folder):
                directories[:] = [
                    name
                    for name in directories
                    if name.lower() not in BROAD_EXCLUDED_PARTS
                    and not self.is_ignored(Path(current) / name)
                ]
                for name in files:
                    path = Path(current) / name
                    if not is_temporary_name(path):
                        yield path, True
        if not whole:
            return
        for root in self._system_roots():
            for current, directories, files in os.walk(root):
                base = Path(current)
                directories[:] = [
                    name
                    for name in directories
                    if name.lower() not in BROAD_EXCLUDED_PARTS
                    and not self.is_ignored(base / name)
                    and not any(
                        base / name == done or done in (base / name).parents
                        for done in seen_roots
                    )
                    and not any(
                        str(base / name).lower().startswith(prefix.rstrip("\\"))
                        for prefix in self._excluded_prefixes
                    )
                ]
                for name in files:
                    path = base / name
                    if self._broad_wanted(path) and not is_temporary_name(path):
                        yield path, False

    def run_scheduled_scan(
        self,
        *,
        whole: bool = False,
        cancel: threading.Event | None = None,
        on_progress: Callable[[int], None] | None = None,
    ) -> DriveEvent:
        """Varredura completa (agendada ou "Verificar agora"); alertas saem como eventos.

        Usa o cache de hashes: da segunda vez em diante só relê o que mudou.
        """
        report = ScanReport(target=Path("verificação agendada"))
        checked = 0
        stopped = cancel or threading.Event()

        def interrupted() -> bool:
            return self._stop.is_set() or stopped.is_set()

        for path, _complete in self._scheduled_candidates(whole):
            if interrupted():
                report.cancelled = True
                break
            try:
                if path.is_symlink() or path.stat().st_size > self._max_file_size:
                    continue
                digest = self._digest(path)
            except OSError:
                continue
            if digest is None:
                report.cancelled = True
                break
            checked += 1
            result = classify_file(
                path,
                digest,
                self._signatures.get(digest),
                removable=self._is_removable(path),
            )
            if result.status in (ScanStatus.MATCH, ScanStatus.SUSPICIOUS):
                report.results.append(result)  # guarda só os alertas (memória)
                self._emit(result, source="agendada")
            if checked % 500 == 0:
                if on_progress is not None:
                    on_progress(checked)
                stopped.wait(0.05)  # respira: não monopoliza o disco
        event = DriveEvent("verificacao-agendada", Path(""), report, checked=checked)
        if not self._stop.is_set():
            self._emit_drive(event)
        return event

    # -------------------------------------------------------- pastas dinâmicas
    @property
    def watched_folders(self) -> list[Path]:
        return sorted(self._watches)

    def _system_roots(self) -> list[Path]:
        """Discos fixos do computador (no Windows, C:\\, D:\\…)."""
        try:
            drives = self._drive_lister()
        except OSError:
            drives = {}
        roots = sorted(root for root, kind in drives.items() if kind == "fixed")
        return roots or [Path.home()]

    @property
    def broad_roots(self) -> list[Path]:
        return sorted(self._broad_roots)

    @property
    def protected_only_folders(self) -> list[Path]:
        return sorted(self._protect_only)

    # ----------------------------------------------------------- ransomware
    def _protection_root(self, path: Path) -> Path | None:
        """Pasta protegida que contém ``path`` (nunca os discos inteiros)."""
        best: Path | None = None
        for folder in self._watches:
            if folder in self._broad_roots:
                continue
            if folder == path or folder in path.parents:
                if best is None or len(folder.parts) > len(best.parts):
                    best = folder
        return best

    def observe_activity(self, kind: str, path: Path, destination: Path | None) -> None:
        detector = self._ransomware
        if detector is None:
            return
        root = self._protection_root(path)
        if root is None and destination is not None:
            root = self._protection_root(destination)
        if root is None:
            return
        if any(part.lower() in BROAD_EXCLUDED_PARTS for part in path.parts):
            return  # .git, node_modules, caches: reescritas legítimas em massa
        try:
            detector.observe(kind, root, path, destination)
        except OSError:
            _LOG.exception("falha no detector de ransomware")

    # ------------------------------------------------------------ processos
    def _analyze_executable(self, path: Path) -> FileScanResult | None:
        """Arquivo de um programa que acabou de abrir (usa o cache de hashes)."""
        try:
            if not path.is_file() or path.stat().st_size > self._max_file_size:
                return None
            digest = self._digest(path)
        except OSError:
            return None
        if digest is None:
            return None
        with self._lock:
            signature = self._signatures.get(digest)
        return classify_file(path, digest, signature, removable=self._is_removable(path))

    def _on_process_alert(self, alert: ProcessAlert) -> None:
        snapshot = alert.snapshot
        self._emit(
            alert.result,
            source="processo",
            processes=(SuspectProcess(snapshot.pid, snapshot.name, snapshot.exe, 0.0),),
        )

    def _with_persistence_context(self, result: FileScanResult) -> tuple[
        FileScanResult, tuple[SuspectProcess, ...]
    ]:
        """Algo novo na pasta Inicializar + programa de risco aberto há pouco."""
        monitor = self._process_monitor
        if monitor is None or not any(f.rule == "inicializacao" for f in result.findings):
            return result, ()
        suspect = monitor.persistence_suspect()
        if suspect is None:
            return result, ()
        finding = HeuristicFinding(
            "persistencia-correlacionada",
            ALTA,
            "Programa aberto há pouco se colocou para iniciar com o Windows",
            f"Logo depois de {suspect.name} (PID {suspect.pid}, de "
            f"{suspect.exe or 'local desconhecido'}) ser aberto, este item apareceu na "
            "pasta Inicializar. É assim que um vírus garante que volta depois de reiniciar.",
        )
        process = SuspectProcess(suspect.pid, suspect.name, suspect.exe, 0.0)
        return replace(result, findings=(*result.findings, finding)), (process,)

    def _on_ransomware(self, alert: RansomwareAlert) -> None:
        name = alert.root.name or str(alert.root)
        if alert.likely_sync:
            # Atenção (laranja), sem a janela vermelha: provável sincronização.
            finding = HeuristicFinding(
                "ransomware-sincronizacao",
                MEDIA,
                f"Muitos arquivos mudando de uma vez em “{name}” (provável sincronização)",
                alert.detail(),
            )
        else:
            finding = HeuristicFinding(
                "ransomware",
                ALTA,
                f"Possível ransomware criptografando “{name}”",
                alert.detail(),
            )
        result = FileScanResult(
            path=alert.root,
            status=ScanStatus.SUSPICIOUS,
            findings=(finding,),
        )
        self._emit(result, processes=alert.suspects)

    def _is_focused(self, path: Path) -> bool:
        """Dentro de uma pasta principal (ou pendrive): análise completa."""
        for folder in self._watches:
            if folder in self._broad_roots or folder in self._protect_only:
                continue
            if folder == path or folder in path.parents:
                return True
        return False

    def _broad_wanted(self, path: Path) -> bool:
        """Filtro da proteção ampla: só tipos perigosos, fora das pastas-barulho."""
        lowered = str(path).lower()
        if any(lowered.startswith(prefix) for prefix in self._excluded_prefixes):
            return False
        if any(part.lower() in BROAD_EXCLUDED_PARTS for part in path.parts[:-1]):
            return False
        name = path.name
        if path.suffix.lower() in BROAD_EXTENSIONS:
            return True
        if any(character in BIDI_CHARACTERS for character in name):
            return True
        return bool(suspicious_name_words(name))

    def add_folder(
        self, folder: Path, *, removable: bool = False, broad: bool = False
    ) -> bool:
        observer = self._observer
        if observer is None or folder in self._watches:
            return False
        try:
            watch = observer.schedule(  # type: ignore[attr-defined]
                self._handler, str(folder), recursive=True
            )
        except OSError:
            _LOG.exception("não foi possível vigiar %s", folder)
            return False
        self._watches[folder] = watch
        if broad:
            self._broad_roots.add(folder)
        if removable:
            with self._lock:
                self._removable_roots.add(folder)
        return True

    def remove_folder(self, folder: Path) -> None:
        watch = self._watches.pop(folder, None)
        observer = self._observer
        if watch is not None and observer is not None:
            try:
                observer.unschedule(watch)  # type: ignore[attr-defined]
            except (KeyError, OSError):
                pass
        self._broad_roots.discard(folder)
        with self._lock:
            self._removable_roots.discard(folder)
            for path in [path for path in self._pending if folder in path.parents]:
                del self._pending[path]

    def _is_removable(self, path: Path) -> bool:
        with self._lock:
            return any(root == path or root in path.parents for root in self._removable_roots)

    # ----------------------------------------------------------- pendrives
    def _drive_added(self, root: Path) -> None:
        self._attach_drive(root, scan=self._scan_new_drives)

    def _attach_drive(self, root: Path, *, scan: bool) -> None:
        self.add_folder(root, removable=True)
        self._emit_drive(DriveEvent("conectada", root))
        if scan:
            self.scan_drive_now(root)

    def scan_drive_now(self, root: Path) -> None:
        """Varredura completa da unidade, em segundo plano."""
        if root in self._drive_scans:
            return
        cancel = threading.Event()
        self._drive_scans[root] = cancel

        def forward(result: FileScanResult) -> None:
            if result.status in (ScanStatus.MATCH, ScanStatus.SUSPICIOUS):
                self._emit(result, source="pendrive")

        def run() -> None:
            report: ScanReport | None = None
            try:
                report = scan_drive(
                    root, self._signatures, forward, cancel, hash_cache=self._hash_cache
                )
            except (OSError, ValueError) as error:
                report = ScanReport(target=root, cancelled=True)
                report.engine_diagnostics.append(str(error))
            finally:
                self._drive_scans.pop(root, None)
            if not self._stop.is_set():
                self._emit_drive(DriveEvent("verificada", root, report))

        threading.Thread(target=run, name=f"gguard-pendrive-{root}", daemon=True).start()

    def _drive_removed(self, root: Path) -> None:
        cancel = self._drive_scans.pop(root, None)
        if cancel is not None:
            cancel.set()
        self.remove_folder(root)
        self._emit_drive(DriveEvent("removida", root))

    def _emit_drive(self, event: DriveEvent) -> None:
        if self._on_drive is None:
            return
        try:
            self._on_drive(event)
        except Exception:  # a guarda não pode morrer por causa de um callback
            _LOG.exception("falha ao repassar evento de unidade")

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        process_monitor = self._process_monitor
        self._process_monitor = None
        if process_monitor is not None:
            process_monitor.stop(timeout)
        monitor = self._drive_monitor
        self._drive_monitor = None
        if monitor is not None:
            monitor.stop(timeout)
        for cancel in list(self._drive_scans.values()):
            cancel.set()
        observer = self._observer
        self._observer = None
        if observer is not None:
            observer.stop()  # type: ignore[attr-defined]
            observer.join(timeout)  # type: ignore[attr-defined]
        worker = self._worker
        self._worker = None
        if worker is not None:
            worker.join(timeout)
        initial = self._initial_thread
        self._initial_thread = None
        if initial is not None:
            initial.join(timeout)
        self._watches.clear()
        self._broad_roots.clear()
        with self._lock:
            self._pending.clear()
            self._removable_roots.clear()

    # ------------------------------------------------------------- entrada
    def notify_path(self, path: Path) -> None:
        """Marca ``path`` para análise assim que o arquivo parar de mudar."""
        if is_temporary_name(path):
            return
        if self._detection_log is not None and path == self._detection_log:
            return
        if path.name.startswith(CANARY_PREFIX):
            return
        if self.is_ignored(path):
            return  # pasta que o usuário mandou ignorar
        if self._protect_only and not self._is_focused(path):
            return  # pasta só protegida contra ransomware: sem análise de conteúdo
        if self._broad_roots and not self._is_focused(path) and not self._broad_wanted(path):
            return
        with self._lock:
            pending = self._pending.get(path)
            if pending is None:
                self._pending[path] = _Pending(last_event=time.monotonic())
            else:
                pending.last_event = time.monotonic()
                pending.generation += 1

    # ------------------------------------------------------------- trabalho
    def _run(self) -> None:
        while not self._stop.wait(POLL_INTERVAL):
            self.process_pending()

    def process_pending(self, now: float | None = None) -> None:
        """Analisa os arquivos pendentes que já estão estáveis."""
        current = time.monotonic() if now is None else now
        with self._lock:
            ready = [
                (path, pending)
                for path, pending in self._pending.items()
                if current - pending.last_event >= self._settle_seconds
            ]
        for path, pending in ready:
            if self._stop.is_set() and now is None:
                return
            self._process(path, pending, current)

    def _forget(self, path: Path) -> None:
        with self._lock:
            self._pending.pop(path, None)

    def _postpone(self, path: Path, pending: _Pending, current: float) -> None:
        with self._lock:
            if self._pending.get(path) is pending:
                pending.last_event = current

    def _process(self, path: Path, pending: _Pending, current: float) -> None:
        generation = pending.generation
        try:
            stat = path.lstat()
        except FileNotFoundError:
            self._forget(path)  # apagado/renomeado antes da análise
            return
        except OSError as error:
            self._forget(path)
            self._emit(FileScanResult(path=path, status=ScanStatus.ERROR, error=str(error)))
            return

        if path.is_symlink() or not path.is_file():
            self._forget(path)
            return

        # Ainda crescendo? Espera mais um ciclo.
        if pending.size != stat.st_size:
            pending.size = stat.st_size
            self._postpone(path, pending, current)
            return

        signature_key = (stat.st_size, stat.st_mtime_ns)
        with self._lock:
            if self._recent.get(path) == signature_key:
                self._pending.pop(path, None)
                return

        if stat.st_size > self._max_file_size:
            self._forget(path)
            self.stats.skipped += 1
            limit_mb = self._max_file_size // (1024 * 1024)
            self._emit(
                FileScanResult(
                    path=path,
                    status=ScanStatus.UNCLASSIFIED,
                    error=f"arquivo maior que {limit_mb} MiB não foi analisado pela guarda",
                ),
                note="ignorado pelo tamanho",
            )
            return

        try:
            digest = self._digest(path)
        except PermissionError as error:
            # Outro programa ainda está com o arquivo aberto/bloqueado.
            pending.attempts += 1
            if pending.attempts < MAX_LOCKED_RETRIES:
                self._postpone(path, pending, current)
                return
            self._forget(path)
            self._emit(FileScanResult(path=path, status=ScanStatus.ERROR, error=str(error)))
            return
        except FileNotFoundError:
            self._forget(path)
            return
        except OSError as error:
            self._forget(path)
            self._emit(FileScanResult(path=path, status=ScanStatus.ERROR, error=str(error)))
            return

        if digest is None:  # guarda desligada durante a leitura
            return

        with self._lock:
            # Se chegou um evento novo enquanto líamos, analisa de novo depois.
            if self._pending.get(path) is pending and pending.generation == generation:
                del self._pending[path]
            if len(self._recent) >= RECENT_CACHE_LIMIT:
                self._recent.clear()
            self._recent[path] = signature_key
            signature = self._signatures.get(digest)

        result = classify_file(path, digest, signature, removable=self._is_removable(path))
        if self._process_monitor is not None:
            self._process_monitor.note_file(path, result.status)
        result, processes = self._with_persistence_context(result)
        self._emit(result, processes=processes)

    def _digest(self, path: Path) -> str | None:
        if self._hash_cache is not None:
            return self._hash_cache.hash_file(path, _hash_file, self._stop)
        return _hash_file(path, self._stop)

    def _emit(
        self,
        result: FileScanResult,
        note: str | None = None,
        source: str = "guarda",
        processes: tuple[SuspectProcess, ...] = (),
    ) -> None:
        quiet = (
            (result.status is ScanStatus.ERROR or note is not None)
            and source == "guarda"
            and self._broad_roots
            and not self._is_focused(result.path)
        )
        if quiet:
            # Fora das pastas principais, arquivos do sistema bloqueados são
            # normais: conta, mas não incomoda.
            self.stats.skipped += 1
            return
        event = GuardEvent(
            timestamp=datetime.now(),
            result=result,
            note=note,
            source=source,
            processes=processes,
        )
        if event.is_detection:
            self.stats.detections += 1
            self._log_detection(event)
        elif event.is_suspicious:
            self.stats.suspicious += 1
            self._log_detection(event)
        elif event.is_error:
            self.stats.errors += 1
        if note is None and result.sha256 is not None and source == "guarda":
            self.stats.analyzed += 1
        if self._on_event is not None:
            try:
                self._on_event(event)
            except Exception:  # a guarda não pode morrer por causa de um callback
                _LOG.exception("falha ao repassar evento da guarda")

    def _log_detection(self, event: GuardEvent) -> None:
        if self._detection_log is None:
            return
        audit.record_result(
            "alerta",
            event.result,
            source=event.source,
            details={"processos": [asdict(item) for item in event.processes]}
            if event.processes
            else None,
            path=self._detection_log.parent / "auditoria.jsonl",
        )
        record = event.result.signature
        entry = {
            "timestamp": event.timestamp.isoformat(timespec="seconds"),
            "path": str(event.result.path),
            "sha256": event.result.sha256,
            "status": event.result.status.value,
            "source": event.source,
            "signature_id": record.identifier if record else None,
            "signature_name": event.result.signature_name,
            "findings": [finding.title for finding in event.result.findings],
            "origin": event.result.origin,
        }
        try:
            self._detection_log.parent.mkdir(parents=True, exist_ok=True)
            with self._detection_log.open("a", encoding="utf-8") as log_file:
                log_file.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass


def read_detection_log(path: Path, limit: int = 200) -> list[dict[str, object]]:
    """Lê as últimas detecções gravadas (linhas inválidas são ignoradas)."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    entries: list[dict[str, object]] = []
    for line in lines[-limit:]:
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            entries.append(value)
    return entries
