"""Serviço da guarda 24h: roda sem a janela, sobrevive ao painel fechar.

Arquitetura (tudo em %LOCALAPPDATA%\\GGUARD):

* ``guarda.lock`` — trava exclusiva do processo do serviço. O sistema
  operacional solta a trava sozinho se o processo morrer, então "trava livre"
  significa, com certeza, "serviço parado".
* ``guarda-estado.json`` — batimento (heartbeat) a cada 2 s: pid, versão, pastas
  vigiadas, contadores e o último arquivo analisado.
* ``guarda-eventos.jsonl`` — alertas, erros e eventos de unidades, um por linha,
  numerados (``seq``). O painel lê só o que é novo.
* ``guarda-comando.json`` — pedidos do painel: ``parar`` ou ``recarregar``.

O painel (janela/bandeja) é só um cliente: liga, desliga, mostra alertas e,
se o batimento parar, reinicia o serviço (recuperação automática).
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import signal
import subprocess  # nosec B404 - inicia o próprio GGUARD
import sys
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import IO, Any

from . import __version__, audit
from .feeds import DB_FILE, FeedError, FeedUpdater, SignatureBook, shared_database
from .guard import (
    DriveEvent,
    GuardEvent,
    GuardStats,
    RealTimeGuard,
    default_protected_folders,
)
from .hashcache import HashCache
from .heuristics import set_security_words
from .models import FileScanResult, HeuristicFinding, ScanReport, ScanStatus
from .paths import data_dir
from .quarantine import run_integrity_check
from .ransomware import CanaryManager, SuspectProcess
from .schedule import STATE_FILE as SCHEDULE_FILE
from .schedule import ScheduleConfig, Scheduler
from .signatures import SignatureFormatError, load_signatures

_LOG = logging.getLogger(__name__)
DEFAULT_SIGNATURES = Path(__file__).parent / "data" / "signatures.json"

HEARTBEAT_SECONDS = 2.0
STALE_AFTER_SECONDS = 10.0
COMMAND_POLL_SECONDS = 0.5
EVENTS_MAX_BYTES = 2 * 1024 * 1024
PANEL_LAUNCH_COOLDOWN = 60.0
FEED_FIRST_CHECK_SECONDS = 120.0  # deixa o boot e a verificação inicial respirarem
FEED_CHECK_SECONDS = 600.0
SCHEDULE_FIRST_CHECK_SECONDS = 300.0  # verificação atrasada: espera o boot assentar
SCHEDULE_CHECK_SECONDS = 60.0


# ------------------------------------------------------------------ caminhos
@dataclass(frozen=True)
class ServicePaths:
    folder: Path

    @classmethod
    def default(cls) -> ServicePaths:
        return cls(data_dir())

    @property
    def lock(self) -> Path:
        return self.folder / "guarda.lock"

    @property
    def panel_lock(self) -> Path:
        return self.folder / "painel.lock"

    @property
    def state(self) -> Path:
        return self.folder / "guarda-estado.json"

    @property
    def events(self) -> Path:
        return self.folder / "guarda-eventos.jsonl"

    @property
    def old_events(self) -> Path:
        return self.folder / "guarda-eventos.1.jsonl"

    @property
    def command(self) -> Path:
        return self.folder / "guarda-comando.json"

    @property
    def canaries(self) -> Path:
        return self.folder / "iscas.json"

    @property
    def audit(self) -> Path:
        return self.folder / "auditoria.jsonl"

    @property
    def schedule(self) -> Path:
        return self.folder / SCHEDULE_FILE

    @property
    def detections(self) -> Path:
        return self.folder / "deteccoes.jsonl"

    @property
    def log(self) -> Path:
        return self.folder / "guarda-servico.log"


# ------------------------------------------------------------------ trava
class InstanceLock:
    """Trava exclusiva de arquivo, solta automaticamente se o processo morrer."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._handle: IO[str] | None = None

    def acquire(self) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(self.path, "a+", encoding="utf-8")  # noqa: SIM115
        try:
            _lock_handle(handle)
        except OSError:
            handle.close()
            return False
        self._handle = handle
        return True

    def release(self) -> None:
        handle = self._handle
        self._handle = None
        if handle is None:
            return
        with contextlib.suppress(OSError):
            _unlock_handle(handle)
        handle.close()

    @property
    def held(self) -> bool:
        return self._handle is not None


def _lock_handle(handle: IO[str]) -> None:
    handle.seek(0)
    if sys.platform == "win32":
        import msvcrt

        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_handle(handle: IO[str]) -> None:
    handle.seek(0)
    if sys.platform == "win32":
        import msvcrt

        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def is_locked(path: Path) -> bool:
    """True se outro processo segura a trava (ou seja, está vivo)."""
    if not path.exists():
        return False
    probe = InstanceLock(path)
    if probe.acquire():
        probe.release()
        return False
    return True


# ------------------------------------------------------------- serialização
def result_to_dict(result: FileScanResult) -> dict[str, Any]:
    return {
        "path": str(result.path),
        "status": result.status.value,
        "sha256": result.sha256,
        "signature_name": result.signature_name,
        "error": result.error,
        "findings": [
            {"rule": f.rule, "severity": f.severity, "title": f.title, "detail": f.detail}
            for f in result.findings
        ],
        "origin": result.origin,
    }


def result_from_dict(data: dict[str, Any]) -> FileScanResult:
    findings = tuple(
        HeuristicFinding(
            str(item.get("rule", "")),
            str(item.get("severity", "media")),
            str(item.get("title", "")),
            str(item.get("detail", "")),
        )
        for item in data.get("findings") or []
        if isinstance(item, dict)
    )
    return FileScanResult(
        path=Path(str(data.get("path", ""))),
        status=ScanStatus(str(data.get("status", ScanStatus.UNCLASSIFIED.value))),
        sha256=data.get("sha256"),
        signature_name=data.get("signature_name"),
        error=data.get("error"),
        findings=findings,
        origin=data.get("origin"),
    )


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    for attempt in range(5):
        try:
            os.replace(temporary, path)
            return
        except PermissionError:
            # No Windows, um leitor com o arquivo aberto bloqueia a troca por instantes.
            time.sleep(0.05 * (attempt + 1))
    with contextlib.suppress(OSError):
        temporary.unlink()


def read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


# ------------------------------------------------------------- lado serviço
class EventWriter:
    """Anexa eventos numerados; gira o arquivo ao passar de EVENTS_MAX_BYTES."""

    def __init__(self, paths: ServicePaths) -> None:
        self._paths = paths
        self._lock = threading.Lock()
        self._seq = self._last_seq()

    def _last_seq(self) -> int:
        last = 0
        for path in (self._paths.old_events, self._paths.events):
            try:
                lines = path.read_text(encoding="utf-8").splitlines()
            except OSError:
                continue
            for line in reversed(lines):
                try:
                    last = max(last, int(json.loads(line).get("seq", 0)))
                    break
                except (ValueError, AttributeError):
                    continue
        return last

    def write(self, payload: dict[str, Any]) -> int:
        with self._lock:
            self._seq += 1
            stamp = datetime.now().isoformat(timespec="seconds")
            payload = {"seq": self._seq, "t": stamp, **payload}
            path = self._paths.events
            try:
                if path.exists() and path.stat().st_size > EVENTS_MAX_BYTES:
                    os.replace(path, self._paths.old_events)
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("a", encoding="utf-8") as stream:
                    stream.write(json.dumps(payload, ensure_ascii=False) + "\n")
            except OSError:
                _LOG.exception("falha ao gravar evento")
            return self._seq


@dataclass
class ServiceOptions:
    folders: list[Path]
    watch_removable: bool = True
    whole_computer: bool = False
    ransomware: bool = True
    canaries: bool = False
    protected_folders: list[Path] = field(default_factory=list)
    processes: bool = True
    security_words: bool = False
    schedule: ScheduleConfig = field(default_factory=ScheduleConfig)
    ignored_folders: list[Path] = field(default_factory=list)


OptionsLoader = Callable[[], ServiceOptions]
PanelLauncher = Callable[[], object]


class GuardService:
    """Hospeda a RealTimeGuard e conversa com o painel por arquivos."""

    def __init__(
        self,
        paths: ServicePaths,
        load_options: OptionsLoader,
        *,
        guard_factory: Callable[..., RealTimeGuard] = RealTimeGuard,
        launch_panel: PanelLauncher | None = None,
        hash_cache: HashCache | None = None,
        suspect_finder: Callable[[], list[SuspectProcess]] | None = None,
        feed_updater: FeedUpdater | None = None,
        scheduler: Scheduler | None = None,
    ) -> None:
        self.paths = paths
        self._scheduler = scheduler or Scheduler(paths.schedule)
        self._options = ServiceOptions([])
        self._scan_thread: threading.Thread | None = None
        self._scan_cancel = threading.Event()
        self._scan_progress = 0
        self._scan_manual = False
        self._feed_database = (
            feed_updater.database
            if feed_updater is not None
            else shared_database(paths.folder / DB_FILE)
        )
        self._feed_updater = feed_updater or FeedUpdater(
            self._feed_database, folder=paths.folder
        )
        self._feed_thread: threading.Thread | None = None
        self._feed_count = 0
        self._suspect_finder = suspect_finder
        self._load_options = load_options
        self._guard_factory = guard_factory
        self._launch_panel = launch_panel
        self._hash_cache = hash_cache
        self._events = EventWriter(paths)
        self._lock = InstanceLock(paths.lock)
        self._stop = threading.Event()
        self._guard: RealTimeGuard | None = None
        self._started_at = datetime.now().isoformat(timespec="seconds")
        self._last_file: str | None = None
        self._last_panel_launch = float("-inf")  # nunca abriu (não depende da hora do boot)
        self._message = "iniciando"
        self._handled_command: str | None = None
        self._integrity_problems: list[str] = []

    # ------------------------------------------------------------ ciclo
    def request_stop(self, *_args: object) -> None:
        self._stop.set()

    def run(self) -> int:
        if not self._lock.acquire():
            _LOG.info("outra instância do serviço já está ativa")
            return 3
        audit.record("guarda-ligada", source="servico", path=self.paths.audit)
        try:
            self._consume_stale_command()
            self._integrity_problems = run_integrity_check(self.paths.folder)
            self._start_guard()
            next_beat = 0.0
            next_feed_check = time.monotonic() + FEED_FIRST_CHECK_SECONDS
            next_schedule_check = time.monotonic() + SCHEDULE_FIRST_CHECK_SECONDS
            while not self._stop.is_set():
                now = time.monotonic()
                if now >= next_beat:
                    self._write_state(running=True)
                    next_beat = now + HEARTBEAT_SECONDS
                if now >= next_feed_check:
                    self.maybe_update_feed()
                    next_feed_check = now + FEED_CHECK_SECONDS
                if now >= next_schedule_check:
                    self.maybe_run_schedule()
                    next_schedule_check = now + SCHEDULE_CHECK_SECONDS
                self._check_command()
                self._stop.wait(COMMAND_POLL_SECONDS)
            return 0
        except Exception as error:  # pragma: no cover - rede de segurança
            _LOG.exception("falha no serviço da guarda")
            self._message = f"erro: {error}"
            return 1
        finally:
            self._stop_guard()
            self._write_state(running=False)
            audit.record(
                "guarda-desligada",
                source="servico",
                reason=self._message,
                path=self.paths.audit,
            )
            if self._hash_cache is not None:
                self._hash_cache.close()
            self._lock.release()

    def _start_guard(self) -> None:
        options = self._load_options()
        self._options = options
        set_security_words(options.security_words)
        try:
            signatures = SignatureBook(
                load_signatures(DEFAULT_SIGNATURES), self._feed_database
            )
        except (OSError, SignatureFormatError) as error:
            self._message = f"base de assinaturas inválida: {error}"
            raise
        self._feed_count = len(self._feed_database)
        canaries = CanaryManager(self.paths.canaries)
        if not (options.ransomware and options.canaries):
            canaries.remove_all()  # opção desligada: tira as iscas antigas
        guard = self._guard_factory(
            signatures,
            self._on_event,
            detection_log=self.paths.detections,
            watch_removable=options.watch_removable,
            on_drive=self._on_drive,
            whole_computer=options.whole_computer,
            initial_scan=True,
            hash_cache=self._hash_cache,
            ransomware_protection=options.ransomware,
            protected_folders=options.protected_folders,
            canaries=canaries if options.ransomware and options.canaries else None,
            suspect_finder=self._suspect_finder,
            process_protection=options.processes,
            ignored_folders=options.ignored_folders,
        )
        guard.start([folder for folder in options.folders if folder.is_dir()])
        self._guard = guard
        self._message = "ativa"
        self._write_state(running=True)

    def _stop_guard(self) -> None:
        self._cancel_scan()
        guard = self._guard
        self._guard = None
        if guard is not None:
            guard.stop()
        # Fecha o banco das assinaturas online (reabre sozinho se a guarda voltar);
        # no Windows um arquivo aberto impede apagar ou atualizar a pasta.
        thread = self._feed_thread
        if thread is not None and thread.is_alive():
            thread.join(10)
        self._feed_database.close()

    # ------------------------------------------------------ verificação agendada
    def scan_running(self) -> bool:
        return self._scan_thread is not None and self._scan_thread.is_alive()

    def maybe_run_schedule(self) -> bool:
        """Horário vencido (ou perdido com o PC desligado)? Roda em segundo plano."""
        if self.scan_running() or self._guard is None:
            return False
        try:
            due = self._scheduler.due(self._options.schedule)
        except Exception:  # pragma: no cover - nunca derruba a guarda
            _LOG.exception("falha ao checar a agenda")
            return False
        return self.start_scan(manual=False) if due else False

    def start_scan(self, *, manual: bool) -> bool:
        guard = self._guard
        if guard is None or self.scan_running():
            return False
        self._scan_cancel = threading.Event()
        self._scan_progress = 0
        self._scan_manual = manual
        whole = self._options.schedule.scope == "computador"
        self._scan_thread = threading.Thread(
            target=self._run_scan,
            args=(guard, whole, manual, self._scan_cancel),
            name="gguard-verificacao-agendada",
            daemon=True,
        )
        self._scan_thread.start()
        return True

    def _run_scan(
        self, guard: RealTimeGuard, whole: bool, manual: bool, cancel: threading.Event
    ) -> None:
        started = time.monotonic()
        try:
            event = guard.run_scheduled_scan(
                whole=whole, cancel=cancel, on_progress=self._set_scan_progress
            )
        except Exception as error:  # pragma: no cover - rede de segurança
            _LOG.exception("falha na verificação agendada")
            audit.record(
                "verificacao", source="servico", reason=str(error), outcome="falhou",
                path=self.paths.audit,
            )
            return
        minutes = max(1, round((time.monotonic() - started) / 60))
        kind = "manual" if manual else "agendada"
        summary = (
            f"{event.analyzed_count} arquivo(s), {event.alerts} alerta(s), ~{minutes} min"
        )
        cancelled = event.report is not None and event.report.cancelled
        if not cancelled:
            self._scheduler.mark_done(summary)
        audit.record(
            "verificacao",
            source="servico",
            reason=f"Verificação {kind}: {summary}"
            + (" — interrompida, roda de novo depois" if cancelled else ""),
            outcome="interrompida" if cancelled else "ok",
            details={
                "analisados": event.analyzed_count,
                "alertas": event.alerts,
                "computador_inteiro": whole,
            },
            path=self.paths.audit,
        )

    def _set_scan_progress(self, checked: int) -> None:
        self._scan_progress = checked

    def _cancel_scan(self) -> None:
        self._scan_cancel.set()
        thread = self._scan_thread
        if thread is not None and thread.is_alive():
            thread.join(10)

    # ------------------------------------------------------------ comandos
    def _consume_stale_command(self) -> None:
        """Um "parar" antigo, deixado por um serviço anterior, não vale para este."""
        with contextlib.suppress(OSError):
            self.paths.command.unlink()

    def _check_command(self) -> None:
        command = read_json(self.paths.command)
        if command is None:
            return
        identifier = str(command.get("id", ""))
        if identifier == self._handled_command:
            return
        self._handled_command = identifier
        with contextlib.suppress(OSError):
            self.paths.command.unlink()
        action = command.get("acao")
        if action == "parar":
            self._message = "desligando"
            self._stop.set()
        elif action == "recarregar":
            self._stop_guard()
            self._start_guard()
        elif action == "verificar":
            self.start_scan(manual=True)
        elif action == "cancelar-verificacao":
            self._scan_cancel.set()

    # ------------------------------------------------------------ eventos
    def _on_event(self, event: GuardEvent) -> None:
        self._last_file = event.result.path.name
        if not (event.is_alert or event.is_error or event.note):
            return
        self._events.write(
            {
                "tipo": "arquivo",
                "fonte": event.source,
                "nota": event.note,
                "resultado": result_to_dict(event.result),
                "processos": [asdict(item) for item in event.processes],
            }
        )
        if event.is_urgent:
            self._maybe_launch_panel()

    def _on_drive(self, event: DriveEvent) -> None:
        report = event.report
        alerts = [
            result_to_dict(result)
            for result in (report.results if report is not None else [])
            if result.status in (ScanStatus.MATCH, ScanStatus.SUSPICIOUS)
        ]
        self._events.write(
            {
                "tipo": "unidade",
                "acao": event.kind,
                "raiz": str(event.root),
                "analisados": event.analyzed_count,
                "cancelada": bool(report.cancelled) if report is not None else False,
                "alertas": alerts,
            }
        )
        if alerts:
            self._maybe_launch_panel()

    def _maybe_launch_panel(self) -> None:
        """Alerta sem painel aberto: abre o painel na bandeja para avisar."""
        if self._launch_panel is None or is_locked(self.paths.panel_lock):
            return
        now = time.monotonic()
        if now - self._last_panel_launch < PANEL_LAUNCH_COOLDOWN:
            return
        self._last_panel_launch = now
        try:
            self._launch_panel()
        except OSError:
            _LOG.exception("não foi possível abrir o painel")

    # ------------------------------------------------------------ estado
    # ------------------------------------------------------ assinaturas online
    def maybe_update_feed(self) -> bool:
        """Baixa a lista recente do MalwareBazaar numa thread, se tiver chave e estiver velha."""
        if self._feed_thread is not None and self._feed_thread.is_alive():
            return False
        try:
            due = self._feed_updater.due()
        except Exception:  # pragma: no cover - nunca derruba a guarda
            _LOG.exception("falha ao checar as assinaturas online")
            return False
        if not due:
            return False
        self._feed_thread = threading.Thread(
            target=self._run_feed_update, name="gguard-assinaturas", daemon=True
        )
        self._feed_thread.start()
        return True

    def _run_feed_update(self) -> None:
        try:
            result = self._feed_updater.update(cancel=self._stop)
        except FeedError as error:
            _LOG.warning("assinaturas online: %s", error)
            audit.record(
                "assinaturas",
                source="servico",
                reason=str(error),
                outcome="falhou",
                path=self.paths.audit,
            )
            return
        except Exception:  # pragma: no cover - rede de segurança
            _LOG.exception("falha inesperada nas assinaturas online")
            return
        self._feed_count = result.total
        audit.record(
            "assinaturas",
            source="servico",
            reason=result.describe(),
            details={"recebidos": result.received, "total": result.total},
            path=self.paths.audit,
        )

    def _schedule_state(self) -> dict[str, Any]:
        try:
            status = self._scheduler.status(self._options.schedule)
        except Exception:  # pragma: no cover - estado nunca derruba o batimento
            status = {}
        status["rodando"] = self.scan_running()
        status["manual"] = self._scan_manual
        status["progresso"] = self._scan_progress
        return status

    def _write_state(self, *, running: bool) -> None:
        guard = self._guard
        stats = guard.stats if guard is not None else GuardStats()
        payload = {
            "pid": os.getpid(),
            "versao": __version__,
            "iniciado_em": self._started_at,
            "batimento": time.time(),
            "rodando": running,
            "mensagem": self._message if running else "parada",
            "vigiando": [str(folder) for folder in (guard.watched_folders if guard else [])],
            "discos": [str(folder) for folder in (guard.broad_roots if guard else [])],
            "estatisticas": {
                "analisados": stats.analyzed,
                "deteccoes": stats.detections,
                "suspeitos": stats.suspicious,
                "erros": stats.errors,
                "pulados": stats.skipped,
            },
            "ultimo": self._last_file,
            "integridade": self._integrity_problems,
            "assinaturas_online": self._feed_count,
            "agendada": self._schedule_state(),
        }
        try:
            _write_json_atomic(self.paths.state, payload)
        except OSError:
            _LOG.exception("falha ao gravar o estado")


def options_from_settings(settings_file: str | None) -> OptionsLoader:
    def load() -> ServiceOptions:
        from .settings import (
            guard_canaries,
            guard_folders,
            guard_ignored_folders,
            guard_processes,
            guard_ransomware,
            guard_security_words,
            guard_watches_removable,
            guard_whole_computer,
            open_settings,
            schedule_config,
        )

        settings = open_settings(settings_file)
        settings.sync()
        return ServiceOptions(
            folders=guard_folders(settings),
            watch_removable=guard_watches_removable(settings),
            whole_computer=guard_whole_computer(settings),
            ransomware=guard_ransomware(settings),
            canaries=guard_canaries(settings),
            protected_folders=default_protected_folders(),
            processes=guard_processes(settings),
            security_words=guard_security_words(settings),
            schedule=schedule_config(settings),
            ignored_folders=guard_ignored_folders(settings),
        )

    return load


def _configure_logging(paths: ServicePaths) -> None:
    with contextlib.suppress(OSError):
        paths.folder.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(paths.log, encoding="utf-8")
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
        )
        root = logging.getLogger()
        root.addHandler(handler)
        root.setLevel(logging.INFO)


def run_service(settings_file: str | None = None) -> int:
    """Ponto de entrada: ``python -m gguard service`` ou ``GGUARD.exe --service``."""
    paths = ServicePaths.default()
    _configure_logging(paths)
    service = GuardService(
        paths,
        options_from_settings(settings_file),
        launch_panel=lambda: launch_detached(panel_command(settings_file)),
        hash_cache=HashCache(),
    )
    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        if hasattr(signal, name):
            with contextlib.suppress(ValueError, OSError):
                signal.signal(getattr(signal, name), service.request_stop)
    _LOG.info("serviço da guarda iniciado (pid %s)", os.getpid())
    code = service.run()
    _LOG.info("serviço da guarda encerrado (código %s)", code)
    return code


# ------------------------------------------------------------- processos
def _base_command() -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable]
    interpreter = Path(sys.executable)
    windowless = interpreter.with_name("pythonw.exe")
    if sys.platform == "win32" and windowless.is_file():
        interpreter = windowless
    return [str(interpreter), "-m", "gguard"]


def service_command(settings_file: str | None = None) -> list[str]:
    command = _base_command()
    command += ["--service"] if getattr(sys, "frozen", False) else ["service"]
    if settings_file:
        command += ["--settings", settings_file]
    return command


def panel_command(settings_file: str | None = None) -> list[str]:
    command = _base_command()
    command += ["--background"] if getattr(sys, "frozen", False) else ["gui", "--background"]
    return command


def launch_detached(command: list[str]) -> subprocess.Popen[bytes]:
    """Inicia sem janela de console e sem amarrar ao processo atual."""
    options: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if sys.platform == "win32":
        options["creationflags"] = (
            subprocess.CREATE_NEW_PROCESS_GROUP
            | subprocess.DETACHED_PROCESS
            | subprocess.CREATE_NO_WINDOW
        )
    else:
        options["start_new_session"] = True
    return subprocess.Popen(command, **options)  # noqa: S603  # nosec B603


# ------------------------------------------------------------- lado painel
@dataclass
class ServiceStatus:
    alive: bool
    state: dict[str, Any] = field(default_factory=dict)

    @property
    def stats(self) -> GuardStats:
        data = self.state.get("estatisticas") or {}
        return GuardStats(
            analyzed=int(data.get("analisados", 0)),
            detections=int(data.get("deteccoes", 0)),
            suspicious=int(data.get("suspeitos", 0)),
            errors=int(data.get("erros", 0)),
            skipped=int(data.get("pulados", 0)),
            folders=[Path(item) for item in self.state.get("vigiando", [])],
        )


class EventReader:
    """Lê só os eventos novos do arquivo, inclusive depois de uma rotação."""

    def __init__(self, paths: ServicePaths, last_seq: int = 0) -> None:
        self._paths = paths
        self.last_seq = last_seq
        self._offset = 0
        self._identity: tuple[int, int] | None = None

    def _read_from(self, path: Path, offset: int) -> tuple[list[str], int]:
        """Linhas completas a partir de ``offset`` (bytes) e o novo offset."""
        try:
            with path.open("rb") as stream:
                stream.seek(offset)
                data = stream.read()
        except OSError:
            return [], offset
        cut = data.rfind(b"\n")
        if cut < 0:
            return [], offset  # linha ainda sendo escrita
        complete = data[: cut + 1]
        lines = complete.decode("utf-8", errors="replace").splitlines()
        return lines, offset + len(complete)

    def _iter_lines(self) -> Iterator[str]:
        path = self._paths.events
        try:
            info = path.stat()
        except OSError:
            return
        identity = (info.st_dev, info.st_ino)
        rotated = self._identity is not None and (
            identity != self._identity or info.st_size < self._offset
        )
        if rotated:
            # Arquivo girou: termina de ler o antigo e recomeça o novo do zero.
            old_lines, _ = self._read_from(self._paths.old_events, self._offset)
            yield from old_lines
            self._offset = 0
        self._identity = identity
        lines, self._offset = self._read_from(path, self._offset)
        yield from lines

    def read_new(self) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        for line in self._iter_lines():
            try:
                data = json.loads(line)
            except ValueError:
                continue
            if not isinstance(data, dict):
                continue
            seq = int(data.get("seq", 0))
            if seq <= self.last_seq:
                continue
            self.last_seq = seq
            events.append(data)
        return events


def event_to_objects(data: dict[str, Any]) -> GuardEvent | DriveEvent | None:
    when = datetime.now()
    with contextlib.suppress(ValueError, TypeError):
        when = datetime.fromisoformat(str(data.get("t")))
    try:
        if data.get("tipo") == "arquivo":
            processes = tuple(
                SuspectProcess(
                    pid=int(item.get("pid", 0)),
                    name=str(item.get("name", "?")),
                    exe=item.get("exe"),
                    written_per_second=float(item.get("written_per_second", 0.0)),
                )
                for item in data.get("processos") or []
                if isinstance(item, dict)
            )
            return GuardEvent(
                timestamp=when,
                result=result_from_dict(data.get("resultado") or {}),
                note=data.get("nota"),
                source=str(data.get("fonte", "guarda")),
                processes=processes,
            )
        if data.get("tipo") == "unidade":
            report = ScanReport(target=Path(str(data.get("raiz", ""))))
            report.results.extend(result_from_dict(item) for item in data.get("alertas") or [])
            report.cancelled = bool(data.get("cancelada"))
            return DriveEvent(
                kind=str(data.get("acao", "")),
                root=Path(str(data.get("raiz", ""))),
                report=report,
                checked=int(data.get("analisados", len(report.results))),
            )
    except (ValueError, TypeError):
        return None
    return None


class ServiceClient:
    """Mesma cara da RealTimeGuard, mas comandando o serviço em outro processo.

    A janela chama :meth:`poll` periodicamente (na thread da interface); os
    callbacks são chamados ali. Se o serviço cair, :meth:`poll` o reinicia
    (recuperação automática), com limite de tentativas.
    """

    MAX_RESTARTS = 5
    RESTART_WINDOW = 600.0

    def __init__(
        self,
        on_event: Callable[[GuardEvent], None],
        on_drive: Callable[[DriveEvent], None],
        *,
        paths: ServicePaths | None = None,
        settings_file: str | None = None,
        launcher: Callable[[list[str]], object] = launch_detached,
        last_seq: int = 0,
        start_timeout: float = 15.0,
    ) -> None:
        self.paths = paths or ServicePaths.default()
        self._on_event = on_event
        self._on_drive = on_drive
        self._settings_file = settings_file
        self._launcher = launcher
        self._reader = EventReader(self.paths, last_seq)
        self._start_timeout = start_timeout
        self._wanted = False
        self._restarts: list[float] = []
        self.status = ServiceStatus(alive=False)
        self.gave_up = False
        # Guarda a referência do processo iniciado (ele continua sozinho depois).
        self._process: object | None = None

    # ------------------------------------------------------------ estado
    @property
    def last_seq(self) -> int:
        return self._reader.last_seq

    def check(self) -> ServiceStatus:
        state = read_json(self.paths.state) or {}
        beat = float(state.get("batimento") or 0)
        alive = (
            is_locked(self.paths.lock)
            and bool(state.get("rodando"))
            and time.time() - beat <= STALE_AFTER_SECONDS
        )
        self.status = ServiceStatus(alive=alive, state=state)
        return self.status

    @property
    def is_running(self) -> bool:
        return self.status.alive

    @property
    def stats(self) -> GuardStats:
        return self.status.stats

    @property
    def broad_roots(self) -> list[Path]:
        return [Path(item) for item in self.status.state.get("discos", [])]

    @property
    def watched_folders(self) -> list[Path]:
        return [Path(item) for item in self.status.state.get("vigiando", [])]

    # ------------------------------------------------------------ comandos
    def _send(self, action: str) -> None:
        _write_json_atomic(self.paths.command, {"id": f"{time.time():.6f}", "acao": action})

    def scan_now(self) -> bool:
        """Pede ao serviço uma verificação completa agora (como a agendada)."""
        if not self.check().alive:
            return False
        self._send("verificar")
        return True

    def cancel_scan(self) -> None:
        if self.check().alive:
            self._send("cancelar-verificacao")

    @property
    def schedule_status(self) -> dict[str, Any]:
        value = self.status.state.get("agendada")
        return value if isinstance(value, dict) else {}

    def _wait(self, predicate: Callable[[], bool], timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.1)
        return predicate()

    def start(self, folders: object = None) -> list[Path]:
        """Liga o serviço (ou recarrega, se já estiver ligado)."""
        del folders  # o serviço lê as pastas das configurações
        self._wanted = True
        self.gave_up = False
        if self.check().alive:
            previous = self.status.state.get("batimento")
            self._send("recarregar")
            self._wait(
                lambda: self.check().alive and self.status.state.get("batimento") != previous,
                self._start_timeout,
            )
            return self.watched_folders
        self._launch()
        if not self._wait(lambda: self.check().alive, self._start_timeout):
            message = self.status.state.get("mensagem") or "o serviço não respondeu"
            raise RuntimeError(f"serviço da guarda não iniciou ({message})")
        return self.watched_folders

    def _launch(self) -> None:
        self._process = self._launcher(service_command(self._settings_file))

    def stop(self, timeout: float = 8.0) -> None:
        """Desliga o serviço de forma limpa (e à força, se não responder)."""
        self._wanted = False
        if not is_locked(self.paths.lock):
            self.check()
            return
        self._send("parar")
        if not self._wait(lambda: not is_locked(self.paths.lock), timeout):
            pid = int((read_json(self.paths.state) or {}).get("pid") or 0)
            if pid and pid != os.getpid():
                with contextlib.suppress(OSError):
                    os.kill(pid, signal.SIGTERM)
            self._wait(lambda: not is_locked(self.paths.lock), 3.0)
        self.check()

    def detach(self) -> None:
        """O painel vai fechar: para de acompanhar, mas a guarda continua."""
        self._wanted = False

    def attach_if_running(self) -> bool:
        if self.check().alive:
            self._wanted = True
            return True
        return False

    # ------------------------------------------------------------ ciclo
    def poll(self) -> str | None:
        """Entrega eventos novos e cuida da recuperação. Devolve um aviso, se houver."""
        for data in self._reader.read_new():
            event = event_to_objects(data)
            if isinstance(event, GuardEvent):
                self._on_event(event)
            elif isinstance(event, DriveEvent):
                self._on_drive(event)
        status = self.check()
        if status.alive or not self._wanted or self.gave_up:
            return None
        if is_locked(self.paths.lock):
            return None  # vivo mas atrasado no batimento: espera
        now = time.monotonic()
        self._restarts = [
            moment for moment in self._restarts if now - moment < self.RESTART_WINDOW
        ]
        if len(self._restarts) >= self.MAX_RESTARTS:
            self.gave_up = True
            return (
                "A guarda caiu várias vezes seguidas e foi deixada desligada. "
                f"Veja o registro em {self.paths.log}."
            )
        self._restarts.append(now)
        audit.record(
            "guarda-reiniciada",
            source="painel",
            reason="o serviço parou de responder",
            path=self.paths.audit,
        )
        try:
            self._launch()
        except OSError as error:
            return f"Não foi possível reiniciar a guarda: {error}"
        return "A guarda tinha parado e foi reiniciada automaticamente."
