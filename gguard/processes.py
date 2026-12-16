"""Vigilância de programas abertos (processos) do GGUARD.

A cada segundo, o monitor olha os processos que **acabaram de iniciar** e
procura sinais de ataque que só aparecem na execução:

* o arquivo do programa é suspeito (assinatura, extensão dupla, nome de
  pirataria, falso processo do Windows…);
* utilitários do próprio Windows usados para rodar comandos escondidos
  (“LOLBins”): ``powershell -w hidden -enc …``, ``mshta http://…``,
  ``certutil -urlcache``, ``rundll32`` carregando DLL da pasta Temp…;
* um documento (Word, Excel, Outlook, PDF) abrindo um prompt de comando —
  típico de macro maliciosa;
* programa rodando de dentro da Lixeira ou de um pendrive.

E cruza sinais (correlação): um programa **baixado há poucos minutos** que é
aberto ganha o contexto do download; se ele já tinha sido marcado como
suspeito, o alerta sobe de nível; se logo depois aparece algo na pasta
Inicializar, o alerta aponta esse programa como provável responsável.

Abrir um programa de Downloads, sozinho, **não** gera alerta (instaladores
fazem isso o tempo todo). O monitor só lê informações dos processos; ele não
bloqueia a execução (isso exige um driver de sistema).
"""

from __future__ import annotations

import logging
import os
import re
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .heuristics import ALTA, MEDIA
from .models import FileScanResult, HeuristicFinding, ScanStatus

_LOG = logging.getLogger(__name__)

POLL_SECONDS = 1.0
RECENT_DOWNLOAD_SECONDS = 15 * 60
PERSISTENCE_WINDOW_SECONDS = 5 * 60
ALERT_REPEAT_SECONDS = 10 * 60

OFFICE_PARENTS = frozenset(
    {
        "winword", "excel", "powerpnt", "outlook", "onenote", "mspub", "msaccess",
        "visio", "acrord32", "acrobat", "foxitpdfreader", "wordpad", "hwp",
    }
)
SHELLS = frozenset(
    {
        "cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32",
        "regsvr32", "certutil", "bitsadmin", "msiexec", "schtasks", "wmic", "curl",
    }
)
_ENCODED = re.compile(r"(?:^|\s)-(?:e|ec|enc|enco|encodedcommand)\s", re.IGNORECASE)
_HIDDEN = re.compile(r"-w(?:indowstyle)?\s+h(?:idden)?\b", re.IGNORECASE)
_EXECUTE = re.compile(r"\b(iex|invoke-expression|frombase64string)\b", re.IGNORECASE)
_DOWNLOAD = re.compile(
    r"\b(downloadstring|downloadfile|downloaddata|invoke-webrequest|iwr|invoke-restmethod|"
    r"irm|start-bitstransfer|net\.webclient)\b",
    re.IGNORECASE,
)
_URL = re.compile(r"https?://", re.IGNORECASE)
_INLINE_SCRIPT = re.compile(r"(java|vb)script:", re.IGNORECASE)


@dataclass(frozen=True)
class ProcessSnapshot:
    """O que o monitor sabe de um processo (independe do psutil, para testes)."""

    pid: int
    name: str
    exe: str | None
    cmdline: tuple[str, ...] = ()
    parent_name: str | None = None
    create_time: float = 0.0

    @property
    def base_name(self) -> str:
        name = self.name.lower()
        return name[:-4] if name.endswith(".exe") else name

    @property
    def command(self) -> str:
        return " ".join(self.cmdline)


@dataclass(frozen=True)
class ProcessAlert:
    snapshot: ProcessSnapshot
    result: FileScanResult


FileAnalyzer = Callable[[Path], FileScanResult | None]
# Lista barata: (pid, hora de início). Detalhes só para os novos.
PidLister = Callable[[], Iterable[tuple[int, float]]]
Describer = Callable[[int], ProcessSnapshot | None]


def _parts(path: str | None) -> list[str]:
    if not path:
        return []
    return [part.lower() for part in re.split(r"[\\/]+", path) if part]


def location_of(exe: str | None, home: Path | None = None) -> str | None:
    """Onde o programa está: temp, downloads, desktop, lixeira, roaming ou None."""
    parts = _parts(exe)
    if not parts:
        return None
    joined = "/".join(parts)
    if "$recycle.bin" in parts:
        return "lixeira"
    if "/appdata/local/temp/" in f"/{joined}" or "/windows/temp/" in f"/{joined}":
        return "temp"
    # Pasta do usuário: a sua (home) ou a de qualquer usuário em C:\Users\<nome>.
    starts: list[int] = []
    base = _parts(str(home or Path.home()))
    if base and parts[: len(base)] == base:
        starts.append(len(base))
    starts += [index + 2 for index, part in enumerate(parts[:-2]) if part == "users"]
    for start in starts:
        if len(parts) <= start + 1:
            continue
        if parts[start] in ("downloads", "desktop"):
            return parts[start]
        if parts[start : start + 2] == ["appdata", "roaming"]:
            return "roaming"
    return None


def command_line_findings(snapshot: ProcessSnapshot) -> list[HeuristicFinding]:
    """Utilitários do Windows usados para rodar comandos escondidos ou baixados."""
    name = snapshot.base_name
    command = snapshot.command
    findings: list[HeuristicFinding] = []

    def add(rule: str, severity: str, title: str, detail: str) -> None:
        findings.append(HeuristicFinding(rule, severity, title, detail))

    if name in ("powershell", "pwsh"):
        hidden = bool(_HIDDEN.search(command))
        encoded = bool(_ENCODED.search(command + " "))
        executes = bool(_EXECUTE.search(command))
        downloads = bool(_DOWNLOAD.search(command))
        if (
            (hidden and (encoded or executes or downloads))
            or (encoded and (executes or downloads))
            or (executes and downloads)
        ):
            add(
                "powershell-escondido",
                ALTA,
                "PowerShell rodando comando escondido",
                "O PowerShell foi aberto com janela oculta e comando codificado ou que "
                "baixa e executa algo da internet — técnica clássica de vírus.",
            )
        elif encoded:
            add(
                "powershell-codificado",
                MEDIA,
                "PowerShell com comando codificado",
                "Comando em Base64 esconde o que vai ser executado. Alguns programas "
                "legítimos fazem isso, mas vale conferir.",
            )
    elif name == "mshta" and (_URL.search(command) or _INLINE_SCRIPT.search(command)):
        add(
            "mshta-remoto",
            ALTA,
            "mshta executando código da internet",
            "O mshta.exe foi usado para rodar um script da internet ou embutido — "
            "quase sempre ataque.",
        )
    elif name == "certutil" and re.search(r"-(urlcache|decode|decodehex)\b", command, re.I):
        add(
            "certutil-download",
            ALTA,
            "certutil usado para baixar ou decodificar arquivo",
            "O certutil é uma ferramenta de certificados; usá-lo para baixar ou "
            "decodificar arquivos é técnica de vírus para burlar antivírus.",
        )
    elif name == "regsvr32" and re.search(r"/i:\s*https?://|scrobj\.dll", command, re.I):
        add(
            "regsvr32-remoto",
            ALTA,
            "regsvr32 carregando script remoto",
            "Técnica conhecida (“Squiblydoo”) para rodar código da internet.",
        )
    elif name == "rundll32":
        if re.search(r"javascript:", command, re.I) or any(
            location_of(argument) in ("temp", "downloads", "desktop", "lixeira")
            for argument in snapshot.cmdline[1:]
            if ".dll" in argument.lower() or "," in argument
        ):
            add(
                "rundll32-suspeito",
                ALTA,
                "rundll32 carregando DLL de pasta temporária ou script",
                "O rundll32 foi usado para carregar uma DLL de Temp/Downloads ou "
                "rodar script — comum em vírus.",
            )
    elif name in ("wscript", "cscript"):
        scripts = [arg for arg in snapshot.cmdline[1:] if not arg.startswith(("/", "-"))]
        if any(location_of(arg) in ("temp", "downloads", "desktop", "lixeira") for arg in scripts):
            add(
                "script-de-fora-executado",
                ALTA,
                "Script baixado sendo executado",
                "Um .vbs/.js de Downloads, Desktop ou Temp foi aberto pelo Windows "
                "Script Host — forma comum de instalar vírus.",
            )
    elif name == "bitsadmin" and re.search(r"/transfer|/addfile", command, re.I):
        add(
            "bitsadmin-download",
            MEDIA,
            "bitsadmin baixando arquivo",
            "Ferramenta antiga do Windows usada para baixar arquivos em segundo plano.",
        )

    parent = (snapshot.parent_name or "").lower().removesuffix(".exe")
    if parent in OFFICE_PARENTS and name in SHELLS:
        add(
            "documento-abriu-comando",
            ALTA,
            "Documento abriu um prompt de comando",
            f"O {snapshot.parent_name} iniciou o {snapshot.name}. Documentos não "
            "deveriam abrir comandos: isso é típico de macro maliciosa.",
        )
    return findings


@dataclass
class _Recent:
    when: float
    status: ScanStatus


@dataclass
class ProcessMonitor:
    """Olha processos novos; chama ``on_alert`` para os suspeitos."""

    on_alert: Callable[[ProcessAlert], None]
    analyze_file: FileAnalyzer
    list_pids: PidLister | None = None
    describe: Describer | None = None
    poll_seconds: float = POLL_SECONDS
    clock: Callable[[], float] = time.time
    home: Path | None = None
    _seen: set[tuple[int, float]] = field(default_factory=set)
    _recent_files: dict[str, _Recent] = field(default_factory=dict)
    _risky_starts: list[tuple[float, ProcessSnapshot]] = field(default_factory=list)
    _last_alert: dict[str, float] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _stop: threading.Event = field(default_factory=threading.Event)
    _thread: threading.Thread | None = None

    # ------------------------------------------------------------ ciclo
    def start(self) -> None:
        self._seen = set(self._pids())  # já abertos: não alerta
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="gguard-processos", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
            self._thread = None

    def _run(self) -> None:
        while not self._stop.wait(self.poll_seconds):
            try:
                self.poll()
            except Exception:  # o monitor nunca pode morrer
                _LOG.exception("falha ao verificar processos")

    def _pids(self) -> list[tuple[int, float]]:
        try:
            return list((self.list_pids or list_pids)())
        except OSError:
            return []

    # ------------------------------------------------------------ correlação
    @staticmethod
    def _key(path: Path | str) -> str:
        return os.path.normcase(str(path))

    def note_file(self, path: Path, status: ScanStatus) -> None:
        """A guarda avisa: este arquivo acabou de chegar/mudar (e como foi classificado)."""
        with self._lock:
            self._recent_files[self._key(path)] = _Recent(self.clock(), status)
            if len(self._recent_files) > 5000:
                cutoff = self.clock() - RECENT_DOWNLOAD_SECONDS
                self._recent_files = {
                    key: value for key, value in self._recent_files.items() if value.when >= cutoff
                }

    def persistence_suspect(self) -> ProcessSnapshot | None:
        """Programa de risco aberto nos últimos minutos (para alertas de Inicializar)."""
        cutoff = self.clock() - PERSISTENCE_WINDOW_SECONDS
        with self._lock:
            self._risky_starts = [item for item in self._risky_starts if item[0] >= cutoff]
            return self._risky_starts[-1][1] if self._risky_starts else None

    # ------------------------------------------------------------ análise
    def poll(self) -> None:
        # (pid, início) identifica o processo mesmo se o Windows reaproveitar o PID.
        current = set(self._pids())
        describe = self.describe or describe_process
        for identity in sorted(current - self._seen, key=lambda item: item[1]):
            snapshot = describe(identity[0])
            if snapshot is None:
                continue  # já terminou
            alert = self.evaluate(snapshot)
            if alert is not None and self._should_report(alert):
                self.on_alert(alert)
        self._seen = current

    def _should_report(self, alert: ProcessAlert) -> bool:
        """O mesmo programa aberto várias vezes: um alerta a cada 10 minutos."""
        key = self._key(alert.snapshot.exe or alert.snapshot.name) + "|" + ",".join(
            sorted(f.rule for f in alert.result.findings)
        )
        now = self.clock()
        if now - self._last_alert.get(key, -1e18) < ALERT_REPEAT_SECONDS:
            return False
        self._last_alert[key] = now
        return True

    def evaluate(self, snapshot: ProcessSnapshot) -> ProcessAlert | None:
        findings: list[HeuristicFinding] = []
        status = ScanStatus.SUSPICIOUS
        signature_name: str | None = None
        sha256: str | None = None
        exe_path = Path(snapshot.exe) if snapshot.exe else None
        location = location_of(snapshot.exe, self.home)

        if location in ("temp", "downloads", "desktop", "lixeira", "roaming"):
            with self._lock:
                self._risky_starts.append((self.clock(), snapshot))

        file_result = self.analyze_file(exe_path) if exe_path is not None else None
        if file_result is not None and file_result.status in (
            ScanStatus.MATCH,
            ScanStatus.SUSPICIOUS,
        ):
            findings.extend(file_result.findings)
            sha256 = file_result.sha256
            if file_result.status is ScanStatus.MATCH:
                status = ScanStatus.MATCH
                signature_name = file_result.signature_name

        findings.extend(command_line_findings(snapshot))

        if location == "lixeira":
            findings.append(
                HeuristicFinding(
                    "executando-da-lixeira",
                    ALTA,
                    "Programa rodando de dentro da Lixeira",
                    "Nenhum programa legítimo roda da Lixeira; vírus se escondem ali.",
                )
            )

        recent = None
        if exe_path is not None:
            with self._lock:
                recent = self._recent_files.get(self._key(exe_path))
        if recent is not None and self.clock() - recent.when <= RECENT_DOWNLOAD_SECONDS:
            minutes = max(1, int((self.clock() - recent.when) // 60))
            if recent.status in (ScanStatus.MATCH, ScanStatus.SUSPICIOUS):
                findings.append(
                    HeuristicFinding(
                        "suspeito-foi-aberto",
                        ALTA,
                        "Arquivo marcado como suspeito foi aberto",
                        f"Este programa chegou há {minutes} min, foi marcado como "
                        "suspeito e agora está rodando.",
                    )
                )
            elif findings:
                findings.append(
                    HeuristicFinding(
                        "baixado-recentemente",
                        MEDIA,
                        "Programa baixado há poucos minutos",
                        f"Este programa chegou ao computador há {minutes} min.",
                    )
                )

        if not findings and status is not ScanStatus.MATCH:
            return None
        detail = (
            f"Processo: {snapshot.name} (PID {snapshot.pid})"
            + (f"\nArquivo: {snapshot.exe}" if snapshot.exe else "")
            + (f"\nAberto por: {snapshot.parent_name}" if snapshot.parent_name else "")
            + (f"\nComando: {snapshot.command[:500]}" if snapshot.cmdline else "")
        )
        findings.append(
            HeuristicFinding("processo", MEDIA, "Programa em execução", detail)
        )
        result = FileScanResult(
            path=exe_path or Path(snapshot.name),
            status=status,
            sha256=sha256,
            signature_name=signature_name,
            findings=tuple(findings),
        )
        return ProcessAlert(snapshot, result)


def list_pids() -> list[tuple[int, float]]:
    """(pid, hora de início) de todos os processos: leitura barata."""
    try:
        import psutil
    except ImportError:
        return []
    pids: list[tuple[int, float]] = []
    for process in psutil.process_iter(["pid", "create_time"]):
        created = process.info.get("create_time")
        pids.append((int(process.info["pid"]), float(created or 0.0)))
    return pids


def describe_process(pid: int) -> ProcessSnapshot | None:
    """Detalhes de um processo novo (nome, arquivo, comando e quem o abriu)."""
    try:
        import psutil
    except ImportError:
        return None
    try:
        process = psutil.Process(pid)
        with process.oneshot():
            name = process.name()
            created = process.create_time()
            try:
                exe = process.exe() or None
            except (psutil.AccessDenied, OSError):
                exe = None
            try:
                cmdline = tuple(process.cmdline())
            except (psutil.AccessDenied, OSError):
                cmdline = ()
            try:
                parent = process.parent()
                parent_name = parent.name() if parent is not None else None
            except (psutil.Error, OSError):
                parent_name = None
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return None
    except (psutil.Error, OSError):
        return None
    return ProcessSnapshot(pid, name, exe, cmdline, parent_name, created)
