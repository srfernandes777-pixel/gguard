"""Proteção contra ransomware (sequestro de arquivos) do GGUARD.

Ransomware criptografa os arquivos da pessoa e pede resgate. Ele deixa rastros
que programas normais quase nunca deixam ao mesmo tempo:

* **extensão acrescentada** em lote: ``foto.jpg`` → ``foto.jpg.locked``;
* **texto que vira dados aleatórios**: um ``.txt``/``.csv`` passa a ter
  entropia altíssima (conteúdo criptografado);
* **bilhete de resgate**: ``COMO_RECUPERAR_ARQUIVOS.txt``, ``_readme.txt``…;
* **arquivos-isca** (opcionais) alterados: arquivos escondidos que nenhum
  programa legítimo toca.

Muitos arquivos mudando de uma vez, sozinho, **não** dispara alerta (descompactar,
sincronizar o OneDrive ou trocar de branch no Git fazem isso). O alerta exige os
sinais acima. Quando dispara, mede quais processos mais gravam no disco naquele
momento, para apontar o provável culpado.

Este módulo **não** bloqueia gravações: o aviso de mudança de arquivo do Windows
não informa qual programa fez a mudança, e bloquear exigiria um driver de
sistema. A resposta é alertar rápido e oferecer encerrar o processo suspeito.
"""

from __future__ import annotations

import contextlib
import json
import logging
import math
import os
import re
import sys
import threading
import time
from collections import Counter, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .fileio import open_for_scan

_LOG = logging.getLogger(__name__)

WINDOW_SECONDS = 30.0
APPENDED_EXTENSION_THRESHOLD = 6
ENTROPY_REWRITE_THRESHOLD = 6
MIXED_THRESHOLD = 8  # extensão + entropia somados
COOLDOWN_SECONDS = 300.0
HIGH_ENTROPY = 7.2  # bits por byte (máximo teórico: 8)
ENTROPY_SAMPLE = 8192

# Tipos que normalmente têm entropia baixa: se ficam “aleatórios”, foram cifrados.
LOW_ENTROPY_TYPES = frozenset(
    {
        ".txt", ".csv", ".tsv", ".html", ".htm", ".xml", ".json", ".md", ".log",
        ".ini", ".cfg", ".svg", ".sql", ".rtf", ".py", ".js", ".ts", ".css",
        ".java", ".c", ".cpp", ".h", ".cs", ".php", ".yml", ".yaml",
        ".tex", ".srt",
    }
)
# .wav e .bmp saíram: som sintetizado (ex.: formas de onda do FL Studio) e fotos
# já têm conteúdo "aleatório" por natureza e davam alarme falso ao sincronizar.

# Abaixo disso, um processo não está criptografando nada (ransomware grava MB/s).
MIN_SUSPECT_BYTES_PER_SECOND = 512 * 1024
# Pastas de nuvem: muita mudança de uma vez costuma ser sincronização.
CLOUD_FOLDER_MARKERS = ("onedrive", "google drive", "googledrive", "dropbox", "icloud drive")
SYNC_CLIENTS = frozenset(
    {
        "onedrive.exe", "filecoauth.exe", "googledrivefs.exe", "googledrivesync.exe",
        "dropbox.exe", "icloud.exe", "iclouddrive.exe", "onedrive", "dropbox",
    }
)
# Extensões que um programa legítimo costuma acrescentar (backup, download…).
BENIGN_APPENDED = frozenset(
    {
        ".bak", ".old", ".tmp", ".temp", ".orig", ".swp", ".part", ".crdownload",
        ".download", ".partial", ".lnk", ".zip", ".7z", ".gz", ".rar", ".sync",
        ".icloud", ".lock", ".backup", ".copy", ".txt",
    }
)
_RANSOM_NOTE = re.compile(
    r"(decrypt|decryption|recover|restore|ransom|unlock|resgate|recuperar|descriptografar)"
    r".*(file|files|data|instruction|instructions|how|readme|read_me|help|note|arquivos|dados)"
    r"|(file|files|how|readme|read_me|help|arquivos|como).*"
    r"(decrypt|decryption|recover|restore|ransom|unlock|resgate|recuperar|descriptografar)",
    re.IGNORECASE,
)
_RANSOM_NOTE_EXACT = frozenset({"_readme.txt", "readme_for_decrypt.txt", "!!!read_me!!!.txt"})
_NOTE_EXTENSIONS = frozenset({".txt", ".html", ".htm", ".hta", ".url", ".rtf", ""})
CANARY_PREFIX = "!gguard-isca"


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def sample_entropy(path: Path, size: int = ENTROPY_SAMPLE) -> float | None:
    try:
        with open_for_scan(path) as stream:
            data = stream.read(size)
    except OSError:
        return None
    if len(data) < 512:  # pouco conteúdo: entropia não diz nada
        return None
    return shannon_entropy(data)


def is_ransom_note(name: str) -> bool:
    lowered = name.lower()
    if lowered in _RANSOM_NOTE_EXACT:
        return True
    stem, dot, extension = lowered.rpartition(".")
    if not dot:
        stem, extension = lowered, ""
    if f".{extension}" not in _NOTE_EXTENSIONS and extension:
        return False
    return bool(_RANSOM_NOTE.search(stem.replace("_", " ").replace("-", " ")))


def appended_extension(source: Path, destination: Path) -> str | None:
    """``foto.jpg`` → ``foto.jpg.locked`` devolve ``.locked`` (se não for benigna)."""
    if source.parent != destination.parent:
        return None
    if not destination.name.lower().startswith(source.name.lower() + "."):
        return None
    extra = destination.name[len(source.name):].lower()
    if not extra or extra in BENIGN_APPENDED:
        return None
    return extra


# ------------------------------------------------------------------ processos
@dataclass(frozen=True)
class SuspectProcess:
    pid: int
    name: str
    exe: str | None
    written_per_second: float

    def describe(self) -> str:
        rate = self.written_per_second / (1024 * 1024)
        where = f" — {self.exe}" if self.exe else ""
        writing = f", gravando {rate:.1f} MB/s" if self.written_per_second > 0 else ""
        return f"{self.name} (PID {self.pid}{writing}){where}"


def top_writing_processes(
    sample_seconds: float = 1.0,
    limit: int = 3,
    exclude: Iterable[int] = (),
    minimum: float = MIN_SUSPECT_BYTES_PER_SECOND,
) -> list[SuspectProcess]:
    """Processos que mais gravaram no disco durante ``sample_seconds``.

    Quem grava menos que ``minimum`` bytes/s (cache do navegador, indexação do
    Windows…) não entra: não é ele que está criptografando arquivos.
    """
    try:
        import psutil
    except ImportError:
        return []
    excluded = {os.getpid(), os.getppid(), *exclude}

    def snapshot() -> dict[int, tuple[int, str, str | None]]:
        values: dict[int, tuple[int, str, str | None]] = {}
        for process in psutil.process_iter(["pid", "name"]):
            if process.pid in excluded or process.pid == 0:
                continue
            try:
                written = process.io_counters().write_bytes
                exe = process.exe() or None
            except (psutil.Error, OSError, AttributeError):
                continue
            values[process.pid] = (written, process.info.get("name") or "?", exe)
        return values

    first = snapshot()
    time.sleep(sample_seconds)
    second = snapshot()
    ranked: list[SuspectProcess] = []
    for pid, (written, name, exe) in second.items():
        before = first.get(pid)
        if before is None:
            continue
        rate = (written - before[0]) / sample_seconds
        if rate > 0 and rate >= minimum:
            ranked.append(SuspectProcess(pid, name, exe, rate))
    ranked.sort(key=lambda item: item.written_per_second, reverse=True)
    return ranked[:limit]


# ------------------------------------------------------------------ alerta
@dataclass(frozen=True)
class RansomwareAlert:
    root: Path
    reasons: tuple[str, ...]
    samples: tuple[Path, ...]
    suspects: tuple[SuspectProcess, ...] = ()
    likely_sync: bool = False  # pasta de nuvem, sem ninguém gravando pesado

    def detail(self) -> str:
        if self.likely_sync:
            lines = [
                "Muitos arquivos mudaram de uma vez numa pasta sincronizada com a nuvem. "
                "Isso costuma ser o OneDrive (ou Google Drive/Dropbox) sincronizando, "
                "e nenhum programa estava gravando pesado no disco:"
            ]
        else:
            lines = ["Sinais de criptografia em massa (ransomware):"]
        lines += [f"• {reason}" for reason in self.reasons]
        if self.samples:
            lines.append("Arquivos afetados (exemplos):")
            lines += [f"  – {sample}" for sample in self.samples[:6]]
        if self.suspects:
            lines.append("Processos que mais gravavam no disco nesse momento:")
            lines += [f"  – {suspect.describe()}" for suspect in self.suspects]
        else:
            lines.append(
                "Nenhum programa estava gravando muito no disco na hora da medição: "
                "a atividade já tinha parado."
            )
        if self.likely_sync:
            lines.append(
                "Para conferir: abra um dos arquivos acima. Se abrir normalmente e não "
                "apareceu nenhum arquivo de “resgate” (LEIA-ME, RECOVER…), foi sincronização."
            )
        else:
            lines.append(
                "Se não for você fazendo isso agora, desconecte o PC da rede e da "
                "internet, encerre o processo suspeito e não pague resgate."
            )
        return "\n".join(lines)


@dataclass
class _Activity:
    moment: float
    kind: str  # "extensao", "entropia"
    path: Path


@dataclass
class _RootState:
    activity: deque[_Activity] = field(default_factory=deque)
    last_alert: float = -1e18


AlertCallback = Callable[[RansomwareAlert], None]
SuspectFinder = Callable[[], list[SuspectProcess]]


class RansomwareDetector:
    """Recebe eventos de arquivo das pastas protegidas e decide se é ransomware.

    Thread-safe; a medição de processos roda numa thread à parte para não
    atrasar a guarda.
    """

    def __init__(
        self,
        on_alert: AlertCallback,
        *,
        window: float = WINDOW_SECONDS,
        cooldown: float = COOLDOWN_SECONDS,
        find_suspects: SuspectFinder | None = None,
        clock: Callable[[], float] = time.monotonic,
        canaries: Iterable[Path] = (),
    ) -> None:
        self._on_alert = on_alert
        self._window = window
        self._cooldown = cooldown
        self._find_suspects = find_suspects or (lambda: top_writing_processes())
        self._clock = clock
        self._lock = threading.Lock()
        self._roots: dict[Path, _RootState] = {}
        self._canaries = {self._key(path) for path in canaries}
        self.alerts_sent = 0

    @staticmethod
    def _key(path: Path) -> str:
        return os.path.normcase(str(path))

    def set_canaries(self, paths: Iterable[Path]) -> None:
        with self._lock:
            self._canaries = {self._key(path) for path in paths}

    # ------------------------------------------------------------ entrada
    def observe(self, kind: str, root: Path, path: Path, destination: Path | None = None) -> None:
        """``kind``: created, modified, moved, deleted (como no watchdog)."""
        canary_hit = self._key(path) in self._canaries or (
            destination is not None and self._key(destination) in self._canaries
        )
        if canary_hit and kind == "modified" and canary_intact(path):
            canary_hit = False  # só atributo/sincronização: conteúdo igual
        if canary_hit and kind != "created":
            self._trigger(
                root,
                ("Um arquivo-isca do GGUARD foi alterado, renomeado ou apagado.",),
                (path,),
                force=True,
            )
            return
        if kind == "created" and is_ransom_note(path.name):
            self._trigger(
                root,
                (f"Apareceu um provável bilhete de resgate: “{path.name}”.",),
                (path,),
                force=True,
            )
            return
        if kind == "moved" and destination is not None:
            if is_ransom_note(destination.name):
                self._trigger(
                    root,
                    (f"Apareceu um provável bilhete de resgate: “{destination.name}”.",),
                    (destination,),
                    force=True,
                )
                return
            extra = appended_extension(path, destination)
            if extra is not None:
                self._add(root, _Activity(self._clock(), "extensao", destination))
                return
        if kind in ("modified", "moved"):
            target = destination if kind == "moved" and destination is not None else path
            if target.suffix.lower() in LOW_ENTROPY_TYPES:
                entropy = sample_entropy(target)
                if entropy is not None and entropy >= HIGH_ENTROPY:
                    self._add(root, _Activity(self._clock(), "entropia", target))

    # ------------------------------------------------------------ decisão
    def _add(self, root: Path, activity: _Activity) -> None:
        with self._lock:
            state = self._roots.setdefault(root, _RootState())
            state.activity.append(activity)
            while state.activity and activity.moment - state.activity[0].moment > self._window:
                state.activity.popleft()
            extensions = [item for item in state.activity if item.kind == "extensao"]
            entropy = [item for item in state.activity if item.kind == "entropia"]
            reasons: list[str] = []
            if len(extensions) >= APPENDED_EXTENSION_THRESHOLD:
                common = Counter(
                    item.path.suffix.lower() for item in extensions
                ).most_common(1)[0][0]
                reasons.append(
                    f"{len(extensions)} arquivos ganharam uma extensão nova "
                    f"(“{common}”) em menos de {int(self._window)} s."
                )
            if len(entropy) >= ENTROPY_REWRITE_THRESHOLD:
                reasons.append(
                    f"{len(entropy)} arquivos de texto passaram a ter conteúdo "
                    "embaralhado (típico de criptografia)."
                )
            if not reasons and len(extensions) + len(entropy) >= MIXED_THRESHOLD:
                reasons.append(
                    f"{len(extensions) + len(entropy)} arquivos renomeados ou "
                    "embaralhados em sequência."
                )
            samples = tuple(item.path for item in list(state.activity)[-6:])
        if reasons:
            self._trigger(root, tuple(reasons), samples)

    def _trigger(
        self,
        root: Path,
        reasons: tuple[str, ...],
        samples: tuple[Path, ...],
        *,
        force: bool = False,
    ) -> None:
        now = self._clock()
        with self._lock:
            state = self._roots.setdefault(root, _RootState())
            if now - state.last_alert < self._cooldown and not force:
                return
            if now - state.last_alert < 5.0:
                return  # mesmo com isca/bilhete, no máximo um alerta a cada 5 s
            state.last_alert = now
            state.activity.clear()
            self.alerts_sent += 1

        def deliver() -> None:
            try:
                suspects = tuple(self._find_suspects())
            except Exception:  # medir processos nunca pode impedir o alerta
                _LOG.exception("falha ao medir processos")
                suspects = ()
            # Isca mexida e bilhete de resgate (force) nunca são rebaixados.
            sync = not force and looks_like_sync(root, samples, suspects)
            self._on_alert(RansomwareAlert(root, reasons, samples, suspects, likely_sync=sync))

        threading.Thread(target=deliver, name="gguard-ransomware", daemon=True).start()


# ------------------------------------------------------------------ iscas
CANARY_TEXT = (
    "Arquivo-isca do GGUARD. Não apague nem edite: se algum programa mexer\n"
    "neste arquivo, o GGUARD entende que pode ser ransomware e avisa você.\n"
    "Para remover as iscas, desligue a opção em GGUARD > Configurar.\n"
) * 20


def _hide(path: Path) -> None:
    if sys.platform != "win32":
        return
    import ctypes

    hidden_system = 0x02 | 0x04
    with contextlib.suppress(AttributeError, OSError):
        ctypes.windll.kernel32.SetFileAttributesW(str(path), hidden_system)


def _unhide(path: Path) -> None:
    if sys.platform != "win32":
        return
    import ctypes

    with contextlib.suppress(AttributeError, OSError):
        ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x80)  # NORMAL


def in_cloud_folder(path: Path) -> bool:
    """Caminho dentro de uma pasta sincronizada (OneDrive, Google Drive, Dropbox…)."""
    return any(
        any(part.lower().startswith(marker) for marker in CLOUD_FOLDER_MARKERS)
        for part in path.parts
    )


def looks_like_sync(
    root: Path, samples: Iterable[Path], suspects: Iterable[SuspectProcess]
) -> bool:
    """Mudança em massa numa pasta de nuvem sem nenhum outro programa gravando pesado."""
    paths = [root, *samples]
    if not all(in_cloud_folder(path) for path in paths):
        return False
    return all(suspect.name.lower() in SYNC_CLIENTS for suspect in suspects)


def canary_intact(path: Path) -> bool:
    """A isca ainda tem exatamente o conteúdo original?"""
    try:
        with open_for_scan(path) as stream:
            return stream.read() == CANARY_TEXT.encode("utf-8")
    except OSError:
        return False


class CanaryManager:
    """Cria, lista e remove os arquivos-isca nas pastas protegidas."""

    NAMES = (f"{CANARY_PREFIX}.docx", f"{CANARY_PREFIX}-planilha.xlsx", f"{CANARY_PREFIX}.txt")

    def __init__(self, registry: Path) -> None:
        self.registry = registry

    def known(self) -> list[Path]:
        try:
            data = json.loads(self.registry.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        return [Path(item) for item in data if isinstance(item, str)]

    def _save(self, paths: list[Path]) -> None:
        self.registry.parent.mkdir(parents=True, exist_ok=True)
        self.registry.write_text(json.dumps([str(path) for path in paths]), encoding="utf-8")

    def ensure(self, folders: Iterable[Path]) -> list[Path]:
        """Garante as iscas em cada pasta; recria as que sumiram."""
        created: list[Path] = []
        for folder in folders:
            if not folder.is_dir():
                continue
            for name in self.NAMES:
                path = folder / name
                if not path.exists():
                    try:
                        path.write_bytes(CANARY_TEXT.encode("utf-8"))
                    except OSError:
                        continue
                    _hide(path)
                created.append(path)
        self._save(created)
        return created

    def remove_all(self) -> int:
        removed = 0
        for path in self.known():
            _unhide(path)
            with contextlib.suppress(OSError):
                path.unlink()
                removed += 1
        with contextlib.suppress(OSError):
            self.registry.unlink()
        return removed


def terminate_process(pid: int, timeout: float = 3.0) -> str:
    """Encerra o processo ``pid`` (pede para fechar; força se não obedecer).

    Devolve um texto curto com o resultado, para mostrar e registrar.
    """
    if pid in (0, os.getpid()):
        return "recusado: processo protegido"
    try:
        import psutil
    except ImportError:
        return "falhou: módulo psutil não instalado"
    try:
        process = psutil.Process(pid)
        name = process.name()
        process.terminate()
        try:
            process.wait(timeout)
        except psutil.TimeoutExpired:
            process.kill()
            process.wait(timeout)
    except psutil.NoSuchProcess:
        return "o processo já tinha terminado"
    except psutil.AccessDenied:
        return "falhou: acesso negado (o processo pode ser de outro usuário ou do sistema)"
    except (psutil.Error, OSError) as error:
        return f"falhou: {error}"
    return f"encerrado ({name})"
