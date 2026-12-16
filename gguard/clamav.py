from __future__ import annotations

import ctypes
import os
import queue
import re
import shutil
import subprocess  # nosec B404 - shell disabled and argv is passed as a list
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TextIO

from .models import FileScanResult, ScanReport, ScanStatus
from .scanner import ResultCallback

ClamAVProgressCallback = Callable[[str], None]
PROCESS_TERMINATE_TIMEOUT = 2.0
STATUS_COMMAND_TIMEOUT = 15.0
VERSION_PATTERN = re.compile(
    r"^ClamAV\s+(?P<engine>[^/\s]+)"
    r"(?:/(?P<daily_version>\d+))?"
    r"(?:/(?P<daily_date>.+))?$",
    re.IGNORECASE,
)
DATABASE_NAMES = ("main", "daily", "bytecode")
DATABASE_TIME_FORMATS = (
    "%d %b %Y %H:%M %z",
    "%d %b %Y %H:%M:%S %z",
)


@dataclass(frozen=True)
class ClamAVDatabaseInfo:
    name: str
    version: str | None = None
    build_time: str | None = None
    source_path: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class ClamAVStatus:
    executable: str | None
    engine_version: str | None
    daily_version: str | None
    daily_build_time: str | None
    database_directory: str | None
    databases: tuple[ClamAVDatabaseInfo, ...]
    diagnostics: tuple[str, ...] = ()


def database_age_label(
    build_time: str | None,
    *,
    now: datetime | None = None,
) -> str:
    if not build_time:
        return "idade desconhecida"

    built_at = None
    for time_format in DATABASE_TIME_FORMATS:
        try:
            built_at = datetime.strptime(build_time, time_format)
            break
        except ValueError:
            continue
    if built_at is None or built_at.tzinfo is None:
        return "idade desconhecida"

    current_time = now or datetime.now().astimezone()
    if current_time.tzinfo is None:
        current_time = current_time.astimezone()
    elapsed = (
        current_time.astimezone(timezone.utc)
        - built_at.astimezone(timezone.utc)
    )
    if elapsed.total_seconds() < 0:
        return "data futura; idade desconhecida"
    seconds = int(elapsed.total_seconds())
    if seconds < 60:
        return "há menos de 1 minuto"

    minutes, _ = divmod(seconds, 60)
    if minutes < 60:
        unit = "minuto" if minutes == 1 else "minutos"
        return f"há {minutes} {unit}"

    hours, remaining_minutes = divmod(minutes, 60)
    if hours < 24:
        hour_unit = "hora" if hours == 1 else "horas"
        age = f"há {hours} {hour_unit}"
        if remaining_minutes:
            minute_unit = "minuto" if remaining_minutes == 1 else "minutos"
            age += f" e {remaining_minutes} {minute_unit}"
        return age

    days, remaining_hours = divmod(hours, 24)
    day_unit = "dia" if days == 1 else "dias"
    age = f"há {days} {day_unit}"
    if remaining_hours:
        hour_unit = "hora" if remaining_hours == 1 else "horas"
        age += f" e {remaining_hours} {hour_unit}"
    return age


def _record_result(
    report: ScanReport,
    result: FileScanResult,
    on_result: ResultCallback | None,
) -> None:
    report.results.append(result)
    if on_result is not None:
        on_result(result)


class ClamAVError(RuntimeError):
    """Erro explícito ao localizar ou executar o ClamAV local."""


def resolve_clamscan(executable: str | Path | None = None) -> Path:
    configured = executable or os.environ.get("GGUARD_CLAMSCAN_PATH")
    if configured:
        candidate = Path(configured).expanduser()
        if candidate.is_file():
            return candidate.resolve()
        on_path = shutil.which(str(configured))
        if on_path:
            return Path(on_path).resolve()
        raise ClamAVError(
            f"ClamAV não disponível: executável configurado não encontrado: {configured}"
        )

    discovered = shutil.which("clamscan") or shutil.which("clamscan.exe")
    if discovered is not None:
        return Path(discovered).resolve()

    candidates: list[Path] = []
    if os.name == "nt":
        for variable in ("ProgramFiles", "ProgramFiles(x86)"):
            directory = os.environ.get(variable)
            if directory:
                root = Path(directory) / "ClamAV"
                candidates.extend((root / "clamscan.exe", root / "bin" / "clamscan.exe"))
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            root = Path(local_app_data) / "Programs" / "ClamAV"
            candidates.extend((root / "clamscan.exe", root / "bin" / "clamscan.exe"))
    else:
        candidates.extend(
            Path(path) / "clamscan"
            for path in ("/usr/bin", "/usr/local/bin", "/opt/homebrew/bin", "/opt/local/bin")
        )

    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    raise ClamAVError(
        "ClamAV não disponível. Instale-o localmente, adicione clamscan ao PATH "
        "ou selecione o executável na interface."
    )


def _read_stream(
    name: str,
    stream: TextIO,
    messages: queue.Queue[tuple[str, str | None]],
) -> None:
    try:
        for line in stream:
            messages.put((name, line.rstrip("\r\n")))
    except OSError as error:
        messages.put(("reader_error", f"erro ao ler saída {name}: {error}"))
    finally:
        messages.put((name, None))


def _console_encoding() -> str:
    if sys.platform == "win32":
        return f"cp{ctypes.windll.kernel32.GetOEMCP()}"
    return "utf-8"


def _sigtool_for(binary: Path) -> Path | None:
    name = "sigtool.exe" if binary.suffix.casefold() == ".exe" else "sigtool"
    sibling = binary.parent / name
    return sibling.resolve() if sibling.is_file() else None


def _parse_clamscan_version(output: str) -> tuple[str | None, str | None, str | None]:
    for line in output.splitlines():
        match = VERSION_PATTERN.fullmatch(line.strip())
        if match:
            return (
                match.group("engine"),
                match.group("daily_version"),
                match.group("daily_date"),
            )
    return None, None, None


def _parse_sigtool_info(
    name: str,
    output: str,
    source_path: Path,
) -> ClamAVDatabaseInfo:
    fields: dict[str, str] = {}
    for line in output.splitlines():
        if ": " not in line:
            continue
        key, value = line.split(": ", 1)
        fields[key.strip().casefold()] = value.strip()
    version = fields.get("version")
    build_time = fields.get("build time")
    if not version or not build_time:
        return ClamAVDatabaseInfo(
            name,
            version=version,
            build_time=build_time,
            source_path=str(source_path),
            error="sigtool não retornou versão e/ou data de compilação reconhecíveis",
        )
    return ClamAVDatabaseInfo(
        name,
        version=version,
        build_time=build_time,
        source_path=str(source_path),
    )


def inspect_clamav(
    executable: str | Path | None = None,
    *,
    _run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> ClamAVStatus:
    """Consulta somente versões e metadados locais do ClamAV, sem atualizar bases."""
    diagnostics: list[str] = []
    try:
        binary = resolve_clamscan(executable)
    except ClamAVError as error:
        return ClamAVStatus(
            None,
            None,
            None,
            None,
            None,
            (),
            (str(error),),
        )

    try:
        version_result = _run(
            [str(binary), "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding=_console_encoding(),
            errors="replace",
            timeout=STATUS_COMMAND_TIMEOUT,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return ClamAVStatus(
            str(binary),
            None,
            None,
            None,
            None,
            (),
            (f"não foi possível consultar a versão do mecanismo: {error}",),
        )

    version_output = "\n".join(
        part for part in (version_result.stdout, version_result.stderr) if part
    )
    engine_version, daily_version, daily_build_time = _parse_clamscan_version(
        version_output
    )
    if version_result.returncode != 0:
        diagnostics.append(
            f"clamscan --version encerrou com código {version_result.returncode}"
        )
    if engine_version is None:
        diagnostics.append(
            "versão do mecanismo não pôde ser extraída da saída de clamscan --version"
        )

    database_directory = binary.parent / "database"
    resolved_database_directory = (
        database_directory.resolve() if database_directory.is_dir() else None
    )
    databases: list[ClamAVDatabaseInfo] = []
    sigtool = _sigtool_for(binary)
    if resolved_database_directory is None:
        diagnostics.append(
            "diretório local database ao lado do executável não foi encontrado"
        )
    elif sigtool is None:
        diagnostics.append(
            "sigtool ao lado de clamscan não foi encontrado; "
            "metadados detalhados das bases são desconhecidos"
        )
    else:
        for name in DATABASE_NAMES:
            candidates = [
                resolved_database_directory / f"{name}{suffix}"
                for suffix in (".cld", ".cvd")
            ]
            database_file = next(
                (candidate for candidate in candidates if candidate.is_file()),
                None,
            )
            if database_file is None:
                databases.append(
                    ClamAVDatabaseInfo(
                        name,
                        error="arquivo local .cld/.cvd não encontrado",
                    )
                )
                continue
            try:
                result = _run(
                    [str(sigtool), "-i", str(database_file)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding=_console_encoding(),
                    errors="replace",
                    timeout=STATUS_COMMAND_TIMEOUT,
                    shell=False,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as error:
                databases.append(
                    ClamAVDatabaseInfo(
                        name,
                        source_path=str(database_file),
                        error=f"metadados não puderam ser lidos: {error}",
                    )
                )
                continue
            output = "\n".join(
                part for part in (result.stdout, result.stderr) if part
            )
            if result.returncode != 0:
                databases.append(
                    ClamAVDatabaseInfo(
                        name,
                        source_path=str(database_file),
                        error=f"sigtool encerrou com código {result.returncode}",
                    )
                )
                continue
            databases.append(_parse_sigtool_info(name, output, database_file))

    return ClamAVStatus(
        str(binary),
        engine_version,
        daily_version,
        daily_build_time,
        str(resolved_database_directory) if resolved_database_directory else None,
        tuple(databases),
        tuple(diagnostics),
    )


def _stop_process(process: subprocess.Popen[str]) -> None:
    if process.poll() is not None:
        return
    try:
        process.terminate()
    except OSError:
        if process.poll() is not None:
            return
        raise
    try:
        process.wait(timeout=PROCESS_TERMINATE_TIMEOUT)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def _parse_result_line(line: str) -> tuple[Path, ScanStatus, str | None] | None:
    if ": " not in line:
        return None
    reported_path, result_text = line.rsplit(": ", 1)
    if result_text == "OK":
        return Path(reported_path), ScanStatus.CLEAN, None
    if result_text.endswith(" FOUND"):
        return Path(reported_path), ScanStatus.MATCH, result_text[:-6].strip()
    if result_text.endswith(" ERROR"):
        return Path(reported_path), ScanStatus.ERROR, result_text[:-6].strip()
    return None


def _is_within_target(target: Path, reported_path: Path) -> bool:
    try:
        target_path = target.resolve()
        result_path = reported_path.resolve()
        common_path = os.path.commonpath((str(target_path), str(result_path)))
    except (OSError, RuntimeError, ValueError):
        return False
    return os.path.normcase(common_path) == os.path.normcase(str(target_path))


def scan_with_clamav(
    path: Path,
    on_result: ResultCallback | None = None,
    cancel_event: threading.Event | None = None,
    *,
    executable: str | Path | None = None,
    on_progress: ClamAVProgressCallback | None = None,
    _popen: Callable[..., subprocess.Popen[str]] = subprocess.Popen,
) -> ScanReport:
    """Executa clamscan localmente sem shell e sem ações de remediação."""
    root = Path(path)
    if not root.exists() and not root.is_symlink():
        raise FileNotFoundError(f"caminho não encontrado: {root}")

    report = ScanReport(target=root, engine="clamav")
    if root.is_symlink():
        report.skipped_symlinks = 1
        return report
    if not root.is_file() and not root.is_dir():
        raise ValueError(f"o caminho não é um arquivo nem uma pasta: {root}")

    binary = resolve_clamscan(executable)
    report.engine_executable = str(binary)
    if cancel_event is not None and cancel_event.is_set():
        report.cancelled = True
        return report

    target = root.absolute()
    command = [
        str(binary),
        "--stdout",
        "--verbose",
        "--no-summary",
        "--follow-dir-symlinks=0",
        "--follow-file-symlinks=0",
    ]
    if root.is_dir():
        command.append("--recursive")
    command.append(str(target))

    try:
        process = _popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding=_console_encoding(),
            errors="replace",
            bufsize=1,
            shell=False,
        )
    except OSError as error:
        raise ClamAVError(f"não foi possível iniciar o ClamAV: {error}") from error

    if process.stdout is None or process.stderr is None:
        _stop_process(process)
        raise ClamAVError("não foi possível capturar a saída do ClamAV")

    messages: queue.Queue[tuple[str, str | None]] = queue.Queue()
    readers = (
        threading.Thread(
            target=_read_stream,
            args=("stdout", process.stdout, messages),
            daemon=True,
        ),
        threading.Thread(
            target=_read_stream,
            args=("stderr", process.stderr, messages),
            daemon=True,
        ),
    )
    for reader in readers:
        reader.start()

    open_streams = {"stdout", "stderr"}
    diagnostics: list[str] = []
    reader_error = False
    unexpected_result_path = False
    try:
        while open_streams:
            if cancel_event is not None and cancel_event.is_set():
                report.cancelled = True
                _stop_process(process)

            try:
                stream_name, line = messages.get(timeout=0.1)
            except queue.Empty:
                continue
            if line is None:
                open_streams.discard(stream_name)
                continue
            if stream_name == "stderr":
                if line.strip():
                    diagnostics.append(line.strip())
                continue
            if stream_name == "reader_error":
                diagnostics.append(line)
                reader_error = True
                continue
            if on_progress is not None and line.strip():
                on_progress(line.strip())

            parsed = _parse_result_line(line)
            if parsed is None:
                continue
            reported_path, status, detail = parsed
            if not reported_path.is_absolute():
                reported_path = target.parent / reported_path
            if not _is_within_target(target, reported_path):
                diagnostics.append(
                    "ClamAV informou um resultado fora do caminho selecionado; "
                    "a saída foi rejeitada."
                )
                unexpected_result_path = True
                continue
            result = FileScanResult(
                path=reported_path,
                status=status,
                signature_name=detail if status is ScanStatus.MATCH else None,
                error=detail if status is ScanStatus.ERROR else None,
            )
            _record_result(report, result, on_result)
    finally:
        if process.poll() is None:
            _stop_process(process)
        for reader in readers:
            reader.join()
        process.stdout.close()
        process.stderr.close()

    return_code = process.returncode
    if report.cancelled:
        report.engine_diagnostics.extend(diagnostics)
        return report

    if return_code not in (0, 1, 2):
        return_code = 2
        diagnostics.append(f"código de saída ClamAV inesperado: {process.returncode}")
    if reader_error or unexpected_result_path:
        return_code = 2

    report.engine_exit_code = return_code
    if return_code == 1 and not report.matches:
        diagnostics.append(
            "ClamAV indicou detecção, mas nenhuma linha de arquivo detectado "
            "pôde ser interpretada."
        )
        return_code = 2
        report.engine_exit_code = return_code

    if return_code == 0 and report.errors:
        diagnostics.append("ClamAV retornou 0, mas informou erro(s) por arquivo.")
        return_code = 2
        report.engine_exit_code = return_code

    report.engine_diagnostics.extend(diagnostics)
    if return_code == 2 and not report.errors:
        message = "; ".join(diagnostics) or (
            "ClamAV encerrou com erro (código 2); confira a instalação e a base local."
        )
        _record_result(
            report,
            FileScanResult(path=root, status=ScanStatus.ERROR, error=message),
            on_result,
        )

    if return_code == 0 and root.is_file() and not report.results:
        _record_result(
            report,
            FileScanResult(
                path=root,
                status=ScanStatus.ERROR,
                error="ClamAV não informou o resultado do arquivo.",
            ),
            on_result,
        )
        report.engine_exit_code = 2

    return report
