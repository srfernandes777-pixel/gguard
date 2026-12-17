"""Configurações compartilhadas entre a janela e o serviço da guarda.

As duas partes leem o mesmo QSettings (no Windows, o registro do usuário em
HKCU\\Software\\GGUARD). Usa só QtCore, então funciona no serviço sem interface.
"""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QSettings

from .guard import default_watch_folders
from .schedule import ScheduleConfig

GUARD_FOLDERS_KEY = "guard/folders"
GUARD_ENABLED_KEY = "guard/enabled"
GUARD_REMOVABLE_KEY = "guard/removable"
GUARD_WHOLE_KEY = "guard/whole"
GUARD_LAST_SEQ_KEY = "guard/last_event_seq"
GUARD_RANSOMWARE_KEY = "guard/ransomware"
GUARD_CANARIES_KEY = "guard/canaries"
GUARD_PROCESSES_KEY = "guard/processes"
GUARD_SECURITY_WORDS_KEY = "guard/security_words"
GUARD_IGNORED_KEY = "guard/ignored"
UPDATES_ENABLED_KEY = "updates/enabled"
UPDATES_LAST_CHECK_KEY = "updates/last_check"
UPDATES_NOTIFIED_KEY = "updates/notified"
SCHEDULE_ENABLED_KEY = "schedule/enabled"
SCHEDULE_FREQUENCY_KEY = "schedule/frequency"
SCHEDULE_WEEKDAY_KEY = "schedule/weekday"
SCHEDULE_HOUR_KEY = "schedule/hour"
SCHEDULE_SCOPE_KEY = "schedule/scope"


def open_settings(path: str | None = None) -> QSettings:
    """QSettings padrão do GGUARD, ou um arquivo .ini (usado em testes)."""
    if path:
        return QSettings(path, QSettings.Format.IniFormat)
    return QSettings("GGUARD", "GGUARD")


def settings_file_argument(settings: QSettings) -> str | None:
    """Caminho a repassar ao serviço quando a janela usa um .ini próprio."""
    if settings.format() == QSettings.Format.IniFormat:
        return settings.fileName()
    return None


def _flag(settings: QSettings, key: str, default: bool) -> bool:
    value = settings.value(key, default)
    return value is True or str(value).lower() == "true"


def guard_folders(settings: QSettings) -> list[Path]:
    stored = settings.value(GUARD_FOLDERS_KEY, None)
    if stored is None:
        return default_watch_folders()
    if isinstance(stored, str):
        items: list[object] = [stored] if stored else []
    elif isinstance(stored, (list, tuple)):
        items = list(stored)
    else:
        items = []
    return [Path(str(folder)) for folder in items if str(folder).strip()]


def guard_ignored_folders(settings: QSettings) -> list[Path]:
    """Pastas que a guarda não analisa (ex.: presets e projetos do FL Studio)."""
    stored = settings.value(GUARD_IGNORED_KEY, None)
    if isinstance(stored, str):
        items: list[object] = [stored] if stored else []
    elif isinstance(stored, (list, tuple)):
        items = list(stored)
    else:
        items = []
    return [Path(str(folder)) for folder in items if str(folder).strip()]


def save_guard_ignored_folders(settings: QSettings, folders: list[Path]) -> None:
    settings.setValue(GUARD_IGNORED_KEY, [str(folder) for folder in folders])


def guard_watches_removable(settings: QSettings) -> bool:
    return _flag(settings, GUARD_REMOVABLE_KEY, True)


def guard_whole_computer(settings: QSettings) -> bool:
    return _flag(settings, GUARD_WHOLE_KEY, False)


def guard_enabled(settings: QSettings) -> bool:
    return _flag(settings, GUARD_ENABLED_KEY, False)


def guard_ransomware(settings: QSettings) -> bool:
    return _flag(settings, GUARD_RANSOMWARE_KEY, True)


def guard_security_words(settings: QSettings) -> bool:
    return _flag(settings, GUARD_SECURITY_WORDS_KEY, False)


def guard_processes(settings: QSettings) -> bool:
    return _flag(settings, GUARD_PROCESSES_KEY, True)


def guard_canaries(settings: QSettings) -> bool:
    return _flag(settings, GUARD_CANARIES_KEY, False)


def _int(settings: QSettings, key: str, default: int) -> int:
    try:
        return int(str(settings.value(key, default)))
    except (TypeError, ValueError):
        return default


def schedule_config(settings: QSettings) -> ScheduleConfig:
    return ScheduleConfig(
        enabled=_flag(settings, SCHEDULE_ENABLED_KEY, True),
        frequency=str(settings.value(SCHEDULE_FREQUENCY_KEY, "semanal") or "semanal"),
        weekday=_int(settings, SCHEDULE_WEEKDAY_KEY, 6),
        hour=_int(settings, SCHEDULE_HOUR_KEY, 12),
        scope=str(settings.value(SCHEDULE_SCOPE_KEY, "pastas") or "pastas"),
    ).normalized()


def save_schedule_config(settings: QSettings, config: ScheduleConfig) -> None:
    config = config.normalized()
    settings.setValue(SCHEDULE_ENABLED_KEY, config.enabled)
    settings.setValue(SCHEDULE_FREQUENCY_KEY, config.frequency)
    settings.setValue(SCHEDULE_WEEKDAY_KEY, config.weekday)
    settings.setValue(SCHEDULE_HOUR_KEY, config.hour)
    settings.setValue(SCHEDULE_SCOPE_KEY, config.scope)


def updates_enabled(settings: QSettings) -> bool:
    """Avisar quando houver versão nova (padrão: sim)."""
    return _flag(settings, UPDATES_ENABLED_KEY, True)


def updates_last_check(settings: QSettings) -> float | None:
    try:
        value = float(str(settings.value(UPDATES_LAST_CHECK_KEY, "")))
    except (TypeError, ValueError):
        return None
    return value
