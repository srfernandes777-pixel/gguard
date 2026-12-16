"""Inicialização automática do GGUARD junto com o Windows.

Usa somente a chave do usuário atual (HKCU\\...\\Run), que não exige
privilégios de administrador e pode ser desfeita pelo próprio GGUARD ou pelo
Gerenciador de Tarefas > Aplicativos de inicialização.
"""

from __future__ import annotations

import subprocess  # nosec B404 - usado apenas para montar a linha de comando
import sys
from pathlib import Path

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
VALUE_NAME = "GGUARD"
BACKGROUND_FLAG = "--background"


def is_supported() -> bool:
    return sys.platform == "win32"


def startup_command() -> str:
    """Linha de comando gravada no registro para abrir a guarda na bandeja."""
    if getattr(sys, "frozen", False):
        return subprocess.list2cmdline([sys.executable, BACKGROUND_FLAG])
    interpreter = Path(sys.executable)
    windowless = interpreter.with_name("pythonw.exe")
    if windowless.is_file():
        interpreter = windowless
    return subprocess.list2cmdline(
        [str(interpreter), "-m", "gguard", "gui", BACKGROUND_FLAG]
    )


def is_enabled() -> bool:
    if sys.platform != "win32":
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            value, _ = winreg.QueryValueEx(key, VALUE_NAME)
    except OSError:
        return False
    return bool(value)


def set_enabled(enabled: bool) -> None:
    """Liga ou desliga a inicialização com o Windows para este usuário."""
    if sys.platform != "win32":
        raise OSError("inicialização automática só está disponível no Windows")
    import winreg

    with winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE
    ) as key:
        if enabled:
            winreg.SetValueEx(key, VALUE_NAME, 0, winreg.REG_SZ, startup_command())
        else:
            try:
                winreg.DeleteValue(key, VALUE_NAME)
            except FileNotFoundError:
                pass
