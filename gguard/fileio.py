"""Abrir arquivos do usuário para análise sem atrapalhar outros programas.

No Windows, o ``open()`` do Python trava **renomear e apagar** o arquivo enquanto
ele está aberto. Para um antivírus isso é ruim: se a guarda estiver lendo um
download na hora em que o navegador renomeia ``.crdownload`` → ``.exe``, ou quando
um programa salva gravando num temporário e renomeando (FL Studio, editores,
Office), o outro programa recebe "arquivo em uso".

Aqui abrimos com ``FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE``, como
os antivírus fazem: os outros programas continuam podendo ler, gravar, renomear e
apagar enquanto o GGUARD lê. Nos outros sistemas, o ``open()`` normal já se
comporta assim.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import BinaryIO

_GENERIC_READ = 0x80000000
_SHARE_ALL = 0x1 | 0x2 | 0x4  # FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
_OPEN_EXISTING = 3
_FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000


def open_for_scan(path: Path | str) -> BinaryIO:
    """Abre só para leitura, deixando os outros programas renomear e apagar."""
    if sys.platform != "win32":
        return open(path, "rb")  # noqa: SIM115 - quem chama usa "with"
    return _open_shared_windows(str(path))


def _open_shared_windows(path: str) -> BinaryIO:  # pragma: no cover - só no Windows
    if sys.platform != "win32":
        raise OSError("só existe no Windows")
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel32.CreateFileW
    create_file.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    create_file.restype = wintypes.HANDLE
    handle = create_file(
        path, _GENERIC_READ, _SHARE_ALL, None, _OPEN_EXISTING, _FILE_FLAG_SEQUENTIAL_SCAN, None
    )
    if handle in (None, ctypes.c_void_p(-1).value):
        # Vira FileNotFoundError, PermissionError… como no open() normal.
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        kernel32.CloseHandle(handle)
        raise
    return os.fdopen(descriptor, "rb")
