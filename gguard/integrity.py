"""Integridade dos dados do GGUARD (autodefesa básica).

A lista de arquivos confiáveis e os dados da quarentena decidem coisas
sensíveis: “não alertar sobre este arquivo” e “restaurar este arquivo para
aquele caminho”. Se alguém (ou algum programa) editasse esses arquivos, poderia,
por exemplo, mandar restaurar um vírus direto para a pasta Inicializar.

Por isso eles são assinados com HMAC-SHA256 usando uma chave aleatória por
usuário. No Windows a chave é protegida pela DPAPI (só a sua conta, neste PC,
consegue abri-la). Assinatura que não confere = o dado é ignorado ou a ação é
recusada, e o problema vai para a auditoria.

Limite honesto: isso pega edição manual, corrupção e ataques genéricos. Um
programa malicioso que rode como o seu usuário **e** seja feito sob medida
contra o GGUARD poderia usar a mesma chave; contra isso só ajuda um serviço
rodando como administrador/sistema.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
from pathlib import Path
from typing import Any

from .paths import data_dir

KEY_FILE = "chave-integridade.bin"
_DPAPI_MAGIC = b"GGDP1"
_RAW_MAGIC = b"GGRW1"
_LOCK = threading.Lock()
_CACHE: dict[str, bytes] = {}


class IntegrityError(Exception):
    """Assinatura ausente ou diferente: o dado pode ter sido adulterado."""


# ------------------------------------------------------------------ DPAPI
def _dpapi(data: bytes, protect: bool) -> bytes | None:
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buffer = ctypes.create_string_buffer(data, len(data))
    source = Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    target = Blob()
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    function = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = function(
        ctypes.byref(source), None, None, None, None, 0x01, ctypes.byref(target)
    )  # 0x01 = CRYPTPROTECT_UI_FORBIDDEN
    if not ok:
        return None
    try:
        return ctypes.string_at(target.pbData, target.cbData)
    finally:
        kernel32.LocalFree(target.pbData)


# ------------------------------------------------------------------ chave
def key_path(folder: Path | None = None) -> Path:
    return (folder or data_dir()) / KEY_FILE


def load_key(folder: Path | None = None, *, create: bool = True) -> bytes | None:
    """Chave do usuário; cria na primeira vez. ``None`` se não existe e não pode criar."""
    path = key_path(folder)
    cache_key = os.path.normcase(str(path))
    with _LOCK:
        if cache_key in _CACHE:
            return _CACHE[cache_key]
        try:
            stored = path.read_bytes()
        except FileNotFoundError:
            stored = b""
        except OSError:
            return None
        key: bytes | None = None
        if stored.startswith(_DPAPI_MAGIC):
            key = _dpapi(stored[len(_DPAPI_MAGIC):], protect=False)
        elif stored.startswith(_RAW_MAGIC):
            key = stored[len(_RAW_MAGIC):]
        if key is None or len(key) != 32:
            if stored or not create:
                return None  # existe mas não abre: não troca a chave por conta própria
            key = secrets.token_bytes(32)
            protected = _dpapi(key, protect=True)
            payload = _DPAPI_MAGIC + protected if protected else _RAW_MAGIC + key
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(payload)
                with contextlib.suppress(OSError):
                    os.chmod(path, 0o600)
            except OSError:
                return None
        _CACHE[cache_key] = key
        return key


def forget_cached_keys() -> None:
    with _LOCK:
        _CACHE.clear()


# ------------------------------------------------------------------ assinatura
def canonical(payload: Any) -> bytes:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


def sign(payload: Any, folder: Path | None = None) -> str | None:
    key = load_key(folder)
    if key is None:
        return None
    return hmac.new(key, canonical(payload), hashlib.sha256).hexdigest()


def verify(payload: Any, signature: str | None, folder: Path | None = None) -> bool:
    if not signature:
        return False
    key = load_key(folder, create=False)
    if key is None:
        return False
    expected = hmac.new(key, canonical(payload), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def key_exists(folder: Path | None = None) -> bool:
    return key_path(folder).exists()


# ------------------------------------------------------------------ migração
MIGRATION_MARKER = "integridade-ativa"


def migrated(folder: Path | None = None) -> bool:
    """Depois de migrar, dado sem assinatura passa a contar como adulterado."""
    return ((folder or data_dir()) / MIGRATION_MARKER).exists()


def mark_migrated(folder: Path | None = None) -> None:
    path = (folder or data_dir()) / MIGRATION_MARKER
    with contextlib.suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "Assinaturas de integridade ativas. Não apague: sem este arquivo o GGUARD\n"
            "volta a aceitar dados sem assinatura.\n",
            encoding="utf-8",
        )
