"""Aviso de versão nova do GGUARD (consulta o GitHub; nunca baixa nem instala sozinho).

Por segurança, o GGUARD só **avisa** e abre a página oficial do Release: um
antivírus que baixasse e rodasse instaladores sozinho seria um ótimo alvo para
quem quisesse entregar um programa falso.

* consulta ``api.github.com/repos/srfernandes777-pixel/gguard/releases/latest``
  no máximo 1 vez por dia (e quando você pede);
* não manda nada sobre você nem sobre os seus arquivos: é o mesmo pedido que um
  navegador faz ao abrir a página de versões;
* só aceita links do próprio repositório no github.com.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import IO

from . import __version__

REPOSITORY = "srfernandes777-pixel/gguard"
LATEST_API = f"https://api.github.com/repos/{REPOSITORY}/releases/latest"
RELEASES_PAGE = f"https://github.com/{REPOSITORY}/releases/latest"
CHECK_INTERVAL_SECONDS = 24 * 3600
TIMEOUT_SECONDS = 8  # curto: fechar o painel espera a consulta terminar
MAX_RESPONSE_BYTES = 512 * 1024

_VERSION = re.compile(r"^v?(\d+)\.(\d+)(?:\.(\d+))?$")


class UpdateError(Exception):
    """Não foi possível consultar (sem internet, GitHub fora, limite de consultas…)."""


@dataclass(frozen=True)
class UpdateInfo:
    version: str
    url: str
    current: str = __version__

    @property
    def is_newer(self) -> bool:
        return is_newer(self.version, self.current)


def parse_version(text: str) -> tuple[int, int, int] | None:
    match = _VERSION.match(text.strip())
    if match is None:
        return None
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch or 0)


def is_newer(candidate: str, current: str = __version__) -> bool:
    new, old = parse_version(candidate), parse_version(current)
    return new is not None and old is not None and new > old


def safe_release_url(url: object) -> str:
    """Só links do próprio repositório no github.com; senão, a página de versões."""
    if isinstance(url, str):
        parsed = urllib.parse.urlparse(url)
        if (
            parsed.scheme == "https"
            and parsed.hostname == "github.com"
            and parsed.path.lower().startswith(f"/{REPOSITORY.lower()}/releases/")
        ):
            return url
    return RELEASES_PAGE


Opener = Callable[[urllib.request.Request, float], IO[bytes]]


def _default_opener(request: urllib.request.Request, timeout: float) -> IO[bytes]:
    return urllib.request.urlopen(request, timeout=timeout)  # noqa: S310 (URL fixa https)


def fetch_latest(opener: Opener | None = None) -> UpdateInfo:
    request = urllib.request.Request(  # noqa: S310 (URL fixa https)
        LATEST_API,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"GGUARD/{__version__}",
        },
    )
    try:
        with (opener or _default_opener)(request, TIMEOUT_SECONDS) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as error:
        if error.code in (403, 429):
            raise UpdateError("o GitHub limitou as consultas por agora; tento mais tarde") from None
        if error.code == 404:
            raise UpdateError("nenhuma versão publicada encontrada") from None
        raise UpdateError(f"o GitHub respondeu HTTP {error.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        reason = getattr(error, "reason", error)
        raise UpdateError(f"sem conexão com o GitHub ({reason})") from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise UpdateError("resposta do GitHub grande demais; ignorada")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise UpdateError("resposta do GitHub em formato inesperado") from None
    if not isinstance(data, dict) or data.get("draft") or data.get("prerelease"):
        raise UpdateError("resposta do GitHub em formato inesperado")
    tag = data.get("tag_name")
    if not isinstance(tag, str) or parse_version(tag) is None:
        raise UpdateError("a versão publicada tem um número que não entendi")
    return UpdateInfo(version=tag.lstrip("v"), url=safe_release_url(data.get("html_url")))


def check_due(last_check: float | None, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    return last_check is None or now - last_check >= CHECK_INTERVAL_SECONDS or now < last_check
