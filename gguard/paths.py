"""Pastas de dados do GGUARD no perfil do usuário."""

from __future__ import annotations

import os
from pathlib import Path


def data_dir() -> Path:
    """%LOCALAPPDATA%\\GGUARD no Windows; ~/.local/share/gguard nos demais."""
    override = os.environ.get("GGUARD_DATA_DIR")
    if override:
        return Path(override)
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "GGUARD"
    return Path.home() / ".local" / "share" / "gguard"
