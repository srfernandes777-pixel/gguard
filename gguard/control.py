"""Desligar o GGUARD inteiro de fora (usado pelo instalador: ``GGUARD.exe --parar``).

Ordem importa: o painel aberto **religa a guarda** se ela cair (proteção contra
"matarem" a guarda), então primeiro pedimos ao painel para sair desligando a
guarda; só depois, se ainda houver serviço vivo (painel fechado), mandamos o
comando "parar" direto para ele.

Nada disso muda a configuração "guarda ligada": depois de atualizar, o GGUARD
volta exatamente como estava.
"""

from __future__ import annotations

import time
from collections.abc import Callable

from .service import ServicePaths, _write_json_atomic, is_locked

PanelSender = Callable[[bytes], bool]

SHOW_MESSAGE = b"mostrar"
# Desliga a guarda SEM mudar a configuração "guarda ligada", para ela voltar
# sozinha depois da atualização.
QUIT_MESSAGE = b"sair-tudo"


def _default_panel_sender(message: bytes) -> bool:
    try:
        from PySide6.QtCore import QCoreApplication

        from .gui import PanelInstance
    except ImportError:
        return False
    if QCoreApplication.instance() is None:
        _app = QCoreApplication([])  # noqa: F841 - o socket local precisa de uma
    return PanelInstance.send_to_existing(message)


def _wait(predicate: Callable[[], bool], timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.2)
    return predicate()


def stop_everything(
    paths: ServicePaths | None = None,
    *,
    timeout: float = 15.0,
    send_to_panel: PanelSender | None = None,
) -> bool:
    """Fecha painel e serviço. ``True`` se os dois terminaram dentro do prazo."""
    paths = paths or ServicePaths.default()
    sender = send_to_panel or _default_panel_sender
    if is_locked(paths.panel_lock):
        sender(QUIT_MESSAGE)
        _wait(lambda: not is_locked(paths.panel_lock), timeout)
    if is_locked(paths.lock):
        try:
            _write_json_atomic(
                paths.command, {"id": f"parar-{time.time():.6f}", "acao": "parar"}
            )
        except OSError:
            return False
        _wait(lambda: not is_locked(paths.lock), timeout)
    return not is_locked(paths.panel_lock) and not is_locked(paths.lock)


def prepare_uninstall(
    paths: ServicePaths | None = None,
    *,
    timeout: float = 15.0,
    send_to_panel: PanelSender | None = None,
) -> bool:
    """Antes de desinstalar: fecha tudo e tira os arquivos-isca das pastas pessoais."""
    paths = paths or ServicePaths.default()
    stopped = stop_everything(paths, timeout=timeout, send_to_panel=send_to_panel)
    from .ransomware import CanaryManager

    CanaryManager(paths.canaries).remove_all()
    return stopped
