import json
import math
import os
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from threading import Event

from PySide6.QtCore import (
    QObject,
    QPoint,
    QPointF,
    QSettings,
    QSize,
    Qt,
    QThread,
    QTimer,
    QUrl,
    Signal,
    Slot,
)
from PySide6.QtGui import (
    QAction,
    QCloseEvent,
    QColor,
    QDesktopServices,
    QFontMetrics,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPalette,
    QPen,
    QPixmap,
    QRadialGradient,
    QResizeEvent,
)
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QSystemTrayIcon,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from . import audit, autostart
from .clamav import (
    ClamAVError,
    ClamAVStatus,
    database_age_label,
    inspect_clamav,
    resolve_clamscan,
    scan_with_clamav,
)
from .cli import DEFAULT_SIGNATURES
from .control import QUIT_MESSAGE, SHOW_MESSAGE
from .demo import run_demo
from .drives import list_drives, scan_drive
from .feeds import (
    AUTH_PORTAL,
    FeedError,
    FeedUpdater,
    UpdateResult,
    delete_auth_key,
    load_all_signatures,
    load_auth_key,
    save_auth_key,
)
from .guard import (
    DriveEvent,
    GuardEvent,
    RealTimeGuard,
    default_protected_folders,
    default_watch_folders,
    guard_data_dir,
    read_detection_log,
)
from .hashcache import HashCache
from .heuristics import set_security_words
from .models import FileScanResult, ScanReport, ScanStatus
from .quarantine import (
    DEFAULT_TRUSTED,
    Quarantine,
    QuarantineEntry,
    QuarantineError,
    TrustedHashes,
    free_name,
)
from .ransomware import CanaryManager, terminate_process
from .reporting import ReportFormatError, load_report_json, save_report_json
from .scanner import _hash_file, scan_path
from .schedule import SCOPES, WEEKDAY_NAMES, ScheduleConfig
from .service import InstanceLock, ServiceClient, ServicePaths
from .settings import (
    GUARD_CANARIES_KEY,
    GUARD_LAST_SEQ_KEY,
    GUARD_PROCESSES_KEY,
    GUARD_RANSOMWARE_KEY,
    GUARD_SECURITY_WORDS_KEY,
    UPDATES_ENABLED_KEY,
    UPDATES_LAST_CHECK_KEY,
    UPDATES_NOTIFIED_KEY,
    guard_canaries,
    guard_ignored_folders,
    guard_processes,
    guard_ransomware,
    guard_security_words,
    save_guard_ignored_folders,
    save_schedule_config,
    schedule_config,
    settings_file_argument,
    updates_enabled,
    updates_last_check,
)
from .signatures import SignatureFormatError
from .theme import (
    NEON,
    NEON_SOFT,
    GradientTitle,
    NeonCard,
    ResultsList,
    _shield_path,
    glow,
    icon_label,
    make_icon,
    paint_neon_background,
)
from .updates import UpdateError, UpdateInfo, check_due, fetch_latest, safe_release_url

LOGO_PATH = Path(__file__).parent / "data" / "gguard-logo.png"
FONT_SCALE = 1.03
SMALL_FONT_SCALE = 1.03


def _create_themed_message_box(
    parent: QWidget,
    title: str,
    text: str,
    icon: QMessageBox.Icon,
    buttons: QMessageBox.StandardButton = QMessageBox.StandardButton.Ok,
    default_button: QMessageBox.StandardButton = QMessageBox.StandardButton.Ok,
) -> QMessageBox:
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setText(text)
    box.setIcon(icon)
    box.setStandardButtons(buttons)
    box.setDefaultButton(default_button)

    palette = box.palette()
    palette.setColor(QPalette.ColorRole.Window, QColor("#04120d"))
    palette.setColor(QPalette.ColorRole.WindowText, QColor("#eaf1f8"))
    palette.setColor(QPalette.ColorRole.Base, QColor("#03100b"))
    palette.setColor(QPalette.ColorRole.Text, QColor("#eaf1f8"))
    palette.setColor(QPalette.ColorRole.Button, QColor("#082219"))
    palette.setColor(QPalette.ColorRole.ButtonText, QColor("#eaf1f8"))
    palette.setColor(QPalette.ColorRole.Highlight, QColor("#2ff59a"))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor("#07151b"))
    box.setPalette(palette)
    box.setStyleSheet(
        """
        QMessageBox { background-color: #04120d; color: #eaf1f8; }
        QMessageBox QLabel { color: #eaf1f8; background: transparent; }
        QMessageBox QPushButton {
            color: #eaf1f8; background-color: #082219;
            border: 1px solid #1f9e66; border-radius: 6px;
            padding: 6px 16px; min-width: 64px;
        }
        QMessageBox QPushButton:hover {
            color: #07151b; background-color: #2ff59a; border-color: #2ff59a;
        }
        QMessageBox QPushButton:default {
            border: 1px solid #2ff59a;
        }
        """
    )
    yes_button = box.button(QMessageBox.StandardButton.Yes)
    no_button = box.button(QMessageBox.StandardButton.No)
    if yes_button is not None:
        yes_button.setText("Sim")
    if no_button is not None:
        no_button.setText("Não")
    return box


def _show_themed_message(
    parent: QWidget,
    title: str,
    text: str,
    icon: QMessageBox.Icon,
    buttons: QMessageBox.StandardButton = QMessageBox.StandardButton.Ok,
    default_button: QMessageBox.StandardButton = QMessageBox.StandardButton.Ok,
) -> QMessageBox.StandardButton:
    box = _create_themed_message_box(
        parent,
        title,
        text,
        icon,
        buttons,
        default_button,
    )
    return QMessageBox.StandardButton(box.exec())


def _scaled_font_px(base_size: int) -> str:
    return f"{base_size * FONT_SCALE:g}px"


def _small_font_px(base_size: int) -> str:
    return f"{base_size * FONT_SCALE * SMALL_FONT_SCALE:g}px"


class ElidedLabel(QLabel):
    def __init__(
        self,
        text: str = "",
        parent: QWidget | None = None,
        elide_mode: Qt.TextElideMode = Qt.TextElideMode.ElideRight,
    ) -> None:
        super().__init__(parent)
        self._full_text = ""
        self._elide_mode = elide_mode
        self.setWordWrap(False)
        self.setText(text)

    @property
    def full_text(self) -> str:
        return self._full_text

    def setText(self, text: str) -> None:
        self._full_text = text
        self.setToolTip(text)
        self.setAccessibleDescription(text)
        self._render_elided_text()

    def set_elide_mode(self, mode: Qt.TextElideMode) -> None:
        self._elide_mode = mode
        self._render_elided_text()

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        self._render_elided_text()

    def _render_elided_text(self) -> None:
        available_width = max(0, self.contentsRect().width())
        metrics = QFontMetrics(self.font())
        display_text = self._full_text
        if metrics.horizontalAdvance(display_text) > available_width:
            separator_index = max(
                self._full_text.rfind("\\"),
                self._full_text.rfind("/"),
            )
            if (
                self._elide_mode == Qt.TextElideMode.ElideMiddle
                and separator_index >= 0
                and separator_index < len(self._full_text) - 1
            ):
                directory = self._full_text[:separator_index]
                suffix = self._full_text[separator_index:]
                suffix_width = metrics.horizontalAdvance("…" + suffix)
                if suffix_width < available_width:
                    directory_text = metrics.elidedText(
                        directory,
                        Qt.TextElideMode.ElideLeft,
                        available_width - suffix_width,
                    )
                    display_text = f"{directory_text}…{suffix}"
                else:
                    display_text = metrics.elidedText(
                        self._full_text,
                        self._elide_mode,
                        available_width,
                    )
            else:
                display_text = metrics.elidedText(
                    self._full_text,
                    self._elide_mode,
                    available_width,
                )
        super().setText(display_text)


def _is_removable_root(path: Path) -> bool:
    """Raiz de pendrive/cartão (ex.: E:\\): aplica também as regras de pendrive.

    A raiz do disco do sistema (C:\\) não entra aqui: lá, scripts são normais.
    """
    if not (path.is_dir() and path.parent == path):
        return False
    try:
        return list_drives().get(path) == "removable"
    except OSError:
        return False


class ScanWorker(QObject):
    result_ready = Signal(object)
    progress_update = Signal(str)
    finished = Signal(object, object)

    def __init__(
        self,
        path: Path | None,
        cancel_event: Event,
        demonstration: bool = False,
        engine: str = "sha256",
        clamav_executable: str | None = None,
        hash_cache: HashCache | None = None,
    ) -> None:
        super().__init__()
        self.hash_cache = hash_cache
        self.path = path
        self.cancel_event = cancel_event
        self.demonstration = demonstration
        self.engine = engine
        self.clamav_executable = clamav_executable

    @Slot()
    def run(self) -> None:
        try:
            if self.demonstration:
                report = run_demo(self.result_ready.emit, self.cancel_event)
            else:
                if self.path is None:
                    raise ValueError("selecione um arquivo ou uma pasta")
                if self.engine == "clamav":
                    report = scan_with_clamav(
                        self.path,
                        self.result_ready.emit,
                        self.cancel_event,
                        executable=self.clamav_executable,
                        on_progress=self.progress_update.emit,
                    )
                elif self.engine == "sha256" and _is_removable_root(self.path):
                    report = scan_drive(
                        self.path,
                        load_all_signatures(DEFAULT_SIGNATURES),
                        self.result_ready.emit,
                        self.cancel_event,
                        hash_cache=self.hash_cache,
                    )
                elif self.engine == "sha256":
                    signatures = load_all_signatures(DEFAULT_SIGNATURES)
                    report = scan_path(
                        self.path,
                        signatures,
                        self.result_ready.emit,
                        self.cancel_event,
                        hash_cache=self.hash_cache,
                    )
                else:
                    raise ValueError(f"motor de análise não suportado: {self.engine}")
        except (OSError, ValueError, RuntimeError) as error:
            self.finished.emit(None, str(error))
        else:
            self.finished.emit(report, None)


def _retire_thread(thread: QThread | None) -> None:
    """Solta uma thread que avisou "terminei".

    O Qt emite ``finished`` um instante ANTES de a thread acabar de fato. Se a
    janela (dona da thread) fosse destruída nesse instante, o Qt derrubaria o
    programa ("QThread: Destroyed while thread is still running"). Esperar aqui
    leva milissegundos.
    """
    if thread is None:
        return
    thread.wait(5000)
    thread.deleteLater()


class UpdateCheckThread(QThread):
    """Consulta o GitHub fora da tela (nunca baixa nada)."""

    found = Signal(object)
    failed = Signal(str)

    def __init__(self, manual: bool, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.manual = manual

    def run(self) -> None:
        try:
            self.found.emit(fetch_latest())
        except UpdateError as error:
            self.failed.emit(str(error))
        except Exception as error:  # pragma: no cover - nunca derruba o painel
            self.failed.emit(f"erro inesperado: {error}")


class ClamAVStatusThread(QThread):
    status_ready = Signal(object)

    def __init__(
        self,
        executable: str | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.executable = executable

    def run(self) -> None:
        self.status_ready.emit(inspect_clamav(self.executable))


class SpiderWidget(QWidget):
    """Aranha-sentinela: a cor mostra o estado do GGUARD.

    cinza = parado • ciano = verificando • verde = tudo ok • laranja = suspeito
    • vermelho = ameaça conhecida • branco = atenção (você está mexendo em algo
    que pode ser perigoso).
    """

    COLORS = {
        "idle": QColor("#8d99a8"),
        "scanning": QColor("#53d7e8"),
        "done": QColor("#4fe39a"),
        "suspicious": QColor("#ff9a2e"),
        "threat": QColor("#ff3b4f"),
        "caution": QColor("#f5f8fc"),
    }
    ALIASES = {"ready": "idle", "cancelled": "idle", "alert": "threat"}
    DESCRIPTIONS = {
        "idle": "Parada (cinza): nenhuma verificação em andamento.",
        "scanning": "Verificando (ciano)…",
        "done": "Tudo certo (verde): a última verificação não encontrou alertas.",
        "suspicious": "Suspeito (laranja): há arquivo com sinais de alerta.",
        "threat": "Ameaça (vermelho): há arquivo que corresponde a uma assinatura.",
        "caution": "Atenção (branco): você está mexendo em algo que pode ser perigoso.",
    }
    # Pata direita (o lado esquerdo é espelhado): encaixe → joelho → canela → pé,
    # numa grade de 100×100. A aranha está pendurada de cabeça para baixo.
    LEGS = (
        ((54.5, 63.0), (66.0, 70.0), (71.0, 80.0), (73.0, 91.0)),
        ((56.5, 60.0), (71.0, 61.0), (80.0, 68.0), (89.0, 77.0)),
        ((56.5, 57.0), (71.0, 50.0), (82.0, 51.0), (92.0, 56.0)),
        ((54.5, 54.0), (66.0, 42.0), (75.0, 34.0), (80.0, 23.0)),
    )

    SIZE = (96, 104)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(*self.SIZE)
        self.setAccessibleName("Aranha decorativa do GGUARD")
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._state = "idle"
        self._caution = False
        self._guard_active = False
        self._phase = 0.0
        self._timer = QTimer(self)
        self._timer.setInterval(40)
        self._timer.timeout.connect(self._animate)
        self._refresh()

    # ----------------------------------------------------------------- estado
    @property
    def state(self) -> str:
        return self._state

    @property
    def visible_state(self) -> str:
        return "caution" if self._caution else self._state

    def set_state(self, state: str) -> None:
        state = self.ALIASES.get(state, state)
        self._state = state if state in self.COLORS else "idle"
        self._refresh()

    def set_caution(self, active: bool) -> None:
        """Branco enquanto o usuário mexe em algo potencialmente perigoso."""
        self._caution = active
        self._refresh()

    def set_guard_active(self, active: bool) -> None:
        """Com a guarda ligada, os olhos “respiram” devagar mesmo parada."""
        self._guard_active = active
        self._refresh()

    def _refresh(self) -> None:
        shown = self.visible_state
        description = self.DESCRIPTIONS[shown]
        if self._guard_active:
            description += " Guarda 24h ligada."
        self.setToolTip(description)
        self.setAccessibleDescription(
            f"Indicador visual de estado; não é um controle. {description}"
        )
        animated = shown in ("scanning", "threat", "caution") or self._guard_active
        if animated and not self._timer.isActive():
            self._timer.start()
        elif not animated:
            self._timer.stop()
            self._phase = 0.0
        self.update()

    @Slot()
    def _animate(self) -> None:
        self._phase += 0.12
        self.update()

    # ----------------------------------------------------------------- desenho
    def _pulse(self, shown: str) -> float:
        if shown == "scanning":
            return 0.5 + 0.5 * math.sin(self._phase * 1.6)
        if shown in ("threat", "caution"):
            return 0.5 + 0.5 * math.sin(self._phase * 2.4)
        if self._guard_active:
            return 0.5 + 0.5 * math.sin(self._phase * 0.6)
        return 0.0

    def paintEvent(self, event: object) -> None:
        del event
        shown = self.visible_state
        color = self.COLORS[shown]
        pulse = self._pulse(shown)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        def tinted(alpha: float) -> QColor:
            value = QColor(color)
            value.setAlphaF(max(0.0, min(1.0, alpha)))
            return value

        # Escudo: contorno com brilho na cor do estado
        width, height = float(self.width()), float(self.height())
        shield = _shield_path(6, 4, width - 12, height - 8)
        fill = QLinearGradient(0, 0, 0, height)
        fill.setColorAt(0.0, QColor(10, 40, 30, 235))
        fill.setColorAt(1.0, QColor(4, 18, 13, 245))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(fill)
        painter.drawPath(shield)
        for pen_width, alpha in ((9, 0.10 + 0.08 * pulse), (5, 0.20 + 0.10 * pulse), (2, 0.95)):
            painter.strokePath(shield, QPen(tinted(alpha), pen_width))
        inner = _shield_path(13, 11, width - 26, height - 22)
        painter.strokePath(inner, QPen(tinted(0.35), 1.0))

        # A aranha ocupa o miolo do escudo (grade de 100×100)
        painter.save()
        painter.setClipPath(inner)
        painter.translate(width * 0.16, height * 0.10)
        painter.scale(width * 0.68 / 100.0, height * 0.74 / 100.0)

        # Halo
        halo = QRadialGradient(QPointF(50, 54), 50)
        halo.setColorAt(0.0, tinted(0.30 + 0.25 * pulse))
        halo.setColorAt(0.55, tinted(0.08 + 0.08 * pulse))
        halo.setColorAt(1.0, tinted(0.0))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(halo)
        painter.drawEllipse(QPointF(50, 54), 50, 50)

        # Fio de seda
        painter.setPen(QPen(tinted(0.55), 0.9))
        painter.drawLine(QPointF(50, 0), QPointF(50, 22))

        # Patas: contorno escuro + cor do estado por cima
        walk = 1.6 * math.sin(self._phase * 2.2) if shown == "scanning" else 0.0
        leg_shadow = QPen(QColor(6, 10, 16, 220), 4.2)
        leg_shadow.setCapStyle(Qt.PenCapStyle.RoundCap)
        leg_shadow.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        leg_pen = QPen(tinted(0.95), 2.2)
        leg_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        leg_pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        legs: list[QPainterPath] = []
        for side in (-1, 1):
            for index, points in enumerate(self.LEGS):
                offset = walk * (1 if (index + (side > 0)) % 2 else -1)
                path = QPainterPath()
                for number, (x, y) in enumerate(points):
                    moved = QPointF(50 + side * (x - 50), y + (offset if number else 0))
                    if number == 0:
                        path.moveTo(moved)
                    else:
                        path.lineTo(moved)
                legs.append(path)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.setPen(leg_shadow)
        for path in legs:
            painter.drawPath(path)
        painter.setPen(leg_pen)
        for path in legs:
            painter.drawPath(path)

        # Abdômen (em cima, onde sai o fio)
        abdomen = QRadialGradient(QPointF(45, 30), 22)
        abdomen.setColorAt(0.0, QColor("#3b4859"))
        abdomen.setColorAt(0.6, QColor("#1c2532"))
        abdomen.setColorAt(1.0, QColor("#0d131b"))
        painter.setPen(QPen(tinted(0.85), 1.4))
        painter.setBrush(abdomen)
        painter.drawEllipse(QPointF(50, 37), 14.5, 16.5)

        # Marca nas costas: ampulheta na cor do estado
        mark = QPainterPath()
        mark.moveTo(50, 26)
        mark.lineTo(55, 32)
        mark.lineTo(50, 37)
        mark.lineTo(55, 43)
        mark.lineTo(50, 48)
        mark.lineTo(45, 43)
        mark.lineTo(50, 37)
        mark.lineTo(45, 32)
        mark.closeSubpath()
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(tinted(0.80 + 0.20 * pulse))
        painter.drawPath(mark)

        # Cabeça (cefalotórax)
        head = QRadialGradient(QPointF(47, 56), 11)
        head.setColorAt(0.0, QColor("#3a4757"))
        head.setColorAt(1.0, QColor("#111821"))
        painter.setPen(QPen(tinted(0.85), 1.3))
        painter.setBrush(head)
        painter.drawEllipse(QPointF(50, 60), 8.5, 9.0)

        # Palpos e quelíceras
        palp = QPen(tinted(0.9), 1.6)
        palp.setCapStyle(Qt.PenCapStyle.RoundCap)
        painter.setPen(palp)
        for side in (-1, 1):
            painter.drawLine(QPointF(50 + side * 3, 68), QPointF(50 + side * 5, 73))

        # Olhos: dois grandes e dois pequenos, brilhando na cor do estado
        eye_glow = tinted(0.35 + 0.45 * pulse)
        painter.setPen(Qt.PenStyle.NoPen)
        eyes = ((46.6, 63.0, 2.1), (53.4, 63.0, 2.1), (44.0, 59.5, 1.2), (56.0, 59.5, 1.2))
        for x, y, radius in eyes:
            painter.setBrush(eye_glow)
            painter.drawEllipse(QPointF(x, y), radius + 1.6, radius + 1.6)
            painter.setBrush(color)
            painter.drawEllipse(QPointF(x, y), radius, radius)
            painter.setBrush(QColor(255, 255, 255, 200))
            shine = radius * 0.35
            painter.drawEllipse(QPointF(x - shine, y - shine), shine, shine)
        painter.restore()


GUARD_FOLDERS_KEY = "guard/folders"
GUARD_ENABLED_KEY = "guard/enabled"
GUARD_REMOVABLE_KEY = "guard/removable"
GUARD_WHOLE_KEY = "guard/whole"
TRAY_MENU_STYLE = """
    QMenu {
        background: #061a13; color: #e9fff4; border: 1px solid #1f9e66;
        border-radius: 8px; padding: 6px;
    }
    QMenu::item { padding: 7px 22px 7px 14px; border-radius: 5px; color: #e9fff4; }
    QMenu::item:selected { background: #145a3d; color: #ffffff; }
    QMenu::item:disabled { color: #5d8a75; }
    QMenu::separator { height: 1px; background: #1f9e66; margin: 5px 8px; }
"""
GUARD_HISTORY_LIMIT = 300
DETECTION_LOG_PATH = guard_data_dir() / "deteccoes.jsonl"


class GuardBridge(QObject):
    """Leva eventos da thread da guarda para a thread da interface."""

    event_ready = Signal(object)
    drive_ready = Signal(object)


def _drive_label(root: Path) -> str:
    text = str(root)
    return text.rstrip("\\/") if len(text) <= 3 else (root.name or text)


def describe_guard_event(event: GuardEvent) -> str:
    when = event.timestamp.strftime("%d/%m %H:%M:%S")
    result = event.result
    where = {"pendrive": " (pendrive)", "inicial": " (ao ligar)"}.get(event.source, "")
    if event.is_detection:
        name = result.signature_name or "assinatura local"
        return f"{when}  ⚠ DETECÇÃO{where}  {result.path.name} — {name}"
    if event.is_suspicious:
        reason = result.findings[0].title if result.findings else "sinais de alerta"
        return f"{when}  ⚠ SUSPEITO{where}  {result.path.name} — {reason}"
    if event.is_error:
        return f"{when}  × ERRO  {result.path.name} — {result.error or 'falha de leitura'}"
    if event.note:
        return f"{when}  • {event.note.upper()}  {result.path.name}"
    return f"{when}  • analisado  {result.path.name}"


TRUST_ROLE = Qt.ItemDataRole.UserRole + 2


class IgnoredFoldersDialog(QDialog):
    """Lista das pastas que a guarda não analisa."""

    def __init__(self, parent: QWidget | None, folders: list[Path]) -> None:
        super().__init__(parent)
        self.setWindowTitle("Pastas ignoradas — GGUARD")
        self.setMinimumSize(520, 360)
        self.setStyleSheet(GuardDialog.STYLE)
        layout = QVBoxLayout(self)
        title = QLabel("PASTAS IGNORADAS")
        title.setObjectName("eyebrow")
        layout.addWidget(title)
        hint = QLabel(
            "Arquivos dentro destas pastas (e subpastas) não são analisados pela guarda, "
            "pela verificação ao ligar nem pela verificação agendada. Use só para pastas "
            "que você conhece, como presets, plugins e projetos do FL Studio. "
            "A proteção contra ransomware continua valendo nelas."
        )
        hint.setWordWrap(True)
        hint.setObjectName("muted")
        layout.addWidget(hint)
        self.folder_list = QListWidget()
        self.folder_list.setAccessibleName("Pastas ignoradas")
        for folder in folders:
            self.folder_list.addItem(str(folder))
        layout.addWidget(self.folder_list, 1)
        row = QHBoxLayout()
        self.add_button = QPushButton("Adicionar pasta…")
        self.add_button.clicked.connect(self._add)
        self.remove_button = QPushButton("Remover")
        self.remove_button.clicked.connect(self._remove)
        row.addWidget(self.add_button)
        row.addWidget(self.remove_button)
        row.addStretch()
        layout.addLayout(row)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel, self
        )
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("OK")
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("Cancelar")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def add_folder(self, folder: Path) -> bool:
        text = str(folder)
        existing = {self.folder_list.item(row).text() for row in range(self.folder_list.count())}
        if text in existing:
            return False
        self.folder_list.addItem(text)
        return True

    def _add(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Escolha uma pasta para ignorar")
        if folder:
            self.add_folder(Path(folder))

    def _remove(self) -> None:
        for item in self.folder_list.selectedItems():
            self.folder_list.takeItem(self.folder_list.row(item))

    def folders(self) -> list[Path]:
        return [Path(self.folder_list.item(row).text()) for row in range(self.folder_list.count())]


def _when(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    return moment.strftime("%d/%m %H:%M")


def describe_schedule_status(status: dict[str, object] | None) -> str:
    """Linha curta: última verificação, resultado e a próxima."""
    if not status:
        return "Última verificação: — (ligue a guarda para ver a agenda)"
    if status.get("rodando"):
        return f"⏳ Verificando agora… {status.get('progresso') or 0} arquivo(s) até aqui"
    parts = []
    last = _when(status.get("ultima"))
    summary = status.get("resumo")
    parts.append(
        f"Última: {last}" + (f" ({summary})" if summary else "") if last else "Última: nunca"
    )
    if status.get("ativa"):
        upcoming = _when(status.get("proxima"))
        if status.get("atrasada"):
            parts.append("próxima: atrasada, roda em instantes")
        elif upcoming:
            parts.append(f"próxima: {upcoming}")
    return " · ".join(parts)


class GuardDialog(QDialog):
    """Configura as pastas vigiadas, a inicialização e mostra o histórico."""

    STYLE = """
            QDialog { background: #04120d; color: #eaf1f8; }
            QLabel { color: #eaf1f8; }
            QLabel#eyebrow { color: #2ff59a; font-weight: 700; letter-spacing: 2px; }
            QLabel#muted { color: #a9cdbd; }
            QListWidget {
                background: #03100b; color: #d9fbe9;
                border: 1px solid #1f9e66; border-radius: 8px; padding: 4px;
            }
            QCheckBox { color: #eaf1f8; }
            QPushButton {
                color: #eaf1f8; background: #082219;
                border: 1px solid #1f9e66; border-radius: 6px;
                padding: 6px 12px; min-width: 64px;
            }
            QPushButton:hover { border-color: #2ff59a; }
            QPushButton:disabled { color: #4f7564; border-color: #174a35; }
    QScrollBar:vertical { background: transparent; width: 9px; margin: 3px 2px; }
            QScrollBar:horizontal { background: transparent; height: 9px; margin: 2px 3px; }
            QScrollBar::handle:vertical, QScrollBar::handle:horizontal {
                background: #1f9e66; border-radius: 3px; min-height: 24px; min-width: 24px;
            }
            QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
            QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
            QCheckBox::indicator {
                width: 15px; height: 15px; border: 1px solid #1f9e66; border-radius: 4px;
                background: #03100b;
            }
            QCheckBox::indicator:checked { background: #2ff59a; border-color: #2ff59a; }
            QComboBox { background: #061a13; color: #e9fff4; border: 1px solid #1f9e66;
                        border-radius: 6px; padding: 4px 8px; min-height: 22px; }
            QComboBox:hover { border-color: #2ff59a; }
            QComboBox:disabled { color: #4f7564; border-color: #174a35; }
            QComboBox QAbstractItemView { background: #061a13; color: #e9fff4;
                        selection-background-color: #145a3d; selection-color: #ffffff;
                        border: 1px solid #1f9e66; outline: 0; }
            QDialog { border: 1px solid #1f9e66; }
            """

    def __init__(
        self,
        parent: QWidget,
        folders: list[Path],
        history: list[GuardEvent],
        watch_removable: bool = True,
        on_isolate: Callable[[Path, str], object] | None = None,
        whole_computer: bool = False,
        on_open_quarantine: Callable[[], None] | None = None,
        ransomware: bool = True,
        canaries: bool = False,
        on_open_audit: Callable[[], None] | None = None,
        processes: bool = True,
        security_words: bool = False,
        on_open_signatures: Callable[[], None] | None = None,
        schedule: ScheduleConfig | None = None,
        schedule_status: dict[str, object] | None = None,
        on_scan_now: Callable[[], bool] | None = None,
        on_trust: Callable[[list[tuple[Path, str]]], bool] | None = None,
        ignored_folders: list[Path] | None = None,
        notify_updates: bool = True,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Guarda 24h — GGUARD")
        self._on_trust = on_trust
        self._ignored = list(ignored_folders or [])
        self.setMinimumSize(580, 760)
        self.setStyleSheet(self.STYLE)
        layout = QVBoxLayout(self)

        folders_title = QLabel("PASTAS VIGIADAS")
        folders_title.setObjectName("eyebrow")
        layout.addWidget(folders_title)
        folders_hint = QLabel(
            "Arquivos criados, baixados, alterados ou movidos para estas pastas "
            "(e subpastas) são analisados automaticamente."
        )
        folders_hint.setObjectName("muted")
        folders_hint.setWordWrap(True)
        layout.addWidget(folders_hint)
        self.folder_list = QListWidget()
        self.folder_list.setAccessibleName("Pastas vigiadas pela guarda")
        for folder in folders:
            self.folder_list.addItem(str(folder))
        self.folder_list.setMaximumHeight(130)
        self.folder_list.currentRowChanged.connect(self._update_buttons)
        layout.addWidget(self.folder_list)

        folder_buttons = QHBoxLayout()
        self.add_folder_button = QPushButton("Adicionar pasta…")
        self.add_folder_button.clicked.connect(self._add_folder)
        self.remove_folder_button = QPushButton("Remover")
        self.remove_folder_button.clicked.connect(self._remove_folder)
        self.default_folders_button = QPushButton("Restaurar padrão")
        self.default_folders_button.setToolTip("Downloads, Área de Trabalho e Documentos")
        self.default_folders_button.clicked.connect(self._restore_defaults)
        folder_buttons.addWidget(self.add_folder_button)
        folder_buttons.addWidget(self.remove_folder_button)
        folder_buttons.addStretch()
        folder_buttons.addWidget(self.default_folders_button)
        layout.addLayout(folder_buttons)
        ignored_row = QHBoxLayout()
        self.ignored_label = QLabel()
        self.ignored_label.setObjectName("muted")
        self.ignored_label.setWordWrap(True)
        self.ignored_button = QPushButton("Pastas ignoradas…")
        self.ignored_button.setToolTip(
            "Pastas que a guarda não analisa: projetos, presets e plugins que você conhece "
            "(ex.: FL Studio). A proteção contra ransomware continua valendo nelas."
        )
        self.ignored_button.clicked.connect(self._edit_ignored)
        ignored_row.addWidget(self.ignored_label, 1)
        ignored_row.addWidget(self.ignored_button)
        layout.addLayout(ignored_row)
        self._update_ignored_label()

        self.removable_checkbox = QCheckBox(
            "Pendrives e HDs externos: verificar tudo ao conectar e vigiar enquanto conectados"
        )
        self.removable_checkbox.setChecked(watch_removable)
        layout.addWidget(self.removable_checkbox)

        self.whole_checkbox = QCheckBox("Proteger o computador inteiro (todos os discos)")
        self.whole_checkbox.setToolTip(
            "Inclui AppData, Temp, a pasta Inicializar e outros lugares onde vírus "
            "costumam se esconder. A pasta do Windows e caches são ignorados para "
            "não deixar o PC lento."
        )
        self.whole_checkbox.setChecked(whole_computer)
        layout.addWidget(self.whole_checkbox)
        whole_hint = QLabel(
            "Fora das pastas acima, analisa só programas, scripts, atalhos e "
            "documentos — inclusive AppData, Temp e a pasta Inicializar. A pasta do "
            "Windows e os caches ficam de fora para não deixar o PC lento."
        )
        whole_hint.setObjectName("muted")
        whole_hint.setWordWrap(True)
        whole_hint.setContentsMargins(22, 0, 0, 0)
        layout.addWidget(whole_hint)

        self.ransomware_checkbox = QCheckBox(
            "Proteção contra ransomware (Documentos, Desktop, Imagens, Vídeos, Música…)"
        )
        self.ransomware_checkbox.setChecked(ransomware)
        self.ransomware_checkbox.setToolTip(
            "Alerta quando muitos arquivos ganham extensão nova, viram dados "
            "embaralhados ou aparece um bilhete de resgate."
        )
        layout.addWidget(self.ransomware_checkbox)
        self.canaries_checkbox = QCheckBox(
            "Arquivos-isca: cria arquivos escondidos “!gguard-isca” nessas pastas"
        )
        self.canaries_checkbox.setChecked(canaries)
        self.canaries_checkbox.setToolTip(
            "Nenhum programa legítimo mexe nesses arquivos; se algum mexer, é forte "
            "sinal de ransomware. Desligar a opção remove as iscas."
        )
        self.canaries_checkbox.setContentsMargins(22, 0, 0, 0)
        self.canaries_checkbox.setEnabled(ransomware)
        self.ransomware_checkbox.toggled.connect(self.canaries_checkbox.setEnabled)
        layout.addWidget(self.canaries_checkbox)

        self.processes_checkbox = QCheckBox(
            "Vigiar programas abertos (comandos escondidos, macros, programas suspeitos)"
        )
        self.processes_checkbox.setChecked(processes)
        self.processes_checkbox.setToolTip(
            "Alerta quando um programa suspeito é aberto, quando o PowerShell/mshta roda "
            "comando escondido ou da internet, ou quando um documento abre um prompt."
        )
        layout.addWidget(self.processes_checkbox)
        self.security_words_checkbox = QCheckBox(
            "Também suspeitar de nomes com vírus, malware, ransomware, spyware, phishing…"
        )
        self.security_words_checkbox.setChecked(security_words)
        self.security_words_checkbox.setToolTip(
            "Mais rigoroso, mas pode dar alarme falso em antivírus, relatórios e cursos "
            "de segurança. Vale para a guarda e para as verificações manuais."
        )
        layout.addWidget(self.security_words_checkbox)
        self._build_schedule(layout, schedule or ScheduleConfig(), schedule_status, on_scan_now)

        self.updates_checkbox = QCheckBox(
            "Avisar quando houver versão nova do GGUARD (consulta o GitHub 1 vez por dia)"
        )
        self.updates_checkbox.setChecked(notify_updates)
        self.updates_checkbox.setToolTip(
            "Só avisa e abre a página oficial de download: o GGUARD nunca baixa nem "
            "instala nada sozinho. Nenhuma informação sua é enviada."
        )
        layout.addWidget(self.updates_checkbox)

        self.autostart_checkbox = QCheckBox(
            "Iniciar com o Windows (abre direto na bandeja, já de guarda)"
        )
        if autostart.is_supported():
            self.autostart_checkbox.setChecked(autostart.is_enabled())
        else:
            self.autostart_checkbox.setEnabled(False)
            self.autostart_checkbox.setToolTip("Disponível somente no Windows.")
        layout.addWidget(self.autostart_checkbox)

        history_title = QLabel("ÚLTIMOS ALERTAS (passe o mouse para ver o motivo)")
        history_title.setObjectName("eyebrow")
        layout.addWidget(history_title)
        self.history_list = QListWidget()
        self.history_list.setAccessibleName("Detecções e erros recentes da guarda")
        self.history_list.setWordWrap(True)
        alerts = [event for event in history if event.is_alert or event.is_error]
        for event in reversed(alerts):
            item = QListWidgetItem(describe_guard_event(event))
            tooltip = str(event.result.path)
            for finding in event.result.findings:
                tooltip += f"\n• {finding.title}: {finding.detail}"
            if event.result.origin:
                tooltip += f"\nOrigem: {event.result.origin}"
            item.setToolTip(tooltip)
            if event.is_alert and _isolatable(event):
                item.setData(Qt.ItemDataRole.UserRole, str(event.result.path))
                item.setData(Qt.ItemDataRole.UserRole + 1, _reason_for(event.result))
                if event.result.sha256:
                    item.setData(TRUST_ROLE, (str(event.result.path), event.result.sha256))
            item.setForeground(
                QColor("#ff8293")
                if event.is_detection
                else QColor("#ffd166") if event.is_suspicious else QColor("#ffb568")
            )
            self.history_list.addItem(item)
        if not alerts:
            logged = read_detection_log(DETECTION_LOG_PATH, limit=50)
            for entry in reversed(logged):
                suspicious = entry.get("status") == "suspicious"
                findings = entry.get("findings")
                reason = (
                    str(findings[0])
                    if suspicious and isinstance(findings, list) and findings
                    else entry.get("signature_name") or "assinatura local"
                )
                item = QListWidgetItem(
                    f"{entry.get('timestamp', '?')}  "
                    f"{'⚠ SUSPEITO' if suspicious else '⚠ DETECÇÃO'}  "
                    f"{Path(str(entry.get('path', '?'))).name} — {reason}"
                )
                item.setToolTip(str(entry.get("path", "")))
                item.setData(Qt.ItemDataRole.UserRole, str(entry.get("path", "")))
                item.setData(
                    Qt.ItemDataRole.UserRole + 1,
                    f"{'Suspeito' if suspicious else 'Assinatura'}: {reason}",
                )
                item.setForeground(QColor("#ffd166" if suspicious else "#ff8293"))
                self.history_list.addItem(item)
        if self.history_list.count() == 0:
            self.history_list.addItem("Nenhuma detecção ou erro registrado até agora.")
        layout.addWidget(self.history_list, 1)
        self._on_isolate = on_isolate
        history_buttons = QHBoxLayout()
        self.isolate_alert_button = QPushButton("Isolar selecionado…")
        self.isolate_alert_button.clicked.connect(self._isolate_selected_alert)
        self.isolate_alert_button.setEnabled(False)
        self.trust_alert_button = QPushButton("Confiar…")
        self.trust_alert_button.setToolTip(
            "Alarme falso? Marca os arquivos selecionados como confiáveis: não alertam mais "
            "enquanto o conteúdo for o mesmo. Segure Ctrl ou Shift para escolher vários."
        )
        self.trust_alert_button.clicked.connect(self._trust_selected_alerts)
        self.trust_alert_button.setEnabled(False)
        self.history_list.setSelectionMode(QListWidget.SelectionMode.ExtendedSelection)
        self.history_list.currentRowChanged.connect(self._update_history_buttons)
        self.history_list.itemSelectionChanged.connect(self._update_history_buttons)
        open_quarantine = QPushButton("Abrir quarentena…")
        open_quarantine.setEnabled(on_open_quarantine is not None)
        if on_open_quarantine is not None:
            open_quarantine.clicked.connect(on_open_quarantine)
        open_audit = QPushButton("Auditoria…")
        open_audit.setEnabled(on_open_audit is not None)
        if on_open_audit is not None:
            open_audit.clicked.connect(on_open_audit)
        self.open_signatures_button = QPushButton("Assinaturas online…")
        self.open_signatures_button.setEnabled(on_open_signatures is not None)
        if on_open_signatures is not None:
            self.open_signatures_button.clicked.connect(on_open_signatures)
        # Duas fileiras: ações sobre o alerta selecionado e as outras janelas
        # (numa fileira só, os textos ficavam cortados).
        history_buttons.addWidget(self.isolate_alert_button)
        history_buttons.addWidget(self.trust_alert_button)
        history_buttons.addStretch()
        layout.addLayout(history_buttons)
        window_buttons = QHBoxLayout()
        window_buttons.addWidget(self.open_signatures_button)
        window_buttons.addWidget(open_audit)
        window_buttons.addWidget(open_quarantine)
        window_buttons.addStretch()
        layout.addLayout(window_buttons)
        log_hint = QLabel(f"Histórico de detecções: {DETECTION_LOG_PATH}")
        log_hint.setObjectName("muted")
        log_hint.setWordWrap(True)
        log_hint.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(log_hint)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel,
            self,
        )
        buttons.button(QDialogButtonBox.StandardButton.Save).setText("Salvar")
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("Cancelar")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self._update_buttons()

    # ------------------------------------------------------ verificação agendada
    def _build_schedule(
        self,
        layout: QVBoxLayout,
        config: ScheduleConfig,
        status: dict[str, object] | None,
        on_scan_now: Callable[[], bool] | None,
    ) -> None:
        self.schedule_checkbox = QCheckBox("Verificação completa automática")
        self.schedule_checkbox.setChecked(config.enabled)
        self.schedule_checkbox.setToolTip(
            "Analisa tudo de novo no horário marcado. Se o PC estiver desligado, roda "
            "quando a guarda ligar. Da 2ª vez em diante é rápida: só relê o que mudou."
        )
        layout.addWidget(self.schedule_checkbox)
        row = QHBoxLayout()
        row.setContentsMargins(26, 0, 0, 0)
        self.schedule_frequency = QComboBox()
        self.schedule_frequency.addItem("Toda semana", "semanal")
        self.schedule_frequency.addItem("Todo dia", "diaria")
        self.schedule_frequency.setCurrentIndex(0 if config.frequency == "semanal" else 1)
        self.schedule_frequency.setAccessibleName("Frequência da verificação")
        self.schedule_weekday = QComboBox()
        for index, name in enumerate(WEEKDAY_NAMES):
            self.schedule_weekday.addItem(name.capitalize(), index)
        self.schedule_weekday.setCurrentIndex(config.weekday)
        self.schedule_weekday.setAccessibleName("Dia da semana")
        self.schedule_hour = QComboBox()
        for hour in range(24):
            self.schedule_hour.addItem(f"às {hour:02d}h", hour)
        self.schedule_hour.setCurrentIndex(config.hour)
        self.schedule_hour.setAccessibleName("Hora")
        self.schedule_scope = QComboBox()
        self.schedule_scope.addItem("pastas vigiadas", "pastas")
        self.schedule_scope.addItem("computador inteiro", "computador")
        self.schedule_scope.setCurrentIndex(SCOPES.index(config.scope))
        self.schedule_scope.setAccessibleName("O que verificar")
        self.schedule_scope.setToolTip(
            "Pastas vigiadas: tudo dentro delas. Computador inteiro: também os tipos de "
            "risco (programas, scripts, compactados…) de todos os discos."
        )
        for widget in (
            self.schedule_frequency,
            self.schedule_weekday,
            self.schedule_hour,
            self.schedule_scope,
        ):
            row.addWidget(widget)
        row.addStretch()
        layout.addLayout(row)
        status_row = QHBoxLayout()
        status_row.setContentsMargins(26, 0, 0, 0)
        self.schedule_status_label = QLabel(describe_schedule_status(status))
        self.schedule_status_label.setObjectName("muted")
        self.schedule_status_label.setWordWrap(True)
        self.scan_now_button = QPushButton("Verificar agora")
        self._on_scan_now = on_scan_now
        self.scan_now_button.setEnabled(
            on_scan_now is not None and not bool((status or {}).get("rodando"))
        )
        self.scan_now_button.clicked.connect(self._scan_now)
        status_row.addWidget(self.schedule_status_label, 1)
        status_row.addWidget(self.scan_now_button)
        layout.addLayout(status_row)
        self.schedule_checkbox.toggled.connect(self._update_schedule_widgets)
        self.schedule_frequency.currentIndexChanged.connect(self._update_schedule_widgets)
        self._update_schedule_widgets()

    def _update_schedule_widgets(self, *_args: object) -> None:
        enabled = self.schedule_checkbox.isChecked()
        for widget in (self.schedule_frequency, self.schedule_hour, self.schedule_scope):
            widget.setEnabled(enabled)
        self.schedule_weekday.setEnabled(
            enabled and self.schedule_frequency.currentData() == "semanal"
        )

    def schedule_config(self) -> ScheduleConfig:
        return ScheduleConfig(
            enabled=self.schedule_checkbox.isChecked(),
            frequency=str(self.schedule_frequency.currentData()),
            weekday=int(self.schedule_weekday.currentData()),
            hour=int(self.schedule_hour.currentData()),
            scope=str(self.schedule_scope.currentData()),
        ).normalized()

    def _scan_now(self) -> None:
        if self._on_scan_now is None:
            return
        if self._on_scan_now():
            self.scan_now_button.setEnabled(False)
            self.schedule_status_label.setText(
                "Verificação completa iniciada em segundo plano. Pode fechar esta janela: "
                "o resultado aparece na bandeja."
            )
        else:
            self.schedule_status_label.setText(
                "Ligue a guarda primeiro (a verificação roda no serviço da guarda)."
            )

    def _selected_trustable(self) -> list[tuple[QListWidgetItem, Path, str]]:
        chosen = []
        for item in self.history_list.selectedItems():
            data = item.data(TRUST_ROLE)
            if isinstance(data, (list, tuple)) and len(data) == 2:
                chosen.append((item, Path(str(data[0])), str(data[1])))
        return chosen

    def _trust_selected_alerts(self) -> None:
        chosen = self._selected_trustable()
        if not chosen or self._on_trust is None:
            return
        if not self._on_trust([(path, digest) for _item, path, digest in chosen]):
            return
        for item, _path, _digest in chosen:
            item.setText("✓ CONFIÁVEL  " + item.text())
            item.setData(TRUST_ROLE, None)
            item.setData(Qt.ItemDataRole.UserRole, None)
            item.setForeground(QColor("#a9cdbd"))
        self._update_history_buttons()

    def _update_ignored_label(self) -> None:
        if not self._ignored:
            self.ignored_label.setText("Pastas ignoradas: nenhuma.")
            return
        names = ", ".join(folder.name or str(folder) for folder in self._ignored[:3])
        more = f" e mais {len(self._ignored) - 3}" if len(self._ignored) > 3 else ""
        self.ignored_label.setText(f"Pastas ignoradas: {names}{more}.")

    def _edit_ignored(self) -> None:
        dialog = IgnoredFoldersDialog(self, self._ignored)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self._ignored = dialog.folders()
            self._update_ignored_label()

    def ignored_folders(self) -> list[Path]:
        return list(self._ignored)

    def _update_history_buttons(self, *_args: object) -> None:
        self.trust_alert_button.setEnabled(
            self._on_trust is not None and bool(self._selected_trustable())
        )
        item = self.history_list.currentItem()
        path = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        self.isolate_alert_button.setEnabled(
            self._on_isolate is not None
            and isinstance(path, str)
            and bool(path)
            and Path(path).is_file()
        )

    def _isolate_selected_alert(self) -> None:
        item = self.history_list.currentItem()
        if item is None or self._on_isolate is None:
            return
        path = item.data(Qt.ItemDataRole.UserRole)
        reason = item.data(Qt.ItemDataRole.UserRole + 1) or "Alerta da guarda"
        if not isinstance(path, str) or not path:
            return
        if self._on_isolate(Path(path), str(reason)):
            item.setText("🔒 ISOLADO  " + item.text())
            item.setData(Qt.ItemDataRole.UserRole, None)
            item.setForeground(QColor("#a9cdbd"))
        self._update_history_buttons()

    def folders(self) -> list[Path]:
        return [
            Path(self.folder_list.item(row).text())
            for row in range(self.folder_list.count())
        ]

    def _update_buttons(self, *_args: object) -> None:
        self.remove_folder_button.setEnabled(self.folder_list.currentRow() >= 0)

    def _add_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Escolha uma pasta para vigiar")
        if not folder:
            return
        path = str(Path(folder))
        existing = {self.folder_list.item(row).text() for row in range(self.folder_list.count())}
        if path not in existing:
            self.folder_list.addItem(path)

    def _remove_folder(self) -> None:
        row = self.folder_list.currentRow()
        if row >= 0:
            self.folder_list.takeItem(row)
        self._update_buttons()

    def _restore_defaults(self) -> None:
        self.folder_list.clear()
        for folder in default_watch_folders():
            self.folder_list.addItem(str(folder))
        self._update_buttons()


def _reason_for(result: FileScanResult) -> str:
    if result.status is ScanStatus.MATCH:
        return f"Assinatura: {result.signature_name or 'lista local'}"
    if result.findings:
        return "Suspeito: " + "; ".join(finding.title for finding in result.findings)
    return "Isolado manualmente"


class QuarantineDialog(QDialog):
    """Lista o que está isolado; restaura ou exclui (sempre com confirmação)."""

    def __init__(
        self,
        parent: QWidget,
        quarantine: Quarantine,
        trusted: TrustedHashes,
    ) -> None:
        super().__init__(parent)
        self._quarantine = quarantine
        self._trusted = trusted
        self.setWindowTitle("Quarentena — GGUARD")
        self.setMinimumSize(560, 420)
        self.setStyleSheet(GuardDialog.STYLE)
        layout = QVBoxLayout(self)
        title = QLabel("ARQUIVOS ISOLADOS")
        title.setObjectName("eyebrow")
        layout.addWidget(title)
        hint = QLabel(
            "Arquivos aqui foram retirados do lugar e embaralhados: não podem ser "
            "executados nem abertos. Restaure só se tiver certeza de que são seguros."
        )
        hint.setObjectName("muted")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        self.entry_list = QListWidget()
        self.entry_list.setAccessibleName("Arquivos em quarentena")
        self.entry_list.setWordWrap(True)
        self.entry_list.currentRowChanged.connect(self._update_buttons)
        layout.addWidget(self.entry_list, 1)
        self.trust_checkbox = QCheckBox(
            "Ao restaurar, confiar neste arquivo (o GGUARD não alerta mais sobre ele)"
        )
        self.trust_checkbox.setChecked(True)
        layout.addWidget(self.trust_checkbox)
        buttons = QHBoxLayout()
        self.restore_button = QPushButton("Restaurar…")
        self.restore_button.clicked.connect(self._restore_selected)
        self.delete_button = QPushButton("Excluir definitivamente…")
        self.delete_button.clicked.connect(self._delete_selected)
        close_button = QPushButton("Fechar")
        close_button.clicked.connect(self.accept)
        buttons.addWidget(self.restore_button)
        buttons.addWidget(self.delete_button)
        buttons.addStretch()
        buttons.addWidget(close_button)
        layout.addLayout(buttons)
        location = QLabel(f"Pasta da quarentena: {quarantine.folder}")
        location.setObjectName("muted")
        location.setWordWrap(True)
        location.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(location)
        self.reload()

    def reload(self) -> None:
        self.entry_list.clear()
        for entry in self._quarantine.entries():
            when = entry.quarantined_at.replace("T", " ")
            item = QListWidgetItem(f"{when}  {entry.name}\n{entry.reason}")
            item.setToolTip(
                f"Origem: {entry.original_path}\nSHA-256: {entry.sha256}\n"
                f"Tamanho: {entry.size} bytes"
            )
            item.setData(Qt.ItemDataRole.UserRole, entry.identifier)
            self.entry_list.addItem(item)
        if self.entry_list.count() == 0:
            empty = QListWidgetItem("A quarentena está vazia.")
            empty.setFlags(Qt.ItemFlag.NoItemFlags)
            self.entry_list.addItem(empty)
        self._update_buttons()

    def _selected(self) -> QuarantineEntry | None:
        item = self.entry_list.currentItem()
        identifier = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        if not isinstance(identifier, str):
            return None
        try:
            return self._quarantine.get(identifier)
        except QuarantineError:
            return None

    def _update_buttons(self, *_args: object) -> None:
        item = self.entry_list.currentItem()
        enabled = item is not None and isinstance(item.data(Qt.ItemDataRole.UserRole), str)
        self.restore_button.setEnabled(enabled)
        self.delete_button.setEnabled(enabled)

    def _restore_selected(self) -> None:
        entry = self._selected()
        if entry is None:
            return
        original = Path(entry.original_path)
        target = free_name(original) if original.exists() else original
        answer = _show_themed_message(
            self,
            "Restaurar arquivo",
            f"Devolver “{entry.name}” para:\n{target}\n\nMotivo do isolamento: "
            f"{entry.reason}\n\nSó restaure se tiver certeza de que é seguro.",
            QMessageBox.Icon.Warning,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            if self.trust_checkbox.isChecked():
                self._trusted.add(entry.sha256)
            restored = self._quarantine.restore(entry.identifier, target)
        except (QuarantineError, OSError) as error:
            _show_themed_message(
                self, "Restaurar arquivo", f"Não foi possível restaurar:\n{error}",
                QMessageBox.Icon.Warning,
            )
            return
        _show_themed_message(
            self, "Restaurar arquivo", f"Arquivo restaurado em:\n{restored}",
            QMessageBox.Icon.Information,
        )
        self.reload()

    def _delete_selected(self) -> None:
        entry = self._selected()
        if entry is None:
            return
        answer = _show_themed_message(
            self,
            "Excluir definitivamente",
            f"Excluir “{entry.name}” para sempre?\n\nEsta ação não pode ser desfeita.",
            QMessageBox.Icon.Warning,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            self._quarantine.delete(entry.identifier)
        except (QuarantineError, OSError) as error:
            _show_themed_message(
                self, "Excluir definitivamente", f"Não foi possível excluir:\n{error}",
                QMessageBox.Icon.Warning,
            )
        self.reload()


# Regras em que o programa é uma ferramenta do próprio Windows usada para atacar:
# o arquivo dele NÃO deve ir para a quarentena; o problema é o comando/quem abriu.
_WINDOWS_TOOL_RULES = frozenset(
    {
        "powershell-escondido", "powershell-codificado", "mshta-remoto",
        "certutil-download", "regsvr32-remoto", "rundll32-suspeito",
        "script-de-fora-executado", "bitsadmin-download", "documento-abriu-comando",
    }
)


def _isolatable(event: GuardEvent) -> bool:
    """Alertas de ransomware (pasta) e de ferramentas do Windows não vão para a quarentena."""
    if event.is_ransomware:
        return False
    rules = {finding.rule for finding in event.result.findings}
    if "ransomware-sincronizacao" in rules:
        return False  # o alvo é uma pasta inteira (OneDrive), não um arquivo
    return not (event.source == "processo" and rules & _WINDOWS_TOOL_RULES)


def _process_advice(event: GuardEvent) -> str:
    rules = {finding.rule for finding in event.result.findings}
    if rules & _WINDOWS_TOOL_RULES:
        return (
            "Este programa é uma ferramenta do próprio Windows sendo usada para rodar "
            "um comando suspeito — não isole o arquivo dele. Se você não fez isso de "
            "propósito, encerre-o abaixo e desconfie do documento, script ou programa "
            "que o abriu (veja “Aberto por” e “Comando” acima)."
        )
    return (
        "Se você não abriu esse programa de propósito, encerre-o abaixo e depois "
        "isole o arquivo na quarentena. Se abriu e confia nele, pode fechar este aviso."
    )


class ThreatDialog(QDialog):
    """Alerta vermelho (ransomware ou programa suspeito) com opção de encerrar."""

    def __init__(self, parent: QWidget, event: GuardEvent) -> None:
        super().__init__(parent)
        ransomware = event.is_ransomware
        self.setWindowTitle(
            "POSSÍVEL RANSOMWARE — GGUARD" if ransomware else "PROGRAMA SUSPEITO — GGUARD"
        )
        self.setMinimumSize(560, 460)
        self.setStyleSheet(
            GuardDialog.STYLE
            + """
            QLabel#danger { color: #ff4d6d; font-size: 16px; font-weight: 800; }
            QDialog { border: 2px solid #ff4d6d; }
            QTextBrowser {
                background: #120508; color: #fff3f5; border: 1px solid #ff4d6d;
                border-radius: 8px; padding: 6px; font-size: 12px;
            }
            """
        )
        self._event = event
        layout = QVBoxLayout(self)
        title = QLabel(
            "⚠ Possível ransomware criptografando seus arquivos"
            if ransomware
            else "⚠ Programa suspeito em execução: "
            + (event.processes[0].name if event.processes else event.result.path.name)
        )
        title.setObjectName("danger")
        title.setWordWrap(True)
        layout.addWidget(title)
        details = QTextBrowser()
        if ransomware:
            finding = next((f for f in event.result.findings if f.rule == "ransomware"), None)
            details.setPlainText(finding.detail if finding else "")
        else:
            details.setPlainText(
                "\n\n".join(
                    f"• {finding.title}\n{finding.detail}"
                    for finding in event.result.findings
                )
            )
        details.setAccessibleName("Detalhes do alerta")
        layout.addWidget(details, 1)
        steps = QLabel(
            "Se não é você renomeando ou criptografando arquivos agora: desconecte o "
            "PC da internet e da rede, encerre o processo suspeito abaixo e não pague "
            "resgate. Arquivos já afetados podem ser recuperados de backups ou do "
            "OneDrive (Histórico de versões)."
            if ransomware
            else _process_advice(event)
        )
        steps.setWordWrap(True)
        layout.addWidget(steps)
        suspects_title = QLabel(
            "PROCESSOS QUE MAIS GRAVAVAM NO DISCO NESSE MOMENTO"
            if ransomware
            else "PROCESSO"
        )
        suspects_title.setObjectName("eyebrow")
        layout.addWidget(suspects_title)
        self.process_list = QListWidget()
        self.process_list.setAccessibleName("Processos suspeitos")
        self.process_list.setMaximumHeight(110)
        for suspect in event.processes:
            item = QListWidgetItem(suspect.describe())
            item.setData(Qt.ItemDataRole.UserRole, suspect.pid)
            item.setToolTip(suspect.exe or suspect.name)
            self.process_list.addItem(item)
        if not event.processes:
            empty = QListWidgetItem(
                "Nenhum processo identificado (a gravação pode já ter terminado)."
            )
            empty.setFlags(Qt.ItemFlag.NoItemFlags)
            self.process_list.addItem(empty)
        self.process_list.currentRowChanged.connect(self._update_buttons)
        layout.addWidget(self.process_list)
        buttons = QHBoxLayout()
        self.kill_button = QPushButton("Encerrar processo selecionado…")
        self.kill_button.setEnabled(False)
        self.kill_button.clicked.connect(self._kill_selected)
        close_button = QPushButton("Fechar")
        close_button.clicked.connect(self.accept)
        buttons.addWidget(self.kill_button)
        buttons.addStretch()
        buttons.addWidget(close_button)
        layout.addLayout(buttons)
        if event.processes:
            self.process_list.setCurrentRow(0)

    def _update_buttons(self, *_args: object) -> None:
        item = self.process_list.currentItem()
        self.kill_button.setEnabled(
            item is not None and isinstance(item.data(Qt.ItemDataRole.UserRole), int)
        )

    def _kill_selected(self) -> None:
        item = self.process_list.currentItem()
        pid = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        if not isinstance(pid, int):
            return
        answer = _show_themed_message(
            self,
            "Encerrar processo",
            f"Encerrar agora o processo:\n{item.text()}\n\n"
            "Trabalho não salvo nesse programa será perdido. Se ele for o "
            "ransomware, isso interrompe a criptografia.",
            QMessageBox.Icon.Warning,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        outcome = terminate_process(pid)
        audit.record(
            "encerrar-processo",
            target=item.text(),
            reason="alerta de ransomware"
            if self._event.is_ransomware
            else "programa suspeito em execução",
            source="painel",
            outcome="ok" if outcome.startswith("encerrado") else outcome,
            details={"pid": pid, "pasta": str(self._event.result.path)},
        )
        _show_themed_message(
            self, "Encerrar processo", f"Resultado: {outcome}", QMessageBox.Icon.Information
        )
        if outcome.startswith(("encerrado", "o processo já")):
            item.setText("✔ " + item.text() + " — " + outcome)
            item.setData(Qt.ItemDataRole.UserRole, None)
            self._update_buttons()


RansomwareDialog = ThreatDialog


# Regras cujo alvo é uma pasta inteira ou um programa do Windows: não isolar/confiar.
_AUDIT_NOT_A_FILE_RULES = frozenset({"ransomware", "ransomware-sincronizacao"})


@dataclass(frozen=True)
class AuditFileAlert:
    """O que dá para fazer com um alerta da auditoria."""

    path: Path
    sha256: str | None
    reason: str
    can_isolate: bool
    can_trust: bool


def audit_file_alert(entry: audit.AuditEntry) -> AuditFileAlert | None:
    """Alerta sobre um arquivo (não pasta, não ferramenta do Windows), ou ``None``."""
    if entry.action != "alerta" or not entry.target:
        return None
    motive = entry.raw.get("motivo") or {}
    rules = set(motive.get("regras") or []) if isinstance(motive, dict) else set()
    kind = motive.get("tipo") if isinstance(motive, dict) else None
    if rules & _AUDIT_NOT_A_FILE_RULES or kind == "ransomware":
        return None
    details = entry.raw.get("detalhes") or {}
    digest = details.get("sha256") if isinstance(details, dict) else None
    digest = digest if isinstance(digest, str) and len(digest) == 64 else None
    windows_tool = entry.source == "processo" and bool(rules & _WINDOWS_TOOL_RULES)
    description = motive.get("descricao") if isinstance(motive, dict) else None
    reason = f"Suspeito: {description}" if description else (entry.reason or "Alerta da auditoria")
    return AuditFileAlert(
        path=Path(entry.target),
        sha256=digest,
        reason=reason,
        can_isolate=not windows_tool,
        can_trust=digest is not None and not windows_tool,
    )


class AuditDialog(QDialog):
    """Mostra a auditoria: alertas e ações, com motivo, origem e resultado.

    Botão direito num alerta de arquivo: isolar, confiar, ignorar a pasta, abrir o
    local, copiar o caminho ou ver os detalhes.
    """

    def __init__(
        self,
        parent: QWidget | None,
        path: Path | None = None,
        *,
        on_isolate: Callable[[Path, str], object] | None = None,
        on_trust: Callable[[Path, str], bool] | None = None,
        on_ignore_folder: Callable[[Path], bool] | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Auditoria — GGUARD")
        self.setMinimumSize(640, 460)
        self.setStyleSheet(GuardDialog.STYLE + TRAY_MENU_STYLE)
        self._on_isolate = on_isolate
        self._on_trust = on_trust
        self._on_ignore_folder = on_ignore_folder
        layout = QVBoxLayout(self)
        title = QLabel("O QUE ACONTECEU, POR QUÊ E O QUE FOI FEITO")
        title.setObjectName("eyebrow")
        layout.addWidget(title)
        self.entry_list = QListWidget()
        self.entry_list.setAccessibleName("Registro de auditoria")
        self.entry_list.setWordWrap(True)
        self.entry_list.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.entry_list.customContextMenuRequested.connect(self._show_menu)
        self.entries = audit.read_entries(path=path)
        for entry in self.entries:
            item = QListWidgetItem(entry.line())
            item.setToolTip(json.dumps(entry.raw, ensure_ascii=False, indent=2))
            item.setData(Qt.ItemDataRole.UserRole, entry)
            if entry.action == "alerta":
                item.setForeground(QColor("#ffd166"))
            elif entry.outcome != "ok":
                item.setForeground(QColor("#ff8293"))
            self.entry_list.addItem(item)
        if not self.entries:
            self.entry_list.addItem("Nada registrado ainda.")
        layout.addWidget(self.entry_list, 1)
        hint = QLabel(
            f"Arquivo: {path or audit.audit_path()}\nPasse o mouse num item para ver todos os "
            "detalhes; clique com o botão direito num alerta para decidir o que fazer."
        )
        hint.setObjectName("muted")
        hint.setWordWrap(True)
        hint.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(hint)
        close_button = QPushButton("Fechar")
        close_button.clicked.connect(self.accept)
        row = QHBoxLayout()
        row.addStretch()
        row.addWidget(close_button)
        layout.addLayout(row)

    # ------------------------------------------------------------ menu
    def build_menu(self, item: QListWidgetItem) -> QMenu | None:
        entry = item.data(Qt.ItemDataRole.UserRole)
        if not isinstance(entry, audit.AuditEntry):
            return None
        menu = QMenu(self)
        menu.setStyleSheet(TRAY_MENU_STYLE)
        alert = audit_file_alert(entry)
        if alert is not None:
            exists = alert.path.is_file()
            isolate = menu.addAction("🔒  Isolar na quarentena…")
            isolate.setEnabled(alert.can_isolate and exists and self._on_isolate is not None)
            isolate.triggered.connect(lambda: self._isolate(item, alert))
            trust = menu.addAction("✓  Confiar neste arquivo…")
            trust.setEnabled(alert.can_trust and exists and self._on_trust is not None)
            trust.triggered.connect(lambda: self._trust(item, alert))
            ignore = menu.addAction("🚫  Ignorar esta pasta…")
            ignore.setEnabled(self._on_ignore_folder is not None)
            ignore.triggered.connect(lambda: self._ignore(item, alert.path.parent))
            if not exists:
                gone = menu.addAction("(o arquivo não está mais nesse lugar)")
                gone.setEnabled(False)
            menu.addSeparator()
        if entry.target:
            target = Path(entry.target)
            open_place = menu.addAction("📂  Abrir local do arquivo")
            open_place.setEnabled(target.exists() or target.parent.exists())
            open_place.triggered.connect(lambda: reveal_in_explorer(target))
            copy = menu.addAction("Copiar caminho")
            copy.triggered.connect(lambda: QApplication.clipboard().setText(str(target)))
        details = menu.addAction("Ver detalhes")
        details.triggered.connect(lambda: self._show_details(entry))
        return menu

    def _show_menu(self, position: QPoint) -> None:
        item = self.entry_list.itemAt(position)
        if item is None:
            return
        menu = self.build_menu(item)
        if menu is not None:
            menu.exec(self.entry_list.viewport().mapToGlobal(position))

    def _mark(self, item: QListWidgetItem, label: str) -> None:
        item.setText(f"{label}  {item.text()}")
        item.setForeground(QColor("#a9cdbd"))

    def _isolate(self, item: QListWidgetItem, alert: AuditFileAlert) -> None:
        if self._on_isolate is not None and self._on_isolate(alert.path, alert.reason):
            self._mark(item, "🔒 ISOLADO")

    def _trust(self, item: QListWidgetItem, alert: AuditFileAlert) -> None:
        if self._on_trust is not None and alert.sha256 and self._on_trust(alert.path, alert.sha256):
            self._mark(item, "✓ CONFIÁVEL")

    def _ignore(self, item: QListWidgetItem, folder: Path) -> None:
        if self._on_ignore_folder is not None and self._on_ignore_folder(folder):
            self._mark(item, "🚫 PASTA IGNORADA")

    def _show_details(self, entry: audit.AuditEntry) -> None:
        _show_themed_message(
            self,
            "Detalhes do registro",
            json.dumps(entry.raw, ensure_ascii=False, indent=2),
            QMessageBox.Icon.Information,
        )


def reveal_in_explorer(path: Path) -> None:
    """Abre o Explorer com o arquivo selecionado (ou a pasta, se o arquivo sumiu)."""
    if sys.platform == "win32" and path.exists():
        subprocess.Popen(["explorer", "/select,", str(path)])  # noqa: S603,S607  # nosec
        return
    folder = path if path.is_dir() else path.parent
    QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))


class FeedWorker(QThread):
    """Baixa ou importa a lista fora da tela (pode levar minutos na base completa)."""

    finished_ok = Signal(object)
    failed = Signal(str)
    progress = Signal(int)

    def __init__(
        self,
        updater: FeedUpdater,
        *,
        full: bool = False,
        import_path: Path | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.updater = updater
        self.full = full
        self.import_path = import_path
        self.cancel_event = Event()

    def run(self) -> None:
        try:
            if self.import_path is not None:
                result = self.updater.import_file(self.import_path)
            else:
                result = self.updater.update(
                    full=self.full, cancel=self.cancel_event, on_progress=self.progress.emit
                )
        except FeedError as error:
            self.failed.emit(str(error))
            return
        except Exception as error:  # pragma: no cover - rede de segurança
            self.failed.emit(f"erro inesperado: {error}")
            return
        self.finished_ok.emit(result)


class SignaturesDialog(QDialog):
    """Chave do abuse.ch, atualização da lista e importação manual."""

    def __init__(
        self,
        parent: QWidget,
        updater: FeedUpdater | None = None,
        folder: Path | None = None,
        audit_path: Path | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Assinaturas online — GGUARD")
        self.setMinimumSize(600, 400)
        self.setStyleSheet(
            GuardDialog.STYLE
            + """
            QLineEdit { background: #061a13; color: #e9fff4; border: 1px solid #1f9e66;
                        border-radius: 6px; padding: 6px; }
            """
        )
        self._folder = folder
        self._audit_path = audit_path
        self.updater = updater or FeedUpdater(folder=folder)
        self._worker: FeedWorker | None = None
        layout = QVBoxLayout(self)

        title = QLabel("ASSINATURAS ONLINE · MALWAREBAZAAR")
        title.setObjectName("eyebrow")
        layout.addWidget(title)
        self.intro_label = intro = QLabel(
            "Hashes reais de malware publicados pelo <b>MalwareBazaar</b> (abuse.ch). "
            "Um arquivo com o mesmo SHA-256 vira alerta <b>vermelho</b> — o GGUARD "
            "continua sem apagar nada sozinho.<br><br>"
            "O download pede uma chave grátis (Auth-Key): entre em "
            f'<a style="color:#2ff59a" href="{AUTH_PORTAL}">{AUTH_PORTAL}</a>, '
            "faça login (Google, GitHub…), gere a chave e cole aqui. Ela fica "
            "guardada protegida pelo Windows, só no seu usuário."
        )
        intro.setWordWrap(True)
        intro.setOpenExternalLinks(True)
        intro.setTextFormat(Qt.TextFormat.RichText)
        layout.addWidget(intro)

        key_row = QHBoxLayout()
        self.key_edit = QLineEdit()
        self.key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.key_edit.setAccessibleName("Chave do abuse.ch (Auth-Key)")
        self.save_key_button = QPushButton("Salvar chave")
        self.save_key_button.clicked.connect(self._save_key)
        self.delete_key_button = QPushButton("Apagar chave")
        self.delete_key_button.clicked.connect(self._delete_key)
        key_row.addWidget(self.key_edit, 1)
        key_row.addWidget(self.save_key_button)
        key_row.addWidget(self.delete_key_button)
        layout.addLayout(key_row)

        self.status_label = QLabel()
        self.status_label.setWordWrap(True)
        self.status_label.setAccessibleName("Situação das assinaturas online")
        layout.addWidget(self.status_label)

        actions = QHBoxLayout()
        self.update_button = QPushButton("Atualizar agora (últimas 48 h)")
        self.update_button.clicked.connect(lambda: self._start(full=False))
        self.full_button = QPushButton("Baixar base completa…")
        self.full_button.clicked.connect(self._ask_full)
        self.import_button = QPushButton("Importar arquivo…")
        self.import_button.clicked.connect(self._import)
        actions.addWidget(self.update_button)
        actions.addWidget(self.full_button)
        actions.addWidget(self.import_button)
        layout.addLayout(actions)

        self.progress_label = QLabel("")
        self.progress_label.setWordWrap(True)
        self.progress_label.setObjectName("muted")
        layout.addWidget(self.progress_label)

        hint = QLabel(
            "Com a chave salva, a guarda baixa a lista recente sozinha a cada 6 h. "
            "Se a rede bloquear (ex.: PC da empresa), baixe o arquivo pelo navegador "
            "no site do MalwareBazaar e use <b>Importar arquivo…</b> (CSV, TXT ou ZIP)."
        )
        hint.setWordWrap(True)
        hint.setObjectName("muted")
        hint.setTextFormat(Qt.TextFormat.RichText)
        layout.addWidget(hint)
        layout.addStretch()

        close_button = QPushButton("Fechar")
        close_button.clicked.connect(self.accept)
        row = QHBoxLayout()
        row.addStretch()
        row.addWidget(close_button)
        layout.addLayout(row)
        self.refresh()

    # ------------------------------------------------------------ estado
    def has_key(self) -> bool:
        return load_auth_key(self._folder) is not None

    def busy(self) -> bool:
        return self._worker is not None and self._worker.isRunning()

    def refresh(self) -> None:
        has_key = self.has_key()
        self.key_edit.setPlaceholderText(
            "Chave salva ✓ — cole outra para trocar" if has_key else "Cole aqui a sua Auth-Key"
        )
        self.status_label.setText(self.updater.database.status(self._folder).describe())
        busy = self.busy()
        self.update_button.setEnabled(has_key and not busy)
        self.full_button.setEnabled(has_key and not busy)
        self.import_button.setEnabled(not busy)
        self.delete_key_button.setEnabled(has_key and not busy)
        self.save_key_button.setEnabled(not busy)

    def _save_key(self) -> None:
        try:
            save_auth_key(self.key_edit.text(), self._folder)
        except FeedError as error:
            QMessageBox.warning(self, "Chave", str(error).capitalize())
            return
        self.key_edit.clear()
        self.progress_label.setText("Chave salva. Clique em “Atualizar agora” para testar.")
        self.refresh()

    def _delete_key(self) -> None:
        answer = QMessageBox.question(
            self,
            "Apagar chave",
            "Apagar a chave do abuse.ch? Os hashes já baixados continuam valendo; "
            "só param as atualizações automáticas.",
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        delete_auth_key(self._folder)
        self.progress_label.setText("Chave apagada.")
        self.refresh()

    def _ask_full(self) -> None:
        answer = QMessageBox.question(
            self,
            "Base completa",
            "A base completa tem centenas de milhares de hashes: o download é de "
            "dezenas de MB e pode levar alguns minutos (o banco local fica com "
            "100 MB ou mais). Continuar?",
        )
        if answer == QMessageBox.StandardButton.Yes:
            self._start(full=True)

    def _import(self) -> None:
        chosen, _ = QFileDialog.getOpenFileName(
            self,
            "Importar lista de hashes",
            str(Path.home() / "Downloads"),
            "Listas de hashes (*.csv *.txt *.zip);;Todos os arquivos (*)",
        )
        if chosen:
            self._start(import_path=Path(chosen))

    def _start(self, *, full: bool = False, import_path: Path | None = None) -> None:
        if self.busy():
            return
        worker = FeedWorker(self.updater, full=full, import_path=import_path, parent=self)
        worker.finished_ok.connect(self._on_done)
        worker.failed.connect(self._on_failed)
        worker.progress.connect(self._on_progress)
        worker.finished.connect(self.refresh)
        self._worker = worker
        if import_path is not None:
            self.progress_label.setText(f"Importando {import_path.name}…")
        else:
            self.progress_label.setText("Baixando do abuse.ch…")
        worker.start()
        self.refresh()

    def _on_progress(self, received: int) -> None:
        self.progress_label.setText(f"Baixando do abuse.ch… {received / 1_048_576:.1f} MB")

    def _on_done(self, result: UpdateResult) -> None:
        self.progress_label.setText("✓ " + result.describe())
        audit.record(
            "assinaturas",
            source="painel",
            reason=result.describe(),
            details={"recebidos": result.received, "total": result.total},
            path=self._audit_path,
        )

    def _on_failed(self, message: str) -> None:
        self.progress_label.setText(f"✗ {message[:1].upper()}{message[1:]}")
        audit.record(
            "assinaturas", source="painel", reason=message, outcome="falhou", path=self._audit_path
        )

    def wait_worker(self, timeout_ms: int = 30000) -> None:
        if self._worker is not None:
            self._worker.wait(timeout_ms)

    def done(self, result: int) -> None:  # noqa: D401 - fecha cancelando o download
        if self._worker is not None and self._worker.isRunning():
            self._worker.cancel_event.set()
            self._worker.wait(5000)
        super().done(result)


class GGuardWindow(QMainWindow):
    CLAMAV_SETTINGS_KEY = "clamav/executable"

    def __init__(
        self,
        settings: QSettings | None = None,
        *,
        enable_tray: bool = True,
        use_service: bool = False,
    ) -> None:
        super().__init__()
        self.setWindowTitle("GGUARD")
        self.setFixedSize(600, 700)
        self._settings = settings or QSettings("GGUARD", "GGUARD")
        configured_executable = str(
            self._settings.value(self.CLAMAV_SETTINGS_KEY, "") or ""
        ).strip()
        self._clamav_executable = configured_executable or None
        self._selected_path: Path | None = None
        self._thread: QThread | None = None
        self._worker: ScanWorker | None = None
        self._cancel_event: Event | None = None
        self._cancel_requested = False
        self._demo_mode = False
        self._active_engine = "sha256"
        self._clamav_status: ClamAVStatus | None = None
        self._clamav_status_thread: ClamAVStatusThread | None = None
        self._result_count = 0
        self._last_report: ScanReport | None = None
        self._guard: RealTimeGuard | ServiceClient | None = None
        # Produção: a guarda roda como serviço separado (sobrevive ao painel).
        # Testes e uso embutido: a guarda roda dentro deste processo.
        self._use_service = use_service
        self._service_timer = QTimer(self)
        self._service_timer.setInterval(1000)
        self._service_timer.timeout.connect(self._poll_service)
        self._alert_batch: list[GuardEvent] | None = None
        self._polling = False
        self._integrity_shown: list[str] = []
        self._guard_bridge = GuardBridge(self)
        self._guard_bridge.event_ready.connect(self._on_guard_event)
        self._guard_bridge.drive_ready.connect(self._on_drive_event)
        self._guard_history: list[GuardEvent] = []
        self._guard_last_text = "Desligada. Ligue para vigiar Downloads, Área de Trabalho…"
        self._quitting = False
        self._quarantine = Quarantine()
        # Verificações manuais deste processo seguem a mesma opção da guarda.
        set_security_words(guard_security_words(self._settings))
        self._hash_cache = HashCache() if use_service else None
        self._resolved_paths: set[Path] = set()
        self._trusted = DEFAULT_TRUSTED
        self._tray_hint_shown = False
        self.tray: QSystemTrayIcon | None = None
        self._build_ui()
        self._update_thread: UpdateCheckThread | None = None
        self.available_update: UpdateInfo | None = None
        self._update_message_at = float("-inf")
        if enable_tray and QSystemTrayIcon.isSystemTrayAvailable():
            self._build_tray()
            # Atualizações: 1,5 min depois de abrir e depois de hora em hora vê se
            # já passou 1 dia desde a última consulta.
            self._update_timer = QTimer(self)
            self._update_timer.setInterval(3600 * 1000)
            self._update_timer.timeout.connect(self.check_for_updates)
            self._update_timer.start()
            QTimer.singleShot(90 * 1000, self.check_for_updates)
        self._update_guard_ui()
        self._center_on_screen()

    def _build_ui(self) -> None:
        self.setObjectName("mainWindow")
        self.setStyleSheet(
            f"""
            QWidget {{ color: #d9fbe9; font-family: "Segoe UI", sans-serif; }}
            QFrame#glassCard {{
                background: rgba(6, 26, 20, 225);
                border: 1px solid #1f9e66;
                border-radius: 14px;
            }}
            QLabel#eyebrow {{
                color: #2ff59a;
                font-size: {_scaled_font_px(10)};
                font-weight: 800;
                letter-spacing: 2px;
            }}
            QLabel#title {{ color: #f3fff9; font-size: {_scaled_font_px(25)}; font-weight: 800; }}
            QLabel#subtitle {{ color: #c9f5e0; font-size: {_scaled_font_px(11)}; }}
            QLabel#muted {{ color: #a9cdbd; font-size: {_small_font_px(10)}; }}
            QLabel#statusLine {{
                color: #d9fbe9; font-size: {_scaled_font_px(10)}; font-style: italic;
            }}
            QLabel#pathLabel {{ color: #d9fbe9; font-size: {_scaled_font_px(10)}; }}
            QLabel#targetName {{
                color: #f3fff9; font-size: {_scaled_font_px(10)}; font-weight: 600;
                background: rgba(8, 36, 27, 200); border: 1px solid #1f9e66;
                border-radius: 9px; padding: 3px 10px;
            }}
            QLabel#targetBadgePending {{
                color: #d9fbe9; background: rgba(20, 70, 50, 200); border: 1px solid #2ff59a;
                border-radius: 9px; padding: 3px 9px;
                font-size: {_small_font_px(8)}; font-weight: 700;
            }}
            QLabel#targetBadgeSelected {{
                color: #06140f; background: #2ff59a; border: 1px solid #2ff59a;
                border-radius: 9px; padding: 3px 9px;
                font-size: {_small_font_px(8)}; font-weight: 800;
            }}
            QPushButton {{
                background: rgba(8, 34, 26, 235); border: 1px solid #1f9e66;
                border-radius: 10px; padding: 8px 10px; color: #e9fff4;
                font-size: {_small_font_px(10)}; font-weight: 600;
            }}
            QPushButton:hover {{ background: rgba(18, 70, 50, 240); border-color: #2ff59a; }}
            QPushButton:pressed {{ background: rgba(30, 110, 76, 240); }}
            QPushButton:disabled {{
                color: #4f7564; background: rgba(6, 24, 18, 200); border-color: #174a35;
            }}
            QPushButton#scanButton {{
                color: #04150e;
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #7dffc4, stop:0.5 #2ff59a, stop:1 #16c977);
                border: 1px solid #9effd2; border-radius: 12px;
                font-size: {_scaled_font_px(13)}; font-weight: 800; padding: 11px;
                letter-spacing: 1px;
            }}
            QPushButton#scanButton:hover {{
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #a6ffd8, stop:0.5 #55ffb0, stop:1 #22dd88);
            }}
            QPushButton#scanButton:disabled {{
                color: #0b3b28;
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #5fe6a9, stop:1 #17a866);
                border-color: #5fe6a9;
            }}
            QPushButton#cancelButton {{
                color: #fff; background: #b3263f; border: 1px solid #ff6b84;
                border-radius: 12px; font-size: {_scaled_font_px(12)}; font-weight: 800;
                padding: 11px;
            }}
            QPushButton#investigateButton, QPushButton#guardButton {{
                padding: 5px 10px;
                font-size: {_small_font_px(9)};
            }}
            QListWidget {{
                background: rgba(3, 16, 11, 235); border: 1px solid #1f9e66;
                border-radius: 12px; padding: 4px; color: #d9fbe9;
                font-size: {_scaled_font_px(9)};
            }}
            QListWidget::item {{ padding: 5px 7px; border-bottom: 1px solid #0f3a29; }}
            QListWidget::item:selected {{ background: rgba(47, 245, 154, 45); color: #ffffff; }}
            QComboBox {{
                background: rgba(3, 16, 11, 235); border: 1px solid #1f9e66;
                border-radius: 9px; padding: 6px 10px; color: #f3fff9;
                font-size: {_small_font_px(10)};
            }}
            QComboBox::drop-down {{ border: 0; width: 26px; }}
            QComboBox QAbstractItemView {{
                background: #051510; color: #e9fff4; border: 1px solid #1f9e66;
                selection-background-color: #145a3d;
            }}
            QLabel#guardOn {{
                color: #04150e; background: #2ff59a; border-radius: 8px;
                padding: 2px 9px; font-size: {_small_font_px(8)}; font-weight: 800;
            }}
            QLabel#guardOff {{
                color: #a9cdbd; background: rgba(20, 50, 38, 220); border: 1px solid #2d6b52;
                border-radius: 8px; padding: 2px 9px;
                font-size: {_small_font_px(8)}; font-weight: 800;
            }}
            QProgressBar {{
                background: rgba(20, 60, 44, 200); border: none; border-radius: 2px;
                max-height: 4px;
            }}
            QProgressBar::chunk {{ background: #2ff59a; border-radius: 2px; }}
            QScrollBar:vertical {{ background: transparent; width: 9px; margin: 3px 2px; }}
            QScrollBar:horizontal {{ background: transparent; height: 9px; margin: 2px 3px; }}
            QScrollBar::handle:vertical, QScrollBar::handle:horizontal {{
                background: #1f9e66; border-radius: 3px; min-height: 24px; min-width: 24px;
            }}
            QScrollBar::handle:hover {{ background: #2ff59a; }}
            QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
            QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
            QToolTip {{
                color: #e9fff4; background: #051510; border: 1px solid #2ff59a; padding: 5px;
            }}
            """
        )

        window = self

        class _Background(QWidget):
            def paintEvent(self, event: object) -> None:
                del event
                line = None
                label = getattr(window, "disclaimer_label", None)
                if label is not None and label.isVisible():
                    line = label.geometry().top() - 11.0
                paint_neon_background(self, line)

        central = _Background()
        layout = QVBoxLayout(central)
        layout.setContentsMargins(18, 8, 18, 6)
        layout.setSpacing(5)

        # ------------------------------------------------------- cabeçalho
        header_container = QWidget()
        header_container.setFixedHeight(108)
        header = QHBoxLayout()
        header.setContentsMargins(0, 0, 0, 0)
        header.setSpacing(10)
        header_container.setLayout(header)
        self.logo_label = QLabel()
        self.logo_label.setFixedSize(112, 112)
        self.logo_label.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.logo_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.logo_label.setAccessibleName("Logotipo da aranha guardiã GGUARD")
        logo = QPixmap(str(LOGO_PATH))
        if logo.isNull():
            self.logo_label.setText("GGUARD\n(arte indisponível)")
            self.logo_label.setToolTip(f"Arte da marca não encontrada em: {LOGO_PATH}")
        else:
            self.logo_label.setPixmap(
                logo.scaled(
                    self.logo_label.size(),
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation,
                )
            )
            self.setWindowIcon(QIcon(logo))
        glow(self.logo_label, "#ff3355", 26, 0.45)
        header.addWidget(self.logo_label)
        self.spider = SpiderWidget()
        heading = QVBoxLayout()
        heading.setSpacing(0)
        heading.setContentsMargins(0, 22, 0, 0)
        title = GradientTitle("GGUARD")
        title.setObjectName("title")
        subtitle = QLabel("Proteção local em tempo real")
        subtitle.setObjectName("subtitle")
        heading.addWidget(title)
        heading.addWidget(subtitle)
        heading.addStretch()
        header.addLayout(heading, 1)
        header.addWidget(self.spider, 0, Qt.AlignmentFlag.AlignVCenter)
        layout.addWidget(header_container)

        status_row = QHBoxLayout()
        status_row.setSpacing(6)
        status_row.addWidget(icon_label("folder", NEON, 16))
        self.status_label = ElidedLabel("Escolha um arquivo ou uma pasta para começar.")
        self.status_label.setObjectName("statusLine")
        self.status_label.setMinimumWidth(0)
        self.status_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        status_row.addWidget(self.status_label, 1)
        layout.addLayout(status_row)

        # ------------------------------------------------------- alvo
        self.target_card = NeonCard()
        glow(self.target_card, NEON, 16, 0.35)
        target_outer = QHBoxLayout(self.target_card)
        target_outer.setContentsMargins(12, 7, 12, 7)
        target_outer.setSpacing(10)
        target_outer.addWidget(icon_label("folder", NEON, 34), 0, Qt.AlignmentFlag.AlignTop)
        selection_layout = QVBoxLayout()
        selection_layout.setSpacing(4)
        selection_title = QLabel("ALVO DA ANÁLISE")
        selection_title.setObjectName("eyebrow")
        self.selection_badge = QLabel("AGUARDANDO")
        self.selection_badge.setObjectName("targetBadgePending")
        self.selection_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.selection_badge.setAccessibleName("Aguardando seleção de alvo")
        self.selection_badge.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.target_name_label = ElidedLabel(
            "Escolha um arquivo ou pasta",
            elide_mode=Qt.TextElideMode.ElideMiddle,
        )
        self.target_name_label.setObjectName("targetName")
        self.target_name_label.setAccessibleName("Nome do alvo selecionado")
        self.target_name_label.setMinimumWidth(0)
        self.target_name_label.setSizePolicy(
            QSizePolicy.Policy.Ignored,
            QSizePolicy.Policy.Preferred,
        )
        self.target_name_label.setAccessibleDescription(
            "Escolha um arquivo ou pasta para preparar a análise."
        )
        target_summary = QHBoxLayout()
        target_summary.setSpacing(8)
        target_summary.addWidget(self.selection_badge)
        target_summary.addWidget(self.target_name_label, 1)
        self.path_label = ElidedLabel(
            "O caminho completo aparecerá após a seleção.",
            elide_mode=Qt.TextElideMode.ElideMiddle,
        )
        self.path_label.setObjectName("pathLabel")
        self.path_label.setAccessibleName("Caminho completo do alvo selecionado")
        self.path_label.setMinimumWidth(0)
        self.path_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.path_label.setMinimumHeight(18)
        path_row = QHBoxLayout()
        path_row.setSpacing(6)
        path_row.addWidget(icon_label("radio_off", NEON_SOFT, 14))
        path_row.addWidget(self.path_label, 1)
        selection_layout.addWidget(selection_title)
        selection_layout.addLayout(target_summary)
        selection_layout.addLayout(path_row)
        target_outer.addLayout(selection_layout, 1)
        pick_column = QVBoxLayout()
        pick_column.setSpacing(5)
        self.file_button = QPushButton("Arquivo…")
        self.file_button.setObjectName("investigateButton")
        self.file_button.setIcon(make_icon("file"))
        self.file_button.setToolTip("Escolher um arquivo para verificar")
        self.folder_button = QPushButton("Pasta…")
        self.folder_button.setObjectName("investigateButton")
        self.folder_button.setIcon(make_icon("folder"))
        self.folder_button.setToolTip("Escolher uma pasta para verificar")
        for button in (self.file_button, self.folder_button):
            button.setFixedWidth(104)
        self.file_button.clicked.connect(self._choose_file)
        self.folder_button.clicked.connect(self._choose_folder)
        pick_column.addWidget(self.file_button)
        pick_column.addWidget(self.folder_button)
        target_outer.addLayout(pick_column)
        layout.addWidget(self.target_card)

        # ------------------------------------------------------- motor
        engine_card = NeonCard()
        engine_row = QHBoxLayout(engine_card)
        engine_row.setContentsMargins(10, 6, 8, 6)
        engine_row.setSpacing(8)
        engine_row.addWidget(icon_label("gear", NEON, 18))
        engine_title = QLabel("MOTOR")
        engine_title.setObjectName("eyebrow")
        self.engine_selector = QComboBox()
        self.engine_selector.addItem("Assinaturas SHA-256 locais", "sha256")
        self.engine_selector.addItem("ClamAV local (clamscan)", "clamav")
        self.engine_selector.currentIndexChanged.connect(self._refresh_engine_status)
        self.clamav_path_button = QPushButton("Definir…")
        self.clamav_path_button.setIcon(make_icon("gear"))
        self.clamav_path_button.setToolTip(
            "Seleciona e salva para este usuário o caminho do clamscan."
        )
        self.clamav_path_button.clicked.connect(self._choose_clamav_executable)
        self.clamav_auto_button = QPushButton("Automático")
        self.clamav_auto_button.setIcon(make_icon("bolt"))
        self.clamav_auto_button.setToolTip(
            "Remove o caminho salvo e procura ClamAV no PATH e em locais padrão."
        )
        self.clamav_auto_button.clicked.connect(self._use_automatic_clamav)
        engine_row.addWidget(engine_title)
        engine_row.addWidget(self.engine_selector, 1)
        engine_row.addWidget(self.clamav_path_button)
        engine_row.addWidget(self.clamav_auto_button)
        layout.addWidget(engine_card)
        self._update_clamav_path_buttons()
        engine_info = QHBoxLayout()
        engine_info.setSpacing(6)
        self._engine_info_icon = icon_label("info", NEON, 16)
        engine_info.addWidget(self._engine_info_icon, 0, Qt.AlignmentFlag.AlignTop)
        self.engine_status_label = QLabel()
        self.engine_status_label.setObjectName("muted")
        self.engine_status_label.setMinimumWidth(0)
        self.engine_status_label.setFixedHeight(48)  # folga para fontes um pouco maiores
        self.engine_status_label.setWordWrap(True)
        self.engine_status_label.setAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop
        )
        self.engine_status_label.setSizePolicy(
            QSizePolicy.Policy.Ignored,
            QSizePolicy.Policy.Fixed,
        )
        engine_info.addWidget(self.engine_status_label, 1)
        layout.addLayout(engine_info)
        self._refresh_engine_status()

        # ------------------------------------------------------- guarda
        guard_card = NeonCard()
        guard_row = QHBoxLayout(guard_card)
        guard_row.setContentsMargins(10, 6, 8, 6)
        guard_row.setSpacing(8)
        guard_row.addWidget(icon_label("shield_check", NEON, 18))
        guard_title = QLabel("GUARDA 24H")
        guard_title.setObjectName("eyebrow")
        self.guard_badge = QLabel("DESLIGADA")
        self.guard_badge.setObjectName("guardOff")
        self.guard_badge.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.guard_status_label = ElidedLabel("")
        self.guard_status_label.setObjectName("muted")
        self.guard_status_label.setMinimumWidth(0)
        self.guard_status_label.setSizePolicy(
            QSizePolicy.Policy.Ignored,
            QSizePolicy.Policy.Preferred,
        )
        self.guard_toggle_button = QPushButton("Ligar guarda")
        self.guard_toggle_button.setObjectName("guardButton")
        self.guard_toggle_button.setIcon(make_icon("shield_power"))
        self.guard_toggle_button.setToolTip(
            "Vigia as pastas escolhidas e analisa automaticamente cada arquivo novo."
        )
        self.guard_toggle_button.clicked.connect(self._toggle_guard)
        self.guard_config_button = QPushButton("Configurar…")
        self.guard_config_button.setObjectName("guardButton")
        self.guard_config_button.setIcon(make_icon("gear"))
        self.guard_config_button.setToolTip(
            "Pastas vigiadas, iniciar com o Windows e últimos alertas."
        )
        self.guard_config_button.clicked.connect(self._open_guard_dialog)
        guard_row.addWidget(guard_title)
        guard_row.addWidget(self.guard_badge)
        guard_row.addWidget(self.guard_status_label, 1)
        guard_row.addWidget(self.guard_toggle_button)
        guard_row.addWidget(self.guard_config_button)
        layout.addWidget(guard_card)

        # ------------------------------------------------------- ação

        action_row = QHBoxLayout()
        action_row.setSpacing(8)
        self.scan_button = QPushButton("INICIAR VERIFICAÇÃO")
        self.scan_button.setObjectName("scanButton")
        self.scan_button.setIcon(make_icon("shield_check", "#04150e", "#0b3b28"))
        self.scan_button.setIconSize(QSize(24, 24))
        self.scan_button.setEnabled(False)
        self.scan_button.clicked.connect(self._start_scan)
        glow(self.scan_button, NEON, 26, 0.7)
        self.cancel_button = QPushButton("CANCELAR VERIFICAÇÃO")
        self.cancel_button.setObjectName("cancelButton")
        self.cancel_button.setIcon(make_icon("x", "#ffffff"))
        self.cancel_button.clicked.connect(self._cancel_scan)
        self.cancel_button.hide()
        action_row.addWidget(self.scan_button)
        action_row.addWidget(self.cancel_button)
        layout.addLayout(action_row)

        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        self.progress.setFixedHeight(4)
        layout.addWidget(self.progress)

        # ------------------------------------------------------- resultados
        results_card = NeonCard()
        results_layout = QVBoxLayout(results_card)
        results_layout.setContentsMargins(8, 6, 8, 8)
        results_layout.setSpacing(6)
        report_summary_row = QHBoxLayout()
        report_summary_row.setSpacing(8)
        report_summary_row.addWidget(icon_label("search", NEON, 16))
        self.summary_label = ElidedLabel(
            "0 analisados   •   0 correspondências   •   0 erros"
        )
        self.summary_label.setObjectName("muted")
        report_summary_row.addWidget(self.summary_label, 1)
        self.open_report_button = QPushButton("Abrir…")
        self.open_report_button.setObjectName("investigateButton")
        self.open_report_button.setIcon(make_icon("report"))
        self.open_report_button.setToolTip(
            "Carrega um relatório GGUARD v1 e mostra somente erros e correspondências."
        )
        self.open_report_button.clicked.connect(self._open_report)
        report_summary_row.addWidget(self.open_report_button)
        self.save_report_button = QPushButton("Salvar JSON")
        self.save_report_button.setObjectName("investigateButton")
        self.save_report_button.setIcon(make_icon("save"))
        self.save_report_button.setEnabled(False)
        self.save_report_button.clicked.connect(self._save_report)
        report_summary_row.addWidget(self.save_report_button)
        self.demo_button = QPushButton()
        self.demo_button.setObjectName("investigateButton")
        self.demo_button.setIcon(make_icon("play"))
        self.demo_button.setFixedWidth(34)
        self.demo_button.setAccessibleName("Demonstração local")
        self.demo_button.setToolTip(
            "Demonstração local: mostra como fica um alerta, usando um arquivo "
            "de teste inofensivo."
        )
        self.demo_button.clicked.connect(self._start_demo)
        report_summary_row.addWidget(self.demo_button)
        results_layout.addLayout(report_summary_row)

        self.results = ResultsList()
        self.results.setWordWrap(True)
        self.results.setTextElideMode(Qt.TextElideMode.ElideNone)
        self.results.setMinimumHeight(84)
        self.results.currentItemChanged.connect(self._on_result_selection_changed)
        self.results.itemDoubleClicked.connect(self._investigate_selected_result)
        results_layout.addWidget(self.results, 1)
        layout.addWidget(results_card, 1)

        investigation_row = QHBoxLayout()
        investigation_row.setSpacing(6)
        investigation_row.addWidget(icon_label("info", NEON, 16))
        investigation_hint = QLabel("Selecione um alerta para detalhes.")
        investigation_hint.setObjectName("muted")
        investigation_hint.setMinimumWidth(0)
        investigation_hint.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        investigation_row.addWidget(investigation_hint, 1)
        self.quarantine_button = QPushButton("Quarentena…")
        self.quarantine_button.setObjectName("investigateButton")
        self.quarantine_button.setIcon(make_icon("biohazard"))
        self.quarantine_button.setFixedHeight(27)
        self.quarantine_button.setToolTip("Ver, restaurar ou excluir arquivos isolados.")
        self.quarantine_button.clicked.connect(self.open_quarantine_dialog)
        investigation_row.addWidget(self.quarantine_button)
        self.isolate_button = QPushButton("Isolar")
        self.isolate_button.setObjectName("investigateButton")
        self.isolate_button.setIcon(make_icon("cube"))
        self.isolate_button.setFixedHeight(27)
        self.isolate_button.setToolTip(
            "Move o arquivo suspeito para a quarentena (pede confirmação; dá para restaurar)."
        )
        self.isolate_button.setEnabled(False)
        self.isolate_button.clicked.connect(self._isolate_selected_result)
        investigation_row.addWidget(self.isolate_button)
        self.investigate_button = QPushButton("Investigar selecionado")
        self.investigate_button.setObjectName("investigateButton")
        self.investigate_button.setIcon(make_icon("search"))
        self.investigate_button.setFixedHeight(27)
        self.investigate_button.setToolTip(
            "Abra uma explicação segura para a detecção ou erro selecionado."
        )
        self.investigate_button.setEnabled(False)
        self.investigate_button.clicked.connect(self._investigate_selected_result)
        investigation_row.addWidget(self.investigate_button)
        layout.addLayout(investigation_row)

        layout.addSpacing(20)  # espaço da linha de batimento
        disclaimer_row = QHBoxLayout()
        disclaimer_row.setSpacing(6)
        disclaimer_row.addStretch()
        disclaimer_row.addWidget(icon_label("shield_check", NEON, 18))
        self.disclaimer_label = QLabel(
            "Não classificado/sem detecção não significa seguro. O GGUARD só isola "
            f"um arquivo quando você confirma; <b style='color:{NEON}'>"
            "nada é apagado sozinho.</b>"
        )
        self.disclaimer_label.setObjectName("muted")
        self.disclaimer_label.setTextFormat(Qt.TextFormat.RichText)
        self.disclaimer_label.setWordWrap(True)
        self.disclaimer_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        disclaimer_row.addWidget(self.disclaimer_label, 1)
        disclaimer_row.addStretch()
        layout.addLayout(disclaimer_row)

        self.setCentralWidget(central)

    def _center_on_screen(self) -> None:
        screen = QApplication.primaryScreen()
        if screen is None:
            return
        available = screen.availableGeometry()
        self.move(available.center() - self.rect().center())

    def _set_path(self, path: str, target_type: str = "arquivo") -> None:
        if not path:
            return
        if target_type not in {"arquivo", "pasta"}:
            raise ValueError(f"Tipo de alvo inválido: {target_type}")
        self._selected_path = Path(path)
        full_path = str(self._selected_path)
        target_name = self._selected_path.name or full_path
        type_label = "ARQUIVO" if target_type == "arquivo" else "PASTA"
        selected_word = "SELECIONADO" if target_type == "arquivo" else "SELECIONADA"
        selected_accessible = (
            "selecionado" if target_type == "arquivo" else "selecionada"
        )
        self.selection_badge.setObjectName("targetBadgeSelected")
        self.selection_badge.setText(f"✓ {type_label} {selected_word}")
        self.selection_badge.setAccessibleName(
            f"{target_type.capitalize()} {selected_accessible}"
        )
        self.selection_badge.style().unpolish(self.selection_badge)
        self.selection_badge.style().polish(self.selection_badge)
        self.target_name_label.setText(target_name)
        self.target_name_label.setToolTip(full_path)
        self.target_name_label.setAccessibleDescription(
            f"{target_type.capitalize()} selecionado: {target_name}. "
            f"Caminho completo: {full_path}"
        )
        self.path_label.setText(full_path)
        self.status_label.setText("Alvo selecionado. A análise começa somente quando solicitada.")
        self.scan_button.setEnabled(True)
        self.results.clear()
        self.summary_label.setText("Pronto para analisar")
        self.spider.set_state("ready")

    @Slot()
    def _choose_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Selecionar arquivo")
        self._set_path(path, "arquivo")

    @Slot()
    def _choose_folder(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Selecionar pasta")
        self._set_path(path, "pasta")

    @Slot()
    def _choose_clamav_executable(self) -> None:
        start_directory = (
            str(Path(self._clamav_executable).parent)
            if self._clamav_executable
            else str(Path.home())
        )
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Selecionar executável do ClamAV",
            start_directory,
            "ClamAV (clamscan.exe clamscan);;Executáveis (*.exe);;Todos os arquivos (*)",
        )
        if not path:
            return
        try:
            executable = str(resolve_clamscan(path))
        except ClamAVError as error:
            previous = self._clamav_executable or "descoberta automática"
            self._set_engine_status(
                "Não foi possível usar esse executável. A configuração anterior "
                "foi mantida.",
                f"{error} Configuração anterior mantida: {previous}.",
            )
            return

        self._clamav_executable = executable
        self._settings.setValue(self.CLAMAV_SETTINGS_KEY, executable)
        self._settings.sync()
        settings_saved = self._settings.status() == QSettings.Status.NoError
        self._clamav_status = None
        self._update_clamav_path_buttons()
        if not settings_saved:
            self._set_engine_status(
                "ClamAV selecionado nesta sessão; a configuração não foi salva.",
                "O caminho escolhido será usado apenas nesta sessão.",
            )
        self._refresh_engine_status()

    @Slot()
    def _use_automatic_clamav(self) -> None:
        self._settings.remove(self.CLAMAV_SETTINGS_KEY)
        self._settings.sync()
        settings_saved = self._settings.status() == QSettings.Status.NoError
        self._clamav_executable = None
        self._clamav_status = None
        self._update_clamav_path_buttons()
        if not settings_saved:
            self._set_engine_status(
                "Não foi possível limpar o caminho salvo.",
                "A descoberta automática será usada apenas nesta sessão.",
            )
        self._refresh_engine_status()

    def _update_clamav_path_buttons(self) -> None:
        configured_path = self._clamav_executable or "descoberta automática"
        self.clamav_path_button.setToolTip(
            "Selecione clamscan.exe da instalação local; o caminho será salvo "
            "para este usuário.\n"
            f"Configuração atual: {configured_path}"
        )

    @Slot()
    def _refresh_engine_status(self, *_args: object) -> None:
        clamav = self.engine_selector.currentData() == "clamav"
        # Interface limpa: botões e mensagens do ClamAV só aparecem com o ClamAV.
        for widget in (
            self.clamav_path_button,
            self.clamav_auto_button,
            self.engine_status_label,
            self._engine_info_icon,
        ):
            widget.setVisible(clamav)
        if not clamav:
            self._clamav_status = None
            self._set_engine_status(
                "SHA-256 local + regras de suspeita "
                "(extensão dupla, atalho disfarçado, script baixado…)."
            )
            self.engine_selector.setToolTip(self.engine_status_label.text())
            return
        self.engine_selector.setToolTip("")
        if self._clamav_status is not None:
            self._set_engine_status(
                self._clamav_status_summary(self._clamav_status),
                self._clamav_status_details(self._clamav_status),
            )
            return
        if self._clamav_status_thread is not None:
            self._set_engine_status("Consultando estado local do ClamAV…")
            return

        self._set_engine_status("Consultando estado local do ClamAV…")
        self._clamav_status_thread = ClamAVStatusThread(
            self._clamav_executable,
            self,
        )
        self._clamav_status_thread.status_ready.connect(self._on_clamav_status_ready)
        self._clamav_status_thread.finished.connect(
            self._on_clamav_status_thread_finished
        )
        self._clamav_status_thread.start()

    def _set_engine_status(self, text: str, details: str | None = None) -> None:
        self.engine_status_label.setText(text)
        accessible_text = details or text
        self.engine_status_label.setToolTip(accessible_text)
        self.engine_status_label.setAccessibleDescription(accessible_text)

    @staticmethod
    def _clamav_status_summary(status: ClamAVStatus) -> str:
        if status.executable is None:
            return (
                "ClamAV indisponível.\n"
                "Selecionar o motor não configura o executável.\n"
                "Clique em Definir… e escolha clamscan.exe."
            )

        engine = status.engine_version or "versão desconhecida"
        daily = status.daily_version or "versão desconhecida"
        return (
            f"ClamAV {engine} • base diária {daily}.\n"
            "Atualidade não confirmada; passe o mouse para ver metadados locais."
        )

    @staticmethod
    def _format_clamav_status(status: ClamAVStatus) -> str:
        if status.executable is None:
            message = (
                "ClamAV indisponível. Versão do mecanismo e definições: "
                "não foi possível determinar."
            )
            if status.diagnostics:
                message += f" {status.diagnostics[0]}"
            return f"{message} A seleção não muda automaticamente para SHA-256."

        engine = status.engine_version or "não foi possível determinar"
        lines = [f"ClamAV {engine}."]
        if status.daily_version is not None or status.daily_build_time is not None:
            daily_version = status.daily_version or "versão desconhecida"
            daily_date = status.daily_build_time or "data desconhecida"
            lines.append(
                f"Base diária carregada: {daily_version} ({daily_date})."
            )
        else:
            lines.append(
                "Base diária carregada: versão/data não foi possível determinar."
            )

        database_summary: list[str] = []
        databases = {database.name: database for database in status.databases}
        for name in ("main", "daily", "bytecode"):
            database = databases.get(name)
            if database is None or (
                database.version is None and database.build_time is None
            ):
                reason = (
                    database.error
                    if database is not None and database.error
                    else "metadados indisponíveis"
                )
                database_summary.append(
                    f"{name}: desconhecida ({reason}); "
                    f"idade {database_age_label(None)}"
                )
            else:
                database_summary.append(
                    f"{name} {database.version or 'versão desconhecida'} "
                    f"({database.build_time or 'data desconhecida'}; "
                    f"idade do metadado: {database_age_label(database.build_time)})"
                )
        lines.append("Bases locais: " + "; ".join(database_summary) + ".")
        lines.append(
            "Arquivos lidos ao lado do executável; atualidade não confirmada."
        )
        return " ".join(lines)

    @staticmethod
    def _clamav_status_details(status: ClamAVStatus) -> str:
        return (
            f"{GGuardWindow._format_clamav_status(status)}\n"
            "Executável: "
            f"{status.executable or 'não foi possível determinar'}\n"
            "Diretório local de bases: "
            f"{status.database_directory or 'não foi possível determinar'}\n"
            "O GGUARD não verifica nem atualiza a atualidade das definições."
        )

    @Slot(object)
    def _on_clamav_status_ready(self, status: ClamAVStatus) -> None:
        if (
            self._clamav_status_thread is not None
            and self._clamav_status_thread.executable != self._clamav_executable
        ):
            return
        self._clamav_status = status
        if self.engine_selector.currentData() == "clamav":
            self._set_engine_status(
                self._clamav_status_summary(status),
                self._clamav_status_details(status),
            )

    @Slot()
    def _on_clamav_status_thread_finished(self) -> None:
        _retire_thread(self._clamav_status_thread)
        self._clamav_status_thread = None
        if (
            self._clamav_status is None
            and self.engine_selector.currentData() == "clamav"
        ):
            self._refresh_engine_status()

    @Slot()
    def _start_scan(self) -> None:
        if self._selected_path is None:
            return
        self._launch_scan(
            self._selected_path,
            demonstration=False,
            engine=str(self.engine_selector.currentData()),
        )

    @Slot()
    def _start_demo(self) -> None:
        self._launch_scan(None, demonstration=True, engine="sha256")

    def _launch_scan(
        self,
        path: Path | None,
        demonstration: bool,
        engine: str = "sha256",
    ) -> None:
        self.results.clear()
        self._result_count = 0
        self._last_report = None
        self.save_report_button.setEnabled(False)
        self.summary_label.setToolTip("")
        self.summary_label.setAccessibleDescription("")
        self._cancel_requested = False
        self._demo_mode = demonstration
        self._active_engine = engine
        self._cancel_event = Event()
        self.summary_label.setText("Preparando análise…")
        if demonstration:
            status = "Executando demonstração benigna…"
        elif engine == "clamav":
            status = (
                "Analisando com ClamAV local; a atualidade das assinaturas "
                "não foi confirmada…"
            )
        else:
            status = "Analisando em modo somente leitura…"
        self.status_label.setText(status)
        self.progress.setRange(0, 0)
        self._set_controls_enabled(False)
        self.spider.set_state("scanning")

        self._thread = QThread(self)
        self._worker = ScanWorker(
            path,
            self._cancel_event,
            demonstration,
            engine,
            self._clamav_executable if engine == "clamav" else None,
            self._hash_cache,
        )
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.result_ready.connect(self._on_result)
        self._worker.progress_update.connect(self._on_engine_progress)
        self._worker.finished.connect(self._on_finished)
        self._worker.finished.connect(self._thread.quit)
        self._worker.finished.connect(self._worker.deleteLater)
        self._thread.finished.connect(self._on_thread_finished)
        self._thread.start()

    @Slot()
    def _cancel_scan(self) -> None:
        if self._cancel_event is None or self._cancel_requested:
            return
        self._cancel_requested = True
        self._cancel_event.set()
        self.cancel_button.setEnabled(False)
        self.status_label.setText("Cancelamento solicitado; finalizando a leitura atual…")

    @Slot(str)
    def _on_engine_progress(self, line: str) -> None:
        if self._active_engine != "clamav" or not line:
            return
        progress_text = f"ClamAV: {line}"
        self.status_label.set_elide_mode(Qt.TextElideMode.ElideMiddle)
        self.status_label.setText(progress_text)

    @Slot(object)
    def _on_result(self, result: FileScanResult) -> None:
        self._result_count += 1
        self.results.addItem(self._format_result(result))
        self.results.scrollToBottom()
        self.summary_label.setText(
            f"{self._result_count} arquivo(s) processado(s) • "
            f"{self._count_status(ScanStatus.MATCH)} correspondência(s) • "
            f"{self._count_status(ScanStatus.SUSPICIOUS)} suspeito(s) • "
            f"{self._count_status(ScanStatus.CLEAN)} sem detecção • "
            f"{self._count_status(ScanStatus.ERROR)} erro(s)"
        )

    def _count_status(self, status: ScanStatus) -> int:
        return sum(
            1
            for index in range(self.results.count())
            if self.results.item(index).data(Qt.ItemDataRole.UserRole) == status.value
        )

    @Slot(object, object)
    def _on_result_selection_changed(
        self,
        current: QListWidgetItem | None,
        _previous: QListWidgetItem | None,
    ) -> None:
        result = (
            current.data(Qt.ItemDataRole.UserRole + 1)
            if current is not None
            else None
        )
        self.investigate_button.setEnabled(
            isinstance(result, FileScanResult)
            and result.status in (ScanStatus.MATCH, ScanStatus.SUSPICIOUS, ScanStatus.ERROR)
        )
        risky = (
            isinstance(result, FileScanResult)
            and result.status in (ScanStatus.MATCH, ScanStatus.SUSPICIOUS)
            and current is not None
            and not current.data(Qt.ItemDataRole.UserRole + 2)
        )
        self.isolate_button.setEnabled(risky and self._thread is None)
        # Branco: o usuário está com um arquivo perigoso nas mãos.
        self.spider.set_caution(risky)

    @staticmethod
    def _investigation_details(result: FileScanResult, engine: str) -> str:
        engine_name = {
            "clamav": "ClamAV local (clamscan)",
            "sha256": "Assinaturas SHA-256 locais do GGUARD",
        }.get(engine, engine)
        lines = [
            f"Item: {result.path.name}",
            f"Caminho: {result.path}",
            f"Motor: {engine_name}",
        ]

        if result.status is ScanStatus.ERROR:
            technical_message = result.error or "Mensagem técnica não fornecida."
            lines.extend(
                (
                    "Resultado: erro durante a análise; este item não foi "
                    "classificado como limpo.",
                    f"Mensagem técnica original: {technical_message}",
                )
            )
            if engine == "clamav" and "can't get file status" in technical_message.casefold():
                lines.extend(
                    (
                        "",
                        "O que significa",
                        "O ClamAV não conseguiu obter ou ler o estado do item "
                        "durante a varredura.",
                        "",
                        "Causas possíveis (não confirmadas)",
                        "O item pode ter ficado sem permissão de leitura, ter sido "
                        "movido/renomeado ou alterado durante a análise, estar em "
                        "uso com bloqueio temporário, ou estar em um volume com "
                        "falha/acesso intermitente.",
                    )
                )
            else:
                lines.extend(
                    (
                        "",
                        "O que significa",
                        "O motor não conseguiu concluir a análise deste item. "
                        "A mensagem técnica acima é preservada; a causa não pode "
                        "ser confirmada somente por este resultado.",
                    )
                )
            lines.extend(
                (
                    "",
                    "Como verificar e tentar novamente",
                    "1. Confirme se o caminho ainda existe e se o nome não mudou.",
                    "2. Verifique se sua conta atual pode ler o item e a pasta.",
                    "3. Se ele estiver em uso, feche normalmente o aplicativo que "
                    "o utiliza e tente novamente.",
                    "4. Repita a análise. Se continuar, consulte o suporte de TI "
                    "ou a documentação do ClamAV com a mensagem técnica.",
                    "Não eleve privilégios indiscriminadamente, desative "
                    "proteções do sistema ou crie exclusões.",
                )
            )
            return "\n".join(lines)

        if result.status is ScanStatus.SUSPICIOUS:
            lines.append(
                "Resultado: SUSPEITO. Regras do GGUARD encontraram truques usados "
                "para enganar pessoas. Isso é um sinal de alerta, não a confirmação "
                "de que o arquivo é um vírus."
            )
            if result.origin:
                lines.append(f"Origem (baixado de): {result.origin}")
            lines.append("")
            for finding in result.findings:
                severity = "ALTA" if finding.severity == "alta" else "média"
                lines.append(f"• {finding.title} (gravidade {severity})")
                lines.append(f"  {finding.detail}")
            lines.extend(
                (
                    "",
                    "O que fazer:",
                    "• Não abra nem execute o arquivo.",
                    "• Se não sabe de onde ele veio, apague-o.",
                    "• Na dúvida, envie-o ao VirusTotal ou verifique com o "
                    "Microsoft Defender (botão direito > Verificar com o Microsoft Defender).",
                    "• Em pendrive com pasta trocada por atalho: não clique no atalho; "
                    "os arquivos originais continuam na pasta escondida.",
                )
            )
            return "\n".join(lines)

        if result.status is not ScanStatus.MATCH:
            return "\n".join(lines)

        record = result.signature
        is_demo = record is not None and record.identifier == "DEMONSTRACAO"
        signature_name = (
            record.name
            if record is not None
            else result.signature_name or "não informada"
        )
        lines.extend(
            (
                "Resultado: correspondência com uma assinatura local.",
                f"Nome da assinatura: {signature_name}",
            )
        )
        if record is not None:
            lines.append(f"Identificador: {record.identifier}")
            lines.append(f"Descrição do registro: {record.description}")

        if is_demo:
            lines.extend(
                (
                    "",
                    "Esta é a fixture benigna da demonstração do GGUARD. "
                    "Não representa malware nem uma detecção real.",
                )
            )
            return "\n".join(lines)

        lines.extend(
            (
                "",
                "Como interpretar",
                "Uma correspondência informa que o hash/nome retornado coincide "
                "com uma assinatura da base selecionada. Isso não é confirmação "
                "independente de que o arquivo seja malware; a qualidade depende "
                "da origem e atualização da base.",
                "",
                "Passos seguros",
                "1. Não abra nem execute o arquivo.",
                "2. Evite interagir com ele e mantenha-o sem uso enquanto verifica "
                "o alerta.",
                "3. Use a quarentena ou remoção somente por uma ferramenta de "
                "segurança confiável e conforme orientação do suporte de TI.",
                "4. Se houver dúvida ou o arquivo for importante, peça revisão "
                "ao suporte de TI antes de qualquer ação.",
                "Não desative o Microsoft Defender, não crie exclusões e não "
                "baixe cópias do arquivo para tentar validar o alerta.",
                "O GGUARD não altera, apaga nem coloca arquivos em quarentena.",
            )
        )
        return "\n".join(lines)

    @Slot()
    def _investigate_selected_result(self, *_args: object) -> None:
        item = self.results.currentItem()
        if item is None:
            return
        result = item.data(Qt.ItemDataRole.UserRole + 1)
        if not isinstance(result, FileScanResult):
            return
        if result.status not in (ScanStatus.MATCH, ScanStatus.SUSPICIOUS, ScanStatus.ERROR):
            return

        dialog = QDialog(self)
        dialog.setWindowTitle("Investigação do resultado")
        dialog.setMinimumSize(500, 420)
        dialog.resize(540, 480)
        dialog.setStyleSheet(
            """
            QDialog { background: #04120d; color: #eaf1f8; }
            QLabel { color: #eaf1f8; }
            QTextBrowser {
                background: #03100b; color: #eaf1f8;
                border: 1px solid #1f9e66; border-radius: 8px; padding: 8px;
            }
            QDialogButtonBox QPushButton {
                color: #eaf1f8; background: #082219;
                border: 1px solid #1f9e66; border-radius: 6px;
                padding: 6px 16px; min-width: 64px;
            }
            """
        )
        dialog_layout = QVBoxLayout(dialog)
        details = QTextBrowser(dialog)
        details.setObjectName("investigationDetails")
        details.setAccessibleName("Detalhes da investigação do resultado")
        details.setPlainText(self._investigation_details(result, self._active_engine))
        details.setOpenExternalLinks(False)
        details.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        dialog_layout.addWidget(details)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close, dialog)
        buttons.button(QDialogButtonBox.StandardButton.Close).setText("Fechar")
        buttons.rejected.connect(dialog.reject)
        buttons.accepted.connect(dialog.accept)
        dialog_layout.addWidget(buttons)
        dialog.exec()

    @staticmethod
    def _format_result(result: FileScanResult) -> QListWidgetItem:
        if result.status is ScanStatus.MATCH:
            record = result.signature
            is_demo = record is not None and record.identifier == "DEMONSTRACAO"
            prefix = "✓ DEMONSTRAÇÃO" if is_demo else "⚠ CORRESPONDÊNCIA"
            if record is None:
                detail = result.signature_name or "Registro de assinatura indisponível"
                tooltip_detail = detail
            else:
                detail = f"{record.name} [{record.identifier}]"
                tooltip_detail = (
                    f"{record.description}\nFonte: {record.source}\n"
                    f"Revisão: {record.reviewed_at or 'não informada'} / "
                    f"{record.revision if record.revision is not None else 'legado'}"
                )
                if record.source_url:
                    tooltip_detail += f"\nFonte verificável: {record.source_url}"
                if record.legacy:
                    tooltip_detail += (
                        "\nRegistro legado: proveniência não informada no formato original."
                    )
                if is_demo:
                    tooltip_detail += "\nFixture benigna; não representa detecção de malware."
            color = QColor("#65e6b5") if is_demo else QColor("#ff8293")
        elif result.status is ScanStatus.CLEAN:
            prefix = "✓ SEM DETECÇÃO CLAMAV"
            detail = "ClamAV não relatou detecção"
            tooltip_detail = (
                "Resultado da base local do ClamAV. Isso não prova que o arquivo "
                "esteja seguro."
            )
            color = QColor("#65e6b5")
        elif result.status is ScanStatus.SUSPICIOUS:
            prefix = "⚠ SUSPEITO"
            detail = (
                result.findings[0].title if result.findings else "Sinais de alerta"
            )
            if len(result.findings) > 1:
                detail += f" (+{len(result.findings) - 1})"
            tooltip_detail = "\n".join(
                f"• {finding.title}: {finding.detail}" for finding in result.findings
            )
            if result.origin:
                tooltip_detail += f"\nOrigem: {result.origin}"
            color = QColor("#ffd166")
        elif result.status is ScanStatus.UNCLASSIFIED:
            prefix = "• NÃO CLASSIFICADO"
            detail = "Sem correspondência na lista local"
            tooltip_detail = detail
            color = QColor("#b1bdcb")
        else:
            prefix = "× ERRO"
            detail = result.error or "Erro de leitura"
            tooltip_detail = detail
            color = QColor("#ffb568")
        item = QListWidgetItem(f"{prefix}  {result.path.name} — {detail}")
        item.setToolTip(f"{result.path}\n{tooltip_detail}")
        item.setForeground(color)
        item.setData(Qt.ItemDataRole.UserRole, result.status.value)
        item.setData(Qt.ItemDataRole.UserRole + 1, result)
        return item

    @Slot(object, object)
    def _on_finished(self, report: ScanReport | None, error: str | None) -> None:
        self.status_label.set_elide_mode(Qt.TextElideMode.ElideRight)
        self.progress.setRange(0, 1)
        self.progress.setValue(1)
        self._set_controls_enabled(True)
        if error is not None:
            self.status_label.setText(f"Não foi possível concluir: {error}")
            self.summary_label.setText(f"{self._result_count} item(ns) processado(s) • erro")
            self.spider.set_state("suspicious")
            return

        if report is None:
            self.status_label.setText("Não foi possível concluir: relatório não disponível.")
            self.summary_label.setText(f"{self._result_count} item(ns) processado(s)")
            self.spider.set_state("suspicious")
            return
        self._last_report = report
        self.save_report_button.setEnabled(True)
        if report.cancelled:
            state = "cancelled"
            status = (
                "Verificação interrompida. Resultado parcial; "
                "os itens restantes não foram analisados."
            )
        elif self._demo_mode:
            state = "done"
            status = (
                "Demonstração concluída: fixture benigna correspondeu à assinatura "
                "temporária. Não é detecção de malware."
            )
        elif report.skipped_symlinks and not report.results:
            state = "done"
            status = (
                "Alvo simbólico ignorado; o GGUARD não seguiu o link "
                "nem analisou o destino."
            )
        elif report.engine == "clamav" and report.engine_exit_code == 2:
            state = "suspicious"
            diagnostic = (
                f" {report.engine_diagnostics[0][:180]}"
                if report.engine_diagnostics
                else ""
            )
            status = (
                "ClamAV encontrou erro(s); resultados podem estar incompletos. "
                f"Confira a instalação/base local do ClamAV.{diagnostic}"
            )
        elif report.matches:
            state = "threat"
            status = (
                "ClamAV encontrou correspondência(s); nenhum arquivo foi alterado."
                if report.engine == "clamav"
                else "Análise concluída: há correspondência(s) na lista local."
            )
        elif report.suspicious:
            state = "suspicious"
            status = (
                f"Análise concluída: {len(report.suspicious)} arquivo(s) suspeito(s). "
                "Selecione para ver o motivo."
            )
        elif report.errors:
            state = "suspicious"
            status = (
                "ClamAV encontrou erro(s). Confira a instalação e atualize a base "
                "diretamente pelo ClamAV, se necessário."
                if report.engine == "clamav"
                else "Análise concluída com erro(s) de leitura."
            )
        elif report.engine == "clamav":
            state = "done"
            status = (
                "ClamAV não relatou detecções. Isso não prova segurança; "
                "a atualidade das assinaturas não foi verificada."
            )
        else:
            state = "done"
            status = "Análise concluída. Itens não classificados não são confirmados seguros."
        self.status_label.setText(status)
        self.summary_label.setText(
            f"{len(report.results)} analisado(s) • {len(report.matches)} correspondência(s) • "
            f"{len(report.suspicious)} suspeito(s) • "
            f"{len(report.clean)} sem detecção • "
            f"{len(report.unclassified)} não classificado(s) • {len(report.errors)} erro(s)"
        )
        self.spider.set_state(state)

    @Slot()
    def _save_report(self) -> None:
        if self._last_report is None:
            return
        selected_path, _ = QFileDialog.getSaveFileName(
            self,
            "Salvar relatório da análise",
            "gguard-relatorio.json",
            "Relatório JSON (*.json)",
        )
        if not selected_path:
            return

        destination = Path(selected_path)
        overwrite = False
        if destination.exists():
            answer = _show_themed_message(
                self,
                "Confirmar substituição",
                f"O arquivo já existe:\n{destination}\n\nDeseja substituí-lo?",
                QMessageBox.Icon.Question,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
            overwrite = True

        try:
            saved_path = save_report_json(
                self._last_report,
                destination,
                overwrite=overwrite,
            )
        except OSError as error:
            _show_themed_message(
                self,
                "Falha ao salvar relatório",
                str(error),
                QMessageBox.Icon.Warning,
            )
            return
        _show_themed_message(
            self,
            "Relatório salvo",
            f"Relatório JSON salvo localmente em:\n{saved_path}",
            QMessageBox.Icon.Information,
        )

    @Slot()
    def _open_report(self) -> None:
        selected_path, _ = QFileDialog.getOpenFileName(
            self,
            "Abrir relatório GGUARD",
            "",
            "Relatório JSON (*.json);;Todos os arquivos (*)",
        )
        if not selected_path:
            return
        try:
            report = load_report_json(Path(selected_path))
        except ReportFormatError as error:
            _show_themed_message(
                self,
                "Relatório não suportado",
                str(error),
                QMessageBox.Icon.Warning,
            )
            return

        self.results.clear()
        self._last_report = None
        self._active_engine = report.engine
        self._demo_mode = any(
            result.signature is not None
            and result.signature.identifier == "DEMONSTRACAO"
            for result in report.matches
        )
        self.save_report_button.setEnabled(False)
        reviewable = [
            result
            for result in report.results
            if result.status in (ScanStatus.MATCH, ScanStatus.SUSPICIOUS, ScanStatus.ERROR)
        ]
        for result in reviewable:
            self.results.addItem(self._format_result(result))
        self.summary_label.setText(
            f"Relatório • {len(report.results)} itens • "
            f"det. {len(report.matches)} • susp. {len(report.suspicious)} • "
            f"erros {len(report.errors)}"
        )
        self.summary_label.setToolTip(
            f"Resumo completo: {len(report.results)} analisados; "
            f"{len(report.matches)} correspondências; {len(report.clean)} sem "
            f"detecção; {len(report.unclassified)} não classificados; "
            f"{len(report.errors)} erros. A lista abaixo mostra somente "
            "correspondências e erros."
        )
        self.summary_label.setAccessibleDescription(self.summary_label.toolTip())
        report_state = (
            "Relatório parcial/interrompido. "
            if report.cancelled
            else "Relatório importado. "
        )
        self.status_label.setText(
            f"{report_state}{len(reviewable)} erro(s)/correspondência(s) disponível(is) para "
            "investigação. Sem detecção/não classificado não prova segurança; "
            "nenhum conteúdo foi executado."
        )
        self.spider.set_state(
            "threat"
            if report.matches
            else "suspicious" if report.suspicious or report.errors else "done"
        )

    @Slot()
    def _on_thread_finished(self) -> None:
        _retire_thread(self._thread)
        self._thread = None
        self._worker = None
        self._cancel_event = None
        self._cancel_requested = False
        self._demo_mode = False

    def _set_controls_enabled(self, enabled: bool) -> None:
        self.file_button.setEnabled(enabled)
        self.folder_button.setEnabled(enabled)
        self.demo_button.setEnabled(enabled)
        self.open_report_button.setEnabled(enabled)
        self.engine_selector.setEnabled(enabled)
        self.clamav_path_button.setEnabled(enabled)
        self.clamav_auto_button.setEnabled(enabled)
        self.scan_button.setVisible(enabled)
        self.scan_button.setEnabled(enabled and self._selected_path is not None)
        self.cancel_button.setVisible(not enabled)
        self.cancel_button.setEnabled(not enabled and not self._cancel_requested)

    # ------------------------------------------------------------- quarentena
    def isolate_file(self, path: Path, reason: str) -> QuarantineEntry | None:
        """Pede confirmação e move ``path`` para a quarentena."""
        self.spider.set_caution(True)
        try:
            answer = self._ask_isolate(path, reason)
        finally:
            self._sync_spider_caution()
        if answer != QMessageBox.StandardButton.Yes:
            return None
        try:
            entry = self._quarantine.isolate(path, reason)
        except QuarantineError as error:
            _show_themed_message(
                self,
                "Isolar arquivo",
                f"Não foi possível isolar “{path.name}”:\n{error}\n\n"
                "Feche programas que possam estar usando o arquivo e tente de novo.",
                QMessageBox.Icon.Warning,
            )
            return None
        self.status_label.setText(f"🔒 {path.name} foi isolado na quarentena.")
        self._resolved_paths.add(path)
        self._refresh_spider_from_results()
        return entry

    def trust_files(self, files: list[tuple[Path, str]]) -> bool:
        """Alarme falso: confirma e marca os arquivos como confiáveis (pelo SHA-256)."""
        if not files:
            return False
        names = "\n".join(f"• {path.name}" for path, _digest in files[:8])
        if len(files) > 8:
            names += f"\n… e mais {len(files) - 8}"
        answer = _show_themed_message(
            self,
            "Confiar nos arquivos",
            f"Marcar como confiável?\n\n{names}\n\n"
            "O GGUARD não vai mais alertar sobre eles enquanto o conteúdo for o mesmo. "
            "Se um arquivo mudar, ele volta a ser analisado.\n\n"
            "Confie só no que você conhece (ex.: seus plugins e presets).",
            QMessageBox.Icon.Question,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return False
        for path, digest in files:
            self._trusted.add(digest)
            self._resolved_paths.add(path)
        self.status_label.setText(f"✓ {len(files)} arquivo(s) marcado(s) como confiável(is).")
        self._refresh_spider_from_results()
        return True

    def _sync_spider_caution(self) -> None:
        """Branco só enquanto um alerta não isolado continua selecionado."""
        self._on_result_selection_changed(self.results.currentItem(), None)

    def _ask_isolate(self, path: Path, reason: str) -> QMessageBox.StandardButton:
        return _show_themed_message(
            self,
            "Isolar arquivo",
            f"Mover “{path.name}” para a quarentena?\n\n{path}\n\n{reason}\n\n"
            "O arquivo sai do lugar e fica embaralhado (não pode ser aberto nem "
            "executado). Você pode restaurá-lo depois em Quarentena….",
            QMessageBox.Icon.Question,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )

    @Slot()
    def _isolate_selected_result(self) -> None:
        item = self.results.currentItem()
        if item is None:
            return
        result = item.data(Qt.ItemDataRole.UserRole + 1)
        if not isinstance(result, FileScanResult):
            return
        if self.isolate_file(result.path, _reason_for(result)) is None:
            return
        item.setData(Qt.ItemDataRole.UserRole + 2, True)
        item.setText(f"🔒 ISOLADO  {result.path.name} — {_reason_for(result)}")
        item.setForeground(QColor("#a9cdbd"))
        self.isolate_button.setEnabled(False)
        self.spider.set_caution(False)
        self._refresh_spider_from_results()

    def _refresh_spider_from_results(self) -> None:
        """Vermelho/laranja só enquanto houver alerta não resolvido.

        Resolvido = isolado, apagado ou marcado como confiável. Vale tanto para a
        lista da verificação manual quanto para os alertas da guarda.
        """
        if self._thread is not None or self.spider.state == "scanning":
            return
        pending: set[ScanStatus] = set()
        for index in range(self.results.count()):
            item = self.results.item(index)
            result = item.data(Qt.ItemDataRole.UserRole + 1)
            if isinstance(result, FileScanResult) and not item.data(Qt.ItemDataRole.UserRole + 2):
                pending.add(result.status)
        for event in self._guard_history:
            if not event.is_alert or event.result.path in self._resolved_paths:
                continue
            if self._trusted.contains(event.result.sha256):
                continue
            try:
                still_there = event.result.path.exists()
            except OSError:
                still_there = False
            if still_there:
                pending.add(event.result.status)
        if ScanStatus.MATCH in pending:
            self.spider.set_state("threat")
        elif ScanStatus.SUSPICIOUS in pending or ScanStatus.ERROR in pending:
            self.spider.set_state("suspicious")
        elif self.spider.state in ("threat", "suspicious"):
            self.spider.set_state("done")

    def open_quarantine_dialog(self) -> None:
        if not self.isVisible():
            self.show_from_tray()
        self.spider.set_caution(True)
        try:
            QuarantineDialog(self, self._quarantine, self._trusted).exec()
        finally:
            self._sync_spider_caution()
            self._refresh_spider_from_results()

    # ------------------------------------------------------------ guarda 24h
    def guard_folders(self) -> list[Path]:
        stored = self._settings.value(GUARD_FOLDERS_KEY, None)
        if stored is None:
            return default_watch_folders()
        if isinstance(stored, str):
            items: list[object] = [stored] if stored else []
        elif isinstance(stored, (list, tuple)):
            items = list(stored)
        else:
            items = []
        return [Path(str(folder)) for folder in items if str(folder).strip()]

    def _save_guard_folders(self, folders: list[Path]) -> None:
        self._settings.setValue(GUARD_FOLDERS_KEY, [str(folder) for folder in folders])

    @property
    def guard_running(self) -> bool:
        return self._guard is not None and self._guard.is_running

    def start_guard(self, *, remember: bool = True) -> bool:
        if self.guard_running:
            return True
        folders = [folder for folder in self.guard_folders() if folder.is_dir()]
        watch_removable = self.guard_watches_removable()
        whole_computer = self.guard_whole_computer()
        if not folders and not watch_removable and not whole_computer:
            self._guard_last_text = "Nenhuma pasta válida. Use Configurar… para escolher."
            self._update_guard_ui()
            return False
        try:
            signatures = load_all_signatures(DEFAULT_SIGNATURES)
        except (OSError, SignatureFormatError) as error:
            self._guard_last_text = f"Base de assinaturas inválida: {error}"
            self._update_guard_ui()
            return False
        guard: RealTimeGuard | ServiceClient
        if self._use_service:
            self._settings.sync()
            guard = self._new_service_client()
        else:
            guard = RealTimeGuard(
                signatures,
                self._guard_bridge.event_ready.emit,
                detection_log=DETECTION_LOG_PATH,
                watch_removable=watch_removable,
                on_drive=self._guard_bridge.drive_ready.emit,
                whole_computer=whole_computer,
                initial_scan=True,
                hash_cache=self._hash_cache,
                ransomware_protection=guard_ransomware(self._settings),
                protected_folders=default_protected_folders(),
                canaries=CanaryManager(guard_data_dir() / "iscas.json")
                if guard_ransomware(self._settings) and guard_canaries(self._settings)
                else None,
                process_protection=guard_processes(self._settings),
                ignored_folders=guard_ignored_folders(self._settings),
            )
        try:
            watched = guard.start(folders)
        except (OSError, ValueError, RuntimeError) as error:
            self._guard_last_text = f"Não foi possível ligar: {error}"
            self._update_guard_ui()
            return False
        if isinstance(guard, ServiceClient):
            self._service_timer.start()
        self._guard = guard
        self.spider.set_guard_active(True)
        if remember:
            self._settings.setValue(GUARD_ENABLED_KEY, True)
        broad = set(guard.broad_roots)
        names = ", ".join(
            folder.name or str(folder) for folder in watched if folder not in broad
        )
        if broad:
            disks = ", ".join(str(root).rstrip("\\/") or str(root) for root in sorted(broad))
            self._guard_last_text = f"Computador inteiro ({disks}) + {names or 'pastas'}"
        else:
            self._guard_last_text = f"Vigiando {len(watched)} pasta(s): {names}"
        if watch_removable:
            self._guard_last_text += " + pendrives"
        self._update_guard_ui()
        return True

    def stop_guard(self, *, remember: bool = True) -> None:
        guard = self._guard
        self._guard = None
        self._service_timer.stop()
        if guard is not None:
            guard.stop()
        self.spider.set_guard_active(False)
        if self.spider.state == "scanning" and self._thread is None:
            self.spider.set_state("idle")
        if remember:
            self._settings.setValue(GUARD_ENABLED_KEY, False)
        self._guard_last_text = "Desligada. Arquivos novos não estão sendo analisados."
        self._update_guard_ui()

    def guard_whole_computer(self) -> bool:
        value = self._settings.value(GUARD_WHOLE_KEY, False)
        return value is True or str(value).lower() == "true"

    def guard_watches_removable(self) -> bool:
        value = self._settings.value(GUARD_REMOVABLE_KEY, True)
        return value is True or str(value).lower() == "true"

    def guard_enabled_in_settings(self) -> bool:
        value = self._settings.value(GUARD_ENABLED_KEY, False)
        return value is True or str(value).lower() == "true"

    def _toggle_guard(self) -> None:
        if self.guard_running:
            self.stop_guard()
        else:
            self.start_guard()

    def _update_guard_ui(self) -> None:
        running = self.guard_running
        self.guard_badge.setText("ATIVA" if running else "DESLIGADA")
        self.guard_badge.setObjectName("guardOn" if running else "guardOff")
        self.guard_badge.style().unpolish(self.guard_badge)
        self.guard_badge.style().polish(self.guard_badge)
        self.guard_toggle_button.setText("Desligar guarda" if running else "Ligar guarda")
        self.guard_status_label.setText(self._guard_last_text)
        self.guard_status_label.setToolTip(self._guard_last_text)
        if self.tray is not None:
            self.tray.setToolTip(
                "GGUARD — guarda ativa" if running else "GGUARD — guarda desligada"
            )
            self._tray_toggle_action.setText(
                "Desligar guarda" if running else "Ligar guarda"
            )

    @Slot(object)
    def _on_guard_event(self, event: GuardEvent) -> None:
        if event.is_ransomware or (event.source == "processo" and event.is_urgent):
            self._on_ransomware(event)
            return
        if event.is_alert:
            self._resolved_paths.discard(event.result.path)
        if event.is_alert or event.is_error or event.note:
            self._guard_history.append(event)
            del self._guard_history[:-GUARD_HISTORY_LIMIT]
        guard = self._guard
        if isinstance(guard, RealTimeGuard) and event.source == "guarda":
            stats = guard.stats
            self._guard_last_text = (
                f"{stats.analyzed} analisado(s) • {stats.detections} detecção(ões) • "
                f"{stats.suspicious} suspeito(s) • último: {event.result.path.name}"
            )
            self._update_guard_ui()
        if event.is_detection:
            self.spider.set_state("threat")
        elif event.is_suspicious and (event.is_urgent or event.source != "guarda"):
            self._raise_spider("suspicious")
        # Na varredura de pendrive o resumo chega no fim, numa notificação só.
        if event.source == "guarda" and event.is_urgent:
            if self._alert_batch is not None:
                self._alert_batch.append(event)
            else:
                self._alert_detection(event)
        elif event.is_alert:
            self.status_label.setText(
                f"⚠ Guarda: {event.result.path.name} marcado como suspeito. "
                "Veja em Configurar…"
            )

    def _on_ransomware(self, event: GuardEvent) -> None:
        """Alerta máximo: vermelho, notificação e a janela com os processos."""
        self._guard_history.append(event)
        del self._guard_history[:-GUARD_HISTORY_LIMIT]
        where = event.result.path.name or str(event.result.path)
        if event.is_ransomware:
            self.spider.set_state("threat")
            headline = "GGUARD — POSSÍVEL RANSOMWARE"
            text = f"Arquivos sendo criptografados em {where}. Abrindo detalhes…"
            self.status_label.setText(
                f"⚠ POSSÍVEL RANSOMWARE em {event.result.path}. Veja os processos suspeitos."
            )
        else:
            self._raise_spider("threat" if event.is_detection else "suspicious")
            headline = "GGUARD — PROGRAMA SUSPEITO ABERTO"
            reason = next(
                (f.title for f in event.result.findings if f.rule != "processo"), "sinais"
            )
            text = f"{where}: {reason}. Abrindo detalhes…"
            self.status_label.setText(f"⚠ Programa suspeito em execução: {where} — {reason}")
        if self.tray is not None:
            self.tray.showMessage(headline, text, QSystemTrayIcon.MessageIcon.Critical, 20000)
        self.show_from_tray()
        ThreatDialog(self, event).exec()
        # Visto e tratado pelo usuário: não mantém a aranha vermelha para sempre.
        self._resolved_paths.add(event.result.path)
        self._refresh_spider_from_results()

    def scan_now(self) -> bool:
        """Pede ao serviço uma verificação completa agora."""
        guard = self._guard
        if not isinstance(guard, ServiceClient) or not self.guard_running:
            return False
        if not guard.scan_now():
            return False
        self.status_label.setText("⏳ Verificação completa em andamento (segundo plano)…")
        return True

    # ------------------------------------------------------ atualizações
    def check_for_updates(self, manual: bool = False) -> bool:
        """Consulta o GitHub numa thread (automático: no máximo 1 vez por dia)."""
        if self._update_thread is not None:
            return False
        if not manual and (
            not updates_enabled(self._settings)
            or not check_due(updates_last_check(self._settings))
        ):
            return False
        thread = UpdateCheckThread(manual, self)
        thread.found.connect(lambda info: self._on_update_found(info, manual))
        thread.failed.connect(lambda message: self._on_update_failed(message, manual))
        thread.finished.connect(self._on_update_thread_finished)
        self._update_thread = thread
        thread.start()
        return True

    @Slot()
    def _on_update_thread_finished(self) -> None:
        _retire_thread(self._update_thread)
        self._update_thread = None

    def _on_update_found(self, info: UpdateInfo, manual: bool) -> None:
        self._settings.setValue(UPDATES_LAST_CHECK_KEY, time.time())
        if not info.is_newer:
            self.available_update = None
            if self.tray is not None:
                self._tray_update_action.setVisible(False)
            if manual:
                _show_themed_message(
                    self,
                    "Atualizações",
                    f"Você já está com a versão mais recente do GGUARD ({info.current}).",
                    QMessageBox.Icon.Information,
                )
            return
        self.available_update = info
        text = (
            f"A versão {info.version} do GGUARD está disponível (você usa a {info.current}). "
            "Clique para abrir a página de download."
        )
        self.status_label.setText(f"⬆ Versão {info.version} disponível: veja na bandeja.")
        if self.tray is not None:
            self._tray_update_action.setText(f"⬆ Baixar a versão {info.version}…")
            self._tray_update_action.setVisible(True)
        already_told = str(self._settings.value(UPDATES_NOTIFIED_KEY, "")) == info.version
        if manual or self.tray is None:
            answer = _show_themed_message(
                self,
                "Versão nova do GGUARD",
                text.replace("Clique para abrir", "Abrir agora")
                + "\n\nO GGUARD não baixa nada sozinho: a página oficial abre no navegador "
                "e você instala por cima (configurações e quarentena são mantidas).",
                QMessageBox.Icon.Information,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )
            if answer == QMessageBox.StandardButton.Yes:
                self.open_update_page()
        elif not already_told:
            self._update_message_at = time.monotonic()
            self.tray.showMessage(
                "Versão nova do GGUARD", text, QSystemTrayIcon.MessageIcon.Information, 15000
            )
        self._settings.setValue(UPDATES_NOTIFIED_KEY, info.version)

    def _on_update_failed(self, message: str, manual: bool) -> None:
        if manual:
            _show_themed_message(
                self,
                "Atualizações",
                f"Não consegui procurar atualizações agora: {message}.",
                QMessageBox.Icon.Warning,
            )
        # Automático: tenta de novo na próxima hora, sem incomodar.

    def open_update_page(self) -> None:
        url = self.available_update.url if self.available_update else None
        QDesktopServices.openUrl(QUrl(safe_release_url(url)))

    def open_signatures_dialog(self) -> None:
        if not self.isVisible():
            self.show_from_tray()
        SignaturesDialog(self).exec()

    def open_audit_dialog(self) -> None:
        if not self.isVisible():
            self.show_from_tray()
        AuditDialog(
            self,
            on_isolate=self.isolate_file,
            on_trust=self.trust_file_from_audit,
            on_ignore_folder=self.ignore_folder,
        ).exec()

    def trust_file_from_audit(self, path: Path, logged_sha256: str) -> bool:
        """Confia pelo SHA-256 do alerta, mas só se o arquivo ainda for o mesmo."""
        try:
            current = _hash_file(path)
        except OSError as error:
            _show_themed_message(
                self,
                "Confiar no arquivo",
                f"Não consegui ler “{path.name}”: {error.strerror or error}",
                QMessageBox.Icon.Warning,
            )
            return False
        if current != logged_sha256:
            _show_themed_message(
                self,
                "Confiar no arquivo",
                f"“{path.name}” mudou depois do alerta, então não é mais o mesmo arquivo "
                "que foi analisado.\n\nAnalise de novo (arraste para o painel ou use "
                "Verificar) antes de decidir.",
                QMessageBox.Icon.Warning,
            )
            return False
        return self.trust_files([(path, current)])

    def ignore_folder(self, folder: Path) -> bool:
        """Põe ``folder`` nas pastas ignoradas (com confirmação) e recarrega a guarda."""
        current = guard_ignored_folders(self._settings)
        if any(os.path.normcase(str(item)) == os.path.normcase(str(folder)) for item in current):
            self.status_label.setText(f"“{folder.name or folder}” já está nas pastas ignoradas.")
            return True
        answer = _show_themed_message(
            self,
            "Ignorar pasta",
            f"Parar de analisar a pasta abaixo (e as subpastas)?\n\n{folder}\n\n"
            "Use só para pastas que você conhece, como seus scripts, projetos ou "
            "presets. A proteção contra ransomware continua valendo nela, e dá para "
            "desfazer em Configurar → Pastas ignoradas….",
            QMessageBox.Icon.Question,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return False
        save_guard_ignored_folders(self._settings, [*current, folder])
        audit.record(
            "ignorar-pasta",
            target=str(folder),
            source="painel",
            reason="Pasta adicionada às pastas ignoradas pela Auditoria",
        )
        if self.guard_running and isinstance(self._guard, ServiceClient):
            self._settings.sync()
            self.start_guard_reload()
        elif self.guard_running:
            self.stop_guard(remember=False)
            self.start_guard()
        self.status_label.setText(f"🚫 A pasta “{folder.name or folder}” agora é ignorada.")
        return True

    def _alert_detection(self, event: GuardEvent) -> None:
        result = event.result
        if event.is_detection:
            title = "GGUARD — ameaça conhecida"
            reason = result.signature_name or "assinatura local"
        else:
            title = "GGUARD — arquivo suspeito"
            reason = result.findings[0].title if result.findings else "sinais de alerta"
        message = f"{result.path.name}\n{reason}\nNão abra este arquivo. Clique para ver."
        if self.tray is not None:
            self.tray.showMessage(title, message, QSystemTrayIcon.MessageIcon.Critical, 15000)
        self.status_label.setText(
            f"⚠ Guarda: {result.path.name} — {reason}. Veja em Configurar…"
        )
        if self.tray is None:
            self.show_from_tray()
            details = "\n".join(f"• {finding.detail}" for finding in result.findings)
            _show_themed_message(
                self,
                title,
                f"{result.path}\n\n{reason}\n{details}\n\nNão abra nem execute este arquivo.",
                QMessageBox.Icon.Warning,
            )

    @Slot(object)
    def _on_drive_event(self, event: DriveEvent) -> None:
        if event.kind == "verificacao-inicial":
            self._on_initial_scan(event)
            return
        if event.kind == "verificacao-agendada":
            self._on_scheduled_scan(event)
            return
        label = _drive_label(event.root)
        if event.kind == "conectada":
            if self._thread is None and self.spider.state in ("idle", "done"):
                self.spider.set_state("scanning")
            text = f"Unidade {label} conectada: vigiando e verificando…"
            tray_title, tray_text = "GGUARD — pendrive conectado", text
            icon = QSystemTrayIcon.MessageIcon.Information
        elif event.kind == "verificada":
            report = event.report
            analyzed = event.analyzed_count
            if report is not None and report.cancelled:
                if self.spider.state == "scanning" and self._thread is None:
                    self.spider.set_state("idle")
                text = f"Verificação de {label} interrompida ({analyzed} itens)."
                icon = QSystemTrayIcon.MessageIcon.Warning
            elif event.alerts:
                self._raise_spider(
                    "threat" if report is not None and report.matches else "suspicious"
                )
                text = (
                    f"⚠ {label}: {event.alerts} alerta(s) em {analyzed} arquivo(s). "
                    "Não abra nada antes de ver em Configurar…"
                )
                icon = QSystemTrayIcon.MessageIcon.Critical
            else:
                if self.spider.state == "scanning" and self._thread is None:
                    self.spider.set_state("done")
                text = f"✓ {label} verificado: {analyzed} arquivo(s), nenhum alerta."
                icon = QSystemTrayIcon.MessageIcon.Information
            tray_title, tray_text = "GGUARD — verificação do pendrive", text
        else:
            if self.spider.state == "scanning" and self._thread is None:
                self.spider.set_state("idle")
            text = f"Unidade {label} removida."
            tray_title = tray_text = ""
            icon = QSystemTrayIcon.MessageIcon.NoIcon
        self.status_label.setText(text)
        if self.tray is not None and tray_text:
            self.tray.showMessage(tray_title, tray_text, icon, 8000)
        elif self.tray is None and event.kind == "verificada" and event.alerts:
            self.show_from_tray()
            _show_themed_message(self, "GGUARD — pendrive", text, QMessageBox.Icon.Warning)

    def _on_scheduled_scan(self, event: DriveEvent) -> None:
        report = event.report
        checked = event.analyzed_count
        if report is not None and report.cancelled:
            text = (
                f"Verificação completa interrompida ({checked} arquivo(s)); "
                "ela roda de novo depois."
            )
            icon = QSystemTrayIcon.MessageIcon.Warning
        elif event.alerts:
            self._raise_spider("threat" if report is not None and report.matches else "suspicious")
            text = (
                f"⚠ Verificação completa: {event.alerts} alerta(s) em {checked} arquivo(s). "
                "Não abra nada antes de ver em Configurar…"
            )
            icon = QSystemTrayIcon.MessageIcon.Critical
        else:
            text = f"✓ Verificação completa: {checked} arquivo(s), nenhum alerta."
            icon = QSystemTrayIcon.MessageIcon.Information
            if self.spider.state in ("idle", "scanning") and self._thread is None:
                self.spider.set_state("done")
        self.status_label.setText(text)
        if self.tray is not None:
            self.tray.showMessage("GGUARD — verificação completa", text, icon, 15000)
        elif event.alerts and not self.isVisible():
            self.show_from_tray()

    def _on_initial_scan(self, event: DriveEvent) -> None:
        report = event.report
        checked = event.analyzed_count
        if event.alerts:
            self._raise_spider(
                "threat" if report is not None and report.matches else "suspicious"
            )
            text = (
                f"⚠ Verificação ao ligar a guarda: {event.alerts} alerta(s) em "
                f"{checked} arquivo(s) de risco. Veja em Configurar…"
            )
            self.status_label.setText(text)
            if self.tray is not None:
                self.tray.showMessage(
                    "GGUARD — verificação inicial",
                    text,
                    QSystemTrayIcon.MessageIcon.Critical,
                    15000,
                )
            elif not self.isVisible():
                self.show_from_tray()
        else:
            self.status_label.setText(
                f"✓ Guarda ligada. Verificação inicial: {checked} arquivo(s) de risco, "
                "nenhum alerta."
            )
            if self.spider.state == "idle" and self._thread is None:
                self.spider.set_state("done")
            else:
                self._refresh_spider_from_results()

    _SPIDER_RANK = {"idle": 0, "done": 0, "scanning": 0, "suspicious": 1, "threat": 2}

    def _raise_spider(self, state: str) -> None:
        """Eventos em segundo plano só aumentam a gravidade, nunca escondem um alerta."""
        if self._SPIDER_RANK.get(state, 0) >= self._SPIDER_RANK.get(self.spider.state, 0):
            self.spider.set_state(state)

    def _open_guard_dialog(self) -> None:
        dialog = GuardDialog(
            self,
            self.guard_folders(),
            self._guard_history,
            self.guard_watches_removable(),
            on_isolate=self.isolate_file,
            on_open_quarantine=self.open_quarantine_dialog,
            whole_computer=self.guard_whole_computer(),
            ransomware=guard_ransomware(self._settings),
            canaries=guard_canaries(self._settings),
            on_open_audit=self.open_audit_dialog,
            processes=guard_processes(self._settings),
            security_words=guard_security_words(self._settings),
            notify_updates=updates_enabled(self._settings),
            on_open_signatures=self.open_signatures_dialog,
            schedule=schedule_config(self._settings),
            schedule_status=(
                self._guard.schedule_status if isinstance(self._guard, ServiceClient) else None
            ),
            on_scan_now=self.scan_now,
            on_trust=self.trust_files,
            ignored_folders=guard_ignored_folders(self._settings),
        )
        accepted = dialog.exec() == QDialog.DialogCode.Accepted
        self._refresh_spider_from_results()
        if not accepted:
            return
        folders = dialog.folders()
        self._save_guard_folders(folders)
        self._settings.setValue(GUARD_REMOVABLE_KEY, dialog.removable_checkbox.isChecked())
        self._settings.setValue(GUARD_WHOLE_KEY, dialog.whole_checkbox.isChecked())
        self._settings.setValue(GUARD_RANSOMWARE_KEY, dialog.ransomware_checkbox.isChecked())
        self._settings.setValue(GUARD_PROCESSES_KEY, dialog.processes_checkbox.isChecked())
        self._settings.setValue(
            GUARD_SECURITY_WORDS_KEY, dialog.security_words_checkbox.isChecked()
        )
        set_security_words(dialog.security_words_checkbox.isChecked())
        save_schedule_config(self._settings, dialog.schedule_config())
        self._settings.setValue(UPDATES_ENABLED_KEY, dialog.updates_checkbox.isChecked())
        save_guard_ignored_folders(self._settings, dialog.ignored_folders())
        self._settings.setValue(
            GUARD_CANARIES_KEY,
            dialog.ransomware_checkbox.isChecked() and dialog.canaries_checkbox.isChecked(),
        )
        if autostart.is_supported():
            wanted = dialog.autostart_checkbox.isChecked()
            if wanted != autostart.is_enabled():
                try:
                    autostart.set_enabled(wanted)
                except OSError as error:
                    _show_themed_message(
                        self,
                        "Iniciar com o Windows",
                        f"Não foi possível alterar a inicialização automática:\n{error}",
                        QMessageBox.Icon.Warning,
                    )
                else:
                    if wanted:
                        self._settings.setValue(GUARD_ENABLED_KEY, True)
        if self.guard_running and isinstance(self._guard, ServiceClient):
            self._settings.sync()
            self.start_guard_reload()
        elif self.guard_running:
            self.stop_guard(remember=False)
            self.start_guard()
        else:
            self._update_guard_ui()

    # ---------------------------------------------------------------- bandeja
    # ------------------------------------------------------ serviço da guarda
    def _new_service_client(self) -> ServiceClient:
        stored = self._settings.value(GUARD_LAST_SEQ_KEY, 0)
        try:
            last_seq = int(stored)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            last_seq = 0
        return ServiceClient(
            self._guard_bridge.event_ready.emit,
            self._guard_bridge.drive_ready.emit,
            settings_file=settings_file_argument(self._settings),
            last_seq=last_seq,
        )

    def attach_to_running_service(self) -> bool:
        """Painel abriu com a guarda já rodando: só passa a acompanhar."""
        if not self._use_service or self.guard_running:
            return self.guard_running
        client = self._new_service_client()
        if not client.attach_if_running():
            return False
        self._guard = client
        self.spider.set_guard_active(True)
        self._service_timer.start()
        self._poll_service()
        return True

    def start_guard_reload(self) -> None:
        guard = self._guard
        if not isinstance(guard, ServiceClient):
            return
        try:
            guard.start()
        except RuntimeError as error:
            self._guard_last_text = f"Não foi possível recarregar: {error}"
        self._poll_service()

    @Slot()
    def _poll_service(self) -> None:
        guard = self._guard
        if not isinstance(guard, ServiceClient) or self._polling:
            return  # um alerta com janela aberta não pode reentrar na consulta
        self._polling = True
        try:
            self._poll_service_once(guard)
        finally:
            self._polling = False

    def _poll_service_once(self, guard: ServiceClient) -> None:
        # Alertas acumulados enquanto o painel estava fechado viram um aviso só.
        self._alert_batch = []
        try:
            message = guard.poll()
        finally:
            batch, self._alert_batch = self._alert_batch, None
        if len(batch) == 1:
            self._alert_detection(batch[0])
        elif len(batch) > 1:
            text = (
                f"{len(batch)} alertas da guarda (último: {batch[-1].result.path.name}). "
                "Veja em Configurar…"
            )
            self.status_label.setText(f"⚠ {text}")
            if self.tray is not None:
                self.tray.showMessage(
                    "GGUARD — vários alertas", text, QSystemTrayIcon.MessageIcon.Critical, 15000
                )
        if guard.last_seq:
            self._settings.setValue(GUARD_LAST_SEQ_KEY, guard.last_seq)
        status = guard.status
        problems = [str(item) for item in status.state.get("integridade") or []]
        if problems and problems != self._integrity_shown:
            self._integrity_shown = problems
            text = "⚠ Integridade: " + " ".join(problems)
            self.status_label.setText(text)
            if self.tray is not None:
                self.tray.showMessage(
                    "GGUARD — dados alterados", text, QSystemTrayIcon.MessageIcon.Warning, 15000
                )
        if status.alive:
            stats = status.stats
            last = status.state.get("ultimo")
            self._guard_last_text = (
                f"{stats.analyzed} analisado(s) • {stats.detections} detecção(ões) • "
                f"{stats.suspicious} suspeito(s)" + (f" • último: {last}" if last else "")
            )
            scan = guard.schedule_status
            if scan.get("rodando"):
                self._guard_last_text += (
                    f" • verificação completa: {scan.get('progresso') or 0} arquivo(s)…"
                )
        elif guard.gave_up:
            self._guard_last_text = "Parada depois de falhar várias vezes."
            self.spider.set_guard_active(False)
        if message:
            self.status_label.setText(message)
            if self.tray is not None:
                self.tray.showMessage(
                    "GGUARD — guarda",
                    message,
                    QSystemTrayIcon.MessageIcon.Warning,
                    8000,
                )
        self._update_guard_ui()

    def _build_tray(self) -> None:
        tray = QSystemTrayIcon(self.windowIcon(), self)
        menu = QMenu(self)
        # Sem isso o menu herda o texto claro do tema sobre o fundo branco do Windows.
        menu.setStyleSheet(TRAY_MENU_STYLE)
        open_action = QAction("Abrir GGUARD", menu)
        open_action.triggered.connect(self.show_from_tray)
        self._tray_toggle_action = QAction("Ligar guarda", menu)
        self._tray_toggle_action.triggered.connect(self._toggle_guard)
        quit_action = QAction("Desligar a guarda e sair", menu)
        quit_action.triggered.connect(self.quit_and_stop_guard)
        self._tray_close_panel_action = QAction("Fechar o painel (a guarda continua)", menu)
        self._tray_close_panel_action.triggered.connect(self.quit_application)
        quarantine_action = QAction("Quarentena…", menu)
        quarantine_action.triggered.connect(self.open_quarantine_dialog)
        self._tray_update_action = QAction("⬆ Baixar a versão nova…", menu)
        self._tray_update_action.triggered.connect(self.open_update_page)
        self._tray_update_action.setVisible(False)
        check_updates_action = QAction("Procurar atualizações", menu)
        check_updates_action.triggered.connect(lambda: self.check_for_updates(manual=True))
        menu.addAction(open_action)
        menu.addAction(self._tray_toggle_action)
        menu.addAction(quarantine_action)
        menu.addSeparator()
        menu.addAction(self._tray_update_action)
        menu.addAction(check_updates_action)
        menu.addSeparator()
        if self._use_service:
            menu.addAction(self._tray_close_panel_action)
        menu.addAction(quit_action)
        tray.setContextMenu(menu)
        tray.activated.connect(self._on_tray_activated)
        tray.messageClicked.connect(self._on_tray_message_clicked)
        self._tray_menu = menu
        self.tray = tray
        tray.show()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.show_from_tray()

    def _on_tray_message_clicked(self) -> None:
        if time.monotonic() - self._update_message_at < 30 and self.available_update:
            self._update_message_at = float("-inf")
            self.open_update_page()
            return
        self.show_from_tray()
        if any(event.is_alert for event in self._guard_history):
            self._open_guard_dialog()

    def show_from_tray(self) -> None:
        self.show()
        self.setWindowState(
            (self.windowState() & ~Qt.WindowState.WindowMinimized)
            | Qt.WindowState.WindowActive
        )
        self.raise_()
        self.activateWindow()

    def quit_and_stop_guard(self) -> None:
        if self.guard_running:
            self.stop_guard(remember=False)
        self.quit_application()

    def quit_application(self) -> None:
        self._quitting = True
        if self.close():
            app = QApplication.instance()
            if app is not None:
                app.quit()
        else:
            self._quitting = False
            self.show_from_tray()

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._thread is not None and self._thread.isRunning():
            self.status_label.setText("Aguarde a conclusão da análise para fechar.")
            event.ignore()
            return
        if (
            self._clamav_status_thread is not None
            and self._clamav_status_thread.isRunning()
        ):
            self.status_label.setText(
                "Aguarde a consulta local do estado do ClamAV para fechar."
            )
            event.ignore()
            return
        if self.guard_running and self.tray is not None and not self._quitting:
            # Fechar a janela não desliga a guarda: ela continua na bandeja.
            event.ignore()
            self.hide()
            if not self._tray_hint_shown:
                self._tray_hint_shown = True
                self.tray.showMessage(
                    "GGUARD continua de guarda",
                    "A proteção segue ativa na bandeja. Para desligar, clique com o "
                    "botão direito no ícone.",
                    QSystemTrayIcon.MessageIcon.Information,
                    6000,
                )
            return
        if isinstance(self._guard, ServiceClient):
            # O painel fecha, a guarda (serviço) continua vigiando.
            self._service_timer.stop()
            self._guard.detach()
        elif self.guard_running:
            self.stop_guard(remember=False)
        if self._update_thread is not None:
            # Consulta ao GitHub em andamento: espera terminar (no máximo o tempo
            # limite da consulta) para não destruir a thread rodando.
            self._update_thread.wait()
        if self.tray is not None:
            self.tray.hide()
        event.accept()


def _set_windows_app_identity() -> None:
    """Faz o Windows tratar o GGUARD como app próprio, e não como "Python".

    Separa o ícone na barra de tarefas e, quando o Windows aceita, mostra
    "GGUARD" nas notificações (no .exe gerado isso é automático).
    """
    if sys.platform != "win32":
        return
    import ctypes

    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("GGUARD.Guarda")
    except (AttributeError, OSError):
        pass


def run_gui(background: bool = False) -> int:
    """Abre o GGUARD; com ``background`` inicia direto na bandeja, de guarda."""
    _set_windows_app_identity()
    existing = QApplication.instance()
    app = existing if isinstance(existing, QApplication) else QApplication([])
    app.setApplicationName("GGUARD")
    app.setApplicationDisplayName("GGUARD")
    panel = PanelInstance()
    if not panel.acquire():
        # Já existe um painel aberto: pede para ele aparecer e sai.
        if not background:
            panel.ask_existing_to_show()
        return 0
    window = GGuardWindow(use_service=True)
    panel.on_show_requested = window.show_from_tray
    panel.on_quit_requested = window.quit_and_stop_guard
    if window.tray is not None:
        app.setQuitOnLastWindowClosed(False)
    if not window.attach_to_running_service() and (
        background or window.guard_enabled_in_settings()
    ):
        window.start_guard(remember=False)
    if background and window.tray is not None and window.guard_running:
        window.tray.showMessage(
            "GGUARD de guarda",
            "Proteção em tempo real ativa.",
            QSystemTrayIcon.MessageIcon.Information,
            4000,
        )
    else:
        window.show()
    try:
        return app.exec()
    finally:
        panel.release()


class PanelInstance:
    """Garante um painel só e permite que uma segunda abertura traga o primeiro."""

    def __init__(self) -> None:
        self._paths = ServicePaths.default()
        self._lock = InstanceLock(self._paths.panel_lock)
        self._server: QLocalServer | None = None
        self.on_show_requested: Callable[[], None] | None = None
        self.on_quit_requested: Callable[[], None] | None = None

    @staticmethod
    def _name() -> str:
        user = os.environ.get("USERNAME") or os.environ.get("USER") or "usuario"
        return f"gguard-painel-{user}"

    def acquire(self) -> bool:
        try:
            if not self._lock.acquire():
                return False
        except OSError:
            return True  # sem pasta de dados: segue sem instância única
        server = QLocalServer()
        QLocalServer.removeServer(self._name())
        if server.listen(self._name()):
            server.newConnection.connect(self._on_connection)
            self._server = server
        return True

    def _on_connection(self) -> None:
        if self._server is None:
            return
        connection = self._server.nextPendingConnection()
        if connection is None:
            return
        handled = [False]

        def handle() -> None:
            # Lê na primeira chance: chegou dado OU o outro lado já desconectou
            # (no Windows a desconexão pode ser processada antes do readyRead).
            if handled[0]:
                return
            message = bytes(connection.readAll().data())
            if not message and connection.state() == QLocalSocket.LocalSocketState.ConnectedState:
                return  # ainda não chegou nada: espera o próximo sinal
            handled[0] = True
            connection.disconnectFromServer()
            connection.deleteLater()
            if QUIT_MESSAGE in message:
                if self.on_quit_requested is not None:
                    self.on_quit_requested()
            elif SHOW_MESSAGE in message and self.on_show_requested is not None:
                self.on_show_requested()
            # Conexão sem pedido reconhecível: não faz nada.

        connection.readyRead.connect(handle)
        connection.disconnected.connect(handle)
        if connection.bytesAvailable():
            handle()

    @classmethod
    def send_to_existing(cls, message: bytes) -> bool:
        """Manda um pedido ao painel já aberto (``False`` se não há painel)."""
        socket = QLocalSocket()
        socket.connectToServer(cls._name())
        if not socket.waitForConnected(1500):
            return False
        socket.write(message)
        socket.flush()
        for _ in range(10):  # no Windows o envio pode sair em partes
            if socket.bytesToWrite() == 0:
                break
            socket.waitForBytesWritten(300)
        # Espera o painel ler e fechar a conexão: desconectar antes pode perder
        # a mensagem no Windows.
        if not socket.waitForDisconnected(3000):
            socket.disconnectFromServer()
        return True

    def ask_existing_to_show(self) -> None:
        self.send_to_existing(SHOW_MESSAGE)

    def release(self) -> None:
        if self._server is not None:
            self._server.close()
            self._server = None
        self._lock.release()
