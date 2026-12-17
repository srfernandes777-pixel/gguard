import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtCore import QEventLoop, QPoint, QRect, QSettings, QTimer
    from PySide6.QtWidgets import QApplication, QSizePolicy

    from gguard.gui import (
        LOGO_PATH,
        ElidedLabel,
        GGuardWindow,
        _create_themed_message_box,
        _scaled_font_px,
        _small_font_px,
    )
except ImportError:
    QApplication = None
    ElidedLabel = None
    GGuardWindow = None
    LOGO_PATH = None
    _create_themed_message_box = None
    _scaled_font_px = None
    _small_font_px = None


@unittest.skipIf(QApplication is None, "PySide6 não está instalado")
class GuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_window_is_compact_and_centered(self) -> None:
        window = GGuardWindow()
        self.addCleanup(window.close)

        self.assertEqual(window.size().width(), 600)
        self.assertEqual(window.size().height(), 700)
        self.assertEqual(window.selection_badge.text(), "AGUARDANDO")
        self.assertEqual(window.target_name_label.text(), "Escolha um arquivo ou pasta")
        self.assertIn("aparecerá após a seleção", window.path_label.full_text)
        self.assertFalse(window.investigate_button.isEnabled())
        self.assertFalse(window.scan_button.isEnabled())
        screen = self.app.primaryScreen()
        self.assertIsNotNone(screen)
        available = screen.availableGeometry()
        expected_position = available.center() - window.rect().center()
        self.assertEqual(window.pos(), expected_position)

    def test_file_selection_shows_persistent_confirmation_without_scanning(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "documento.pdf"
            target.write_text("conteudo de teste", encoding="utf-8")
            window = GGuardWindow()
            self.addCleanup(window.close)
            window.show()

            with patch(
                "gguard.gui.QFileDialog.getOpenFileName",
                return_value=(str(target), "PDF"),
            ):
                window.file_button.click()
            self.app.processEvents()

            full_path = str(target)
            self.assertEqual(window.selection_badge.text(), "✓ ARQUIVO SELECIONADO")
            self.assertEqual(window.target_name_label.full_text, target.name)
            self.assertEqual(window.target_name_label.toolTip(), full_path)
            self.assertIn(full_path, window.target_name_label.accessibleDescription())
            self.assertEqual(window.path_label.full_text, full_path)
            self.assertEqual(window.path_label.toolTip(), full_path)
            self.assertEqual(window.path_label.accessibleDescription(), full_path)
            self.assertTrue(window.scan_button.isEnabled())
            self.assertIsNone(window._thread)
            self.assertIn("somente quando solicitada", window.status_label.full_text)

    def test_folder_selection_and_cancelled_dialog_keep_previous_target(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "Dados de trabalho"
            target.mkdir()
            window = GGuardWindow()
            self.addCleanup(window.close)
            window.show()

            with patch(
                "gguard.gui.QFileDialog.getExistingDirectory",
                return_value=str(target),
            ):
                window.folder_button.click()
            self.app.processEvents()

            full_path = str(target)
            self.assertEqual(window.selection_badge.text(), "✓ PASTA SELECIONADA")
            self.assertEqual(window.target_name_label.full_text, target.name)
            self.assertEqual(window.path_label.full_text, full_path)
            self.assertTrue(window.scan_button.isEnabled())

            with patch(
                "gguard.gui.QFileDialog.getOpenFileName",
                return_value=("", ""),
            ):
                window.file_button.click()
            self.app.processEvents()

            self.assertEqual(window._selected_path, target)
            self.assertEqual(window.selection_badge.text(), "✓ PASTA SELECIONADA")
            self.assertEqual(window.target_name_label.full_text, target.name)
            self.assertEqual(window.path_label.full_text, full_path)
            self.assertTrue(window.scan_button.isEnabled())
            self.assertIsNone(window._thread)

    def test_font_sizes_are_scaled_by_exactly_three_percent(self) -> None:
        self.assertEqual(_scaled_font_px(9), "9.27px")
        self.assertEqual(_scaled_font_px(10), "10.3px")
        self.assertEqual(_scaled_font_px(11), "11.33px")
        self.assertEqual(_scaled_font_px(12), "12.36px")
        self.assertEqual(_scaled_font_px(25), "25.75px")

    def test_brand_asset_loads_in_header_and_as_window_icon(self) -> None:
        from PySide6.QtGui import QPixmap

        window = GGuardWindow()
        self.addCleanup(window.close)

        source_image = QPixmap(str(LOGO_PATH))
        self.assertFalse(source_image.isNull())
        self.assertTrue(LOGO_PATH.is_file())
        self.assertFalse(window.windowIcon().isNull())
        self.assertIsNotNone(window.logo_label.pixmap())
        self.assertFalse(window.logo_label.pixmap().isNull())
        self.assertEqual(window.logo_label.pixmap().width(), 112)
        self.assertEqual(window.logo_label.pixmap().height(), 112)

    def test_spider_color_follows_state_and_is_accessible_decoration(self) -> None:
        from PySide6.QtGui import QColor, QImage

        def dominant(spider: object) -> QColor:
            image = QImage(spider.size(), QImage.Format.Format_ARGB32)
            image.fill(0)
            spider.render(image)
            # Pixels da pata direita do meio (sem fundo, sem corpo).
            colors = [
                image.pixelColor(x, y)
                for x in range(62, 77)
                for y in range(44, 60)
                if image.pixelColor(x, y).saturation() > 90
                and image.pixelColor(x, y).value() > 140
            ]
            self.assertTrue(colors, "nenhuma pata colorida encontrada")
            red = sum(c.red() for c in colors) / len(colors)
            green = sum(c.green() for c in colors) / len(colors)
            blue = sum(c.blue() for c in colors) / len(colors)
            return QColor(int(red), int(green), int(blue))

        window = GGuardWindow()
        self.addCleanup(window.close)
        spider = window.spider
        self.assertEqual(spider.size().width(), 96)
        self.assertEqual(spider.size().height(), 104)
        self.assertEqual(spider.accessibleName(), "Aranha decorativa do GGUARD")
        self.assertIn("não é um controle", spider.accessibleDescription())
        self.assertEqual(spider.state, "idle")
        self.assertFalse(spider._timer.isActive())

        spider.set_state("done")
        color = dominant(spider)
        self.assertGreater(color.green(), color.red() + 60)
        spider.set_state("suspicious")
        color = dominant(spider)
        self.assertGreater(color.red(), color.blue() + 100)
        self.assertGreater(color.green(), color.blue() + 40)
        spider.set_state("threat")
        color = dominant(spider)
        self.assertGreater(color.red(), color.green() + 120)
        self.assertTrue(spider._timer.isActive())

        spider.set_caution(True)
        self.assertEqual(spider.visible_state, "caution")
        self.assertIn("Atenção", spider.toolTip())
        spider.set_caution(False)
        self.assertEqual(spider.visible_state, "threat")
        spider.set_state("alert")
        self.assertEqual(spider.state, "threat")
        spider.set_state("cancelled")
        self.assertEqual(spider.state, "idle")

    def test_spider_turns_white_on_risky_selection(self) -> None:
        from gguard.models import FileScanResult, HeuristicFinding, ScanStatus

        window = GGuardWindow()
        self.addCleanup(window.close)
        safe = FileScanResult(Path("a.txt"), ScanStatus.UNCLASSIFIED, sha256="0" * 64)
        risky = FileScanResult(
            Path("a.pdf.exe"),
            ScanStatus.SUSPICIOUS,
            sha256="1" * 64,
            findings=(HeuristicFinding("extensao-dupla", "alta", "t", "d"),),
        )
        window.results.addItem(window._format_result(safe))
        window.results.addItem(window._format_result(risky))
        window.spider.set_state("suspicious")
        window.results.setCurrentRow(1)
        self.assertEqual(window.spider.visible_state, "caution")
        window.results.setCurrentRow(0)
        self.assertEqual(window.spider.visible_state, "suspicious")

    @unittest.skipUnless(sys.platform == "win32", "usa caminhos e regras do Windows")
    def test_long_path_and_progress_elide_without_overlapping_logo(self) -> None:
        window = GGuardWindow()
        self.addCleanup(window.close)
        window.show()

        file_name = "arquivo-final-1234567890.bin"
        long_path = "C:\\" + "\\".join(
            f"pasta-{index:02d}-" + ("x" * 36) for index in range(12)
        ) + "\\" + file_name
        window._set_path(long_path)
        window._active_engine = "clamav"
        window._on_engine_progress(f"Scanning {long_path}")
        self.app.processEvents()

        logo_rect = QRect(
            window.logo_label.mapTo(window.centralWidget(), QPoint(0, 0)),
            window.logo_label.size(),
        )
        for label in (window.path_label, window.status_label):
            self.assertIsInstance(label, ElidedLabel)
            self.assertEqual(
                label.sizePolicy().horizontalPolicy(),
                QSizePolicy.Policy.Ignored,
            )
            label_rect = QRect(
                label.mapTo(window.centralWidget(), QPoint(0, 0)),
                label.size(),
            )
            self.assertLessEqual(
                label_rect.right(),
                window.centralWidget().rect().right(),
            )
            self.assertFalse(
                label_rect.intersects(logo_rect),
                f"{label.objectName()} overlaps the logo",
            )
        badge_rect = QRect(
            window.selection_badge.mapTo(window.centralWidget(), QPoint(0, 0)),
            window.selection_badge.size(),
        )
        target_name_rect = QRect(
            window.target_name_label.mapTo(window.centralWidget(), QPoint(0, 0)),
            window.target_name_label.size(),
        )
        path_rect = QRect(
            window.path_label.mapTo(window.centralWidget(), QPoint(0, 0)),
            window.path_label.size(),
        )
        card_rect = QRect(
            window.target_card.mapTo(window.centralWidget(), QPoint(0, 0)),
            window.target_card.size(),
        )

        self.assertEqual(window.path_label.full_text, long_path)
        self.assertNotEqual(window.path_label.text(), long_path)
        self.assertEqual(window.path_label.full_text, long_path)
        self.assertIn(file_name, window.path_label.text())
        self.assertEqual(window.path_label.toolTip(), long_path)
        self.assertEqual(window.path_label.accessibleDescription(), long_path)
        self.assertEqual(window.target_name_label.full_text, file_name)
        self.assertEqual(window.target_name_label.toolTip(), long_path)
        self.assertIn(long_path, window.target_name_label.accessibleDescription())
        self.assertFalse(badge_rect.intersects(target_name_rect))
        self.assertFalse(target_name_rect.intersects(path_rect))
        self.assertLessEqual(path_rect.bottom(), card_rect.bottom())
        expected_status = f"ClamAV: Scanning {long_path}"
        self.assertNotEqual(window.status_label.text(), expected_status)
        self.assertIn(file_name, window.status_label.text())
        self.assertEqual(window.status_label.full_text, expected_status)
        self.assertEqual(
            window.status_label.toolTip(),
            expected_status,
        )
        self.assertEqual(
            window.status_label.accessibleDescription(),
            expected_status,
        )
        self.assertEqual(window.size().width(), 600)
        self.assertEqual(window.size().height(), 700)

    def test_clamav_status_and_investigation_footer_fit_compact_window(self) -> None:
        from gguard.clamav import ClamAVDatabaseInfo, ClamAVStatus
        from gguard.models import FileScanResult, ScanStatus

        window = GGuardWindow()
        self.addCleanup(window.close)
        window.show()
        window._set_path(
            "C:\\"
            + "\\".join(
                f"pasta-{index:02d}-" + ("x" * 36) for index in range(10)
            )
            + "\\base.ipak"
        )
        clamav_status = ClamAVStatus(
            executable="C:/ClamAV/clamscan.exe",
            engine_version="1.5.5",
            daily_version="28209",
            daily_build_time="12 Dec 2026 06:27 +0000",
            database_directory="C:/ClamAV/database",
            databases=tuple(
                ClamAVDatabaseInfo(
                    name,
                    version=f"version-{name}-" + ("9" * 30),
                    build_time=f"12 Dec 2026 06:27 +0000 ({'metadata-' * 8})",
                    source_path=f"C:/ClamAV/database/{name}.cvd",
                )
                for name in ("main", "daily", "bytecode")
            ),
        )
        window._clamav_status = clamav_status
        window.engine_selector.setCurrentIndex(1)
        window._active_engine = "clamav"
        window._on_engine_progress(
            "Scanning C:\\"
            + "\\".join(f"pasta-{index:02d}-" + ("x" * 36) for index in range(10))
            + "\\base.ipak"
        )
        result = FileScanResult(
            Path("C:/dados/base.ipak"),
            ScanStatus.ERROR,
            error="Can't get file status",
        )
        window._on_result(result)
        window.results.setCurrentRow(0)
        self.app.processEvents()

        central = window.centralWidget()

        def rect_in_central(widget) -> QRect:
            return QRect(widget.mapTo(central, QPoint(0, 0)), widget.size())

        logo_rect = rect_in_central(window.logo_label)
        status_rect = rect_in_central(window.status_label)
        engine_rect = rect_in_central(window.engine_status_label)
        list_rect = rect_in_central(window.results)
        investigate_rect = rect_in_central(window.investigate_button)
        disclaimer_rect = rect_in_central(window.disclaimer_label)

        self.assertEqual(window.size().width(), 600)
        self.assertEqual(window.size().height(), 700)
        self.assertTrue(window.engine_status_label.wordWrap())
        self.assertEqual(window.engine_status_label.height(), 48)
        self.assertIn("clamscan.exe", window.engine_status_label.toolTip())
        self.assertGreater(status_rect.top(), logo_rect.bottom())
        self.assertFalse(engine_rect.intersects(logo_rect))
        self.assertGreater(engine_rect.top(), status_rect.bottom())
        self.assertLessEqual(list_rect.bottom(), investigate_rect.top())
        self.assertLessEqual(investigate_rect.bottom(), disclaimer_rect.top())
        self.assertLessEqual(investigate_rect.height(), 27)
        self.assertTrue(window.investigate_button.isEnabled())
        self.assertLessEqual(disclaimer_rect.bottom(), central.rect().bottom())

    def test_small_typography_group_gets_an_additional_three_percent(self) -> None:
        previous_size = float(_scaled_font_px(10).removesuffix("px"))
        expected_size = f"{previous_size * 1.03:g}px"
        window = GGuardWindow()
        self.addCleanup(window.close)
        stylesheet = window.styleSheet()

        self.assertEqual(_small_font_px(10), expected_size)
        self.assertEqual(expected_size, "10.609px")
        self.assertIn(
            f"QLabel#muted {{ color: #a9cdbd; font-size: {expected_size}; }}",
            stylesheet,
        )
        self.assertIn(f"font-size: {expected_size}; font-weight: 600;", stylesheet)
        self.assertIn(
            f"QLabel#title {{ color: #f3fff9; "
            f"font-size: {_scaled_font_px(25)};",
            stylesheet,
        )

    def test_report_dialogs_use_dark_palette_and_legible_text(self) -> None:
        from PySide6.QtGui import QPalette
        from PySide6.QtWidgets import QMessageBox

        def luminance(color) -> float:
            channels = []
            for value in (color.red(), color.green(), color.blue()):
                normalized = value / 255
                channels.append(
                    normalized / 12.92
                    if normalized <= 0.04045
                    else ((normalized + 0.055) / 1.055) ** 2.4
                )
            return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]

        def contrast_ratio(first, second) -> float:
            light, dark = sorted((luminance(first), luminance(second)), reverse=True)
            return (light + 0.05) / (dark + 0.05)

        window = GGuardWindow()
        self.addCleanup(window.close)
        dialogs = (
            _create_themed_message_box(
                window,
                "Confirmar substituição",
                "Deseja substituir?",
                QMessageBox.Icon.Question,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            ),
            _create_themed_message_box(
                window,
                "Relatório salvo",
                "Relatório JSON salvo localmente.",
                QMessageBox.Icon.Information,
            ),
            _create_themed_message_box(
                window,
                "Falha ao salvar relatório",
                "Falha de escrita.",
                QMessageBox.Icon.Warning,
            ),
        )
        for dialog in dialogs:
            self.addCleanup(dialog.close)
            palette = dialog.palette()
            background = palette.color(QPalette.ColorRole.Window)
            text = palette.color(QPalette.ColorRole.WindowText)
            button_background = palette.color(QPalette.ColorRole.Button)
            button_text = palette.color(QPalette.ColorRole.ButtonText)

            self.assertEqual(background.name(), "#04120d")
            self.assertGreater(contrast_ratio(text, background), 7)
            self.assertGreater(contrast_ratio(button_text, button_background), 7)
            self.assertIn("QMessageBox QLabel { color: #eaf1f8;", dialog.styleSheet())
            self.assertNotEqual(dialog.text(), "")

        question = dialogs[0]
        self.assertEqual(
            question.button(QMessageBox.StandardButton.Yes).text(),
            "Sim",
        )
        self.assertEqual(
            question.button(QMessageBox.StandardButton.No).text(),
            "Não",
        )

    def test_results_show_distinct_classifications(self) -> None:
        from gguard.models import FileScanResult, ScanStatus
        from gguard.signatures import SignatureRecord

        samples = (
            FileScanResult(
                Path("sample.bin"),
                ScanStatus.MATCH,
                signature_name="Teste",
                signature=SignatureRecord(
                    identifier="test-family",
                    name="Teste",
                    description="Descrição para teste",
                    source="Fixture unitária",
                    sha256=("a" * 64,),
                    reviewed_at="2026-11-30",
                    revision=2,
                    source_url="https://example.org/test",
                ),
            ),
            FileScanResult(Path("notes.txt"), ScanStatus.UNCLASSIFIED),
            FileScanResult(Path("broken.dat"), ScanStatus.ERROR, error="sem acesso"),
        )
        entries = [GGuardWindow._format_result(sample) for sample in samples]

        self.assertIn("CORRESPONDÊNCIA", entries[0].text())
        self.assertIn("test-family", entries[0].text())
        self.assertIn("Descrição para teste", entries[0].toolTip())
        self.assertIn("Fixture unitária", entries[0].toolTip())
        self.assertIn("https://example.org/test", entries[0].toolTip())
        self.assertIn("NÃO CLASSIFICADO", entries[1].text())
        self.assertIn("ERRO", entries[2].text())

    def test_investigation_explains_clamav_file_status_error_and_keeps_raw_message(self) -> None:
        from gguard.models import FileScanResult, ScanStatus

        technical_message = (
            "Can't get file status for C:\\dados\\base.ipak: Permission denied"
        )
        result = FileScanResult(
            Path("C:/dados/base.ipak"),
            ScanStatus.ERROR,
            error=technical_message,
        )

        details = GGuardWindow._investigation_details(result, "clamav")

        self.assertIn("base.ipak", details)
        self.assertIn("C:\\dados\\base.ipak", details)
        self.assertIn("ClamAV local (clamscan)", details)
        self.assertIn("Mensagem técnica original: " + technical_message, details)
        self.assertIn("movido/renomeado ou alterado", details)
        self.assertIn("permissão de leitura", details)
        self.assertIn("Não eleve privilégios indiscriminadamente", details)
        self.assertIn("crie exclusões", details)
        self.assertIn("não foi classificado como limpo", details)

    def test_investigation_explains_detection_without_claiming_confirmation(self) -> None:
        from gguard.models import FileScanResult, ScanStatus
        from gguard.signatures import SignatureRecord

        result = FileScanResult(
            Path("C:/quarentena/suspeito.bin"),
            ScanStatus.MATCH,
            signature_name="Trojan.Example",
            signature=SignatureRecord(
                identifier="fixture-detection",
                name="Trojan.Example",
                description="Assinatura fictícia usada em teste.",
                source="Fixture unitária",
                sha256=("a" * 64,),
                reviewed_at="2026-12-01",
                revision=1,
            ),
        )

        details = GGuardWindow._investigation_details(result, "clamav")

        self.assertIn("ClamAV local (clamscan)", details)
        self.assertIn("Trojan.Example", details)
        self.assertIn("não é confirmação independente", details)
        self.assertIn("Não abra nem execute", details)
        self.assertIn("ferramenta de segurança confiável", details)
        self.assertIn("Não desative o Microsoft Defender", details)
        self.assertIn("não baixe cópias", details)
        self.assertIn("O GGUARD não altera, apaga nem coloca arquivos em quarentena", details)

    def test_investigation_preserves_full_long_path_in_dialog_content(self) -> None:
        from PySide6.QtCore import Qt

        from gguard.models import FileScanResult, ScanStatus

        long_path = Path(
            "C:/"
            + "/".join(f"diretorio-{index}-" + ("x" * 40) for index in range(10))
            + "/base.ipak"
        )
        result = FileScanResult(
            long_path,
            ScanStatus.ERROR,
            error="Can't get file status",
        )
        window = GGuardWindow()
        self.addCleanup(window.close)
        window._active_engine = "clamav"
        item = GGuardWindow._format_result(result)
        window.results.addItem(item)
        window.results.setCurrentItem(item)

        self.assertTrue(window.investigate_button.isEnabled())
        self.assertEqual(item.data(Qt.ItemDataRole.UserRole + 1), result)
        self.assertIn(str(long_path), GGuardWindow._investigation_details(result, "clamav"))

    def test_investigate_action_opens_accessible_details_dialog(self) -> None:
        from PySide6.QtWidgets import QTextBrowser

        from gguard.models import FileScanResult, ScanStatus

        result = FileScanResult(
            Path("C:/dados/base.ipak"),
            ScanStatus.ERROR,
            error="Can't get file status",
        )
        window = GGuardWindow()
        self.addCleanup(window.close)
        window._active_engine = "clamav"
        window.results.addItem(GGuardWindow._format_result(result))
        window.results.setCurrentRow(0)
        captured: dict[str, str] = {}

        def capture_dialog(dialog) -> int:
            details = dialog.findChild(QTextBrowser, "investigationDetails")
            self.assertIsNotNone(details)
            captured["text"] = details.toPlainText()
            captured["name"] = details.accessibleName()
            return 0

        with patch("gguard.gui.QDialog.exec", new=capture_dialog):
            window.investigate_button.click()

        self.assertIn("Can't get file status", captured["text"])
        self.assertEqual(captured["name"], "Detalhes da investigação do resultado")

    def test_unclassified_result_does_not_enable_investigation_action(self) -> None:
        from gguard.models import FileScanResult, ScanStatus

        window = GGuardWindow()
        self.addCleanup(window.close)
        item = GGuardWindow._format_result(
            FileScanResult(Path("desconhecido.bin"), ScanStatus.UNCLASSIFIED)
        )
        window.results.addItem(item)
        window.results.setCurrentItem(item)

        self.assertFalse(window.investigate_button.isEnabled())

    def test_selected_file_is_scanned_off_the_ui_thread(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "amostra.txt"
            target.write_text("conteúdo para análise", encoding="utf-8")
            window = GGuardWindow()
            self.addCleanup(window.close)
            window._set_path(str(target))
            window._start_scan()

            event_loop = QEventLoop()
            poller = QTimer()
            poller.setInterval(10)

            def quit_when_finished() -> None:
                if window.scan_button.isEnabled():
                    event_loop.quit()

            poller.timeout.connect(quit_when_finished)
            poller.start()
            QTimer.singleShot(5000, event_loop.quit)
            event_loop.exec()
            poller.stop()
            if window._thread is not None:
                self.assertTrue(window._thread.wait(5000))
            self.app.processEvents()

            self.assertEqual(window.results.count(), 1)
            self.assertIn("NÃO CLASSIFICADO", window.results.item(0).text())
            self.assertIn("Análise concluída", window.status_label.full_text)
            self.assertTrue(window.scan_button.isEnabled())

    def test_clamav_engine_selection_is_explicit_and_runs_in_worker(self) -> None:
        from unittest.mock import Mock

        from gguard.clamav import ClamAVStatus
        from gguard.models import FileScanResult, ScanReport, ScanStatus

        target = Path(tempfile.gettempdir()) / "clamav-fixture.txt"
        report = ScanReport(
            results=[FileScanResult(target, ScanStatus.CLEAN)],
            target=target,
            engine="clamav",
            engine_executable="fake-clamscan",
            engine_exit_code=0,
        )
        clam_scan = Mock(
            side_effect=lambda path, on_result, cancel_event, executable, on_progress: (
                on_result(report.results[0]),
                report,
            )[1]
        )
        sha_scan = Mock()
        window = GGuardWindow()
        self.addCleanup(window.close)
        window._clamav_executable = "C:/ClamAV/clamscan.exe"
        window._set_path(str(target))

        with (
            patch("gguard.gui.scan_with_clamav", clam_scan),
            patch("gguard.gui.scan_path", sha_scan),
            patch(
                "gguard.gui.inspect_clamav",
                return_value=ClamAVStatus(
                    executable="fake-clamscan",
                    engine_version="1.5.5",
                    daily_version="28209",
                    daily_build_time="12 Dec 2026",
                    database_directory=None,
                    databases=(),
                ),
            ),
        ):
            window.engine_selector.setCurrentIndex(1)
            self._wait_for_clamav_status(window)
            window._start_scan()

            event_loop = QEventLoop()
            poller = QTimer()
            poller.setInterval(10)

            def quit_when_finished() -> None:
                if window.scan_button.isEnabled():
                    event_loop.quit()

            poller.timeout.connect(quit_when_finished)
            poller.start()
            QTimer.singleShot(5000, event_loop.quit)
            event_loop.exec()
            poller.stop()
            if window._thread is not None:
                self.assertTrue(window._thread.wait(5000))
            self.app.processEvents()

        clam_scan.assert_called_once()
        self.assertEqual(
            clam_scan.call_args.kwargs["executable"],
            "C:/ClamAV/clamscan.exe",
        )
        sha_scan.assert_not_called()
        self.assertIn("SEM DETECÇÃO CLAMAV", window.results.item(0).text())
        self.assertIn("não prova que", window.results.item(0).toolTip())
        self.assertIn("não foi verificada", window.status_label.full_text)

    def test_selected_clamav_path_persists_and_is_used_for_status(self) -> None:
        from gguard.clamav import ClamAVStatus

        with tempfile.TemporaryDirectory() as temp_dir:
            settings_file = Path(temp_dir) / "settings.ini"
            executable = Path(temp_dir) / "clamscan.exe"
            executable.write_text("local fixture", encoding="utf-8")
            settings = QSettings(str(settings_file), QSettings.Format.IniFormat)
            window = GGuardWindow(settings)
            self.addCleanup(window.close)

            with patch(
                "gguard.gui.QFileDialog.getOpenFileName",
                return_value=(str(executable), "ClamAV"),
            ) as file_dialog:
                window._choose_clamav_executable()

            expected_path = str(executable.resolve())
            self.assertEqual(file_dialog.call_args.args[2], str(Path.home()))
            self.assertEqual(
                settings.value(GGuardWindow.CLAMAV_SETTINGS_KEY),
                expected_path,
            )
            reopened = GGuardWindow(settings)
            self.addCleanup(reopened.close)
            self.assertEqual(reopened._clamav_executable, expected_path)
            with patch(
                "gguard.gui.inspect_clamav",
                return_value=ClamAVStatus(
                    executable=expected_path,
                    engine_version="1.5.5",
                    daily_version=None,
                    daily_build_time=None,
                    database_directory=None,
                    databases=(),
                ),
            ) as inspect:
                window.engine_selector.setCurrentIndex(1)
                self._wait_for_clamav_status(window)
            inspect.assert_called_once_with(expected_path)

            with patch(
                "gguard.gui.inspect_clamav",
                return_value=ClamAVStatus(
                    executable="PATH lookup",
                    engine_version="1.5.5",
                    daily_version=None,
                    daily_build_time=None,
                    database_directory=None,
                    databases=(),
                ),
            ) as inspect:
                window._use_automatic_clamav()
                self._wait_for_clamav_status(window)
            inspect.assert_called_once_with(None)
            self.assertIsNone(settings.value(GGuardWindow.CLAMAV_SETTINGS_KEY))

    def test_clamav_status_shows_engine_and_database_metadata(self) -> None:
        from gguard.clamav import ClamAVDatabaseInfo, ClamAVStatus
        window = GGuardWindow()
        self.addCleanup(window.close)
        status = ClamAVStatus(
            executable="E:/ClamAV/clamscan.exe",
            engine_version="1.5.5",
            daily_version="28209",
            daily_build_time="Sat Dec 12 03:27:29 2026",
            database_directory="E:/ClamAV/database",
            databases=(
                ClamAVDatabaseInfo("main", "63", "16 Dec 2025 23:18 +0000"),
                ClamAVDatabaseInfo("daily", "28209", "12 Dec 2026 06:27 +0000"),
                ClamAVDatabaseInfo("bytecode", "339", "11 Sep 2025 08:29 -0400"),
            ),
        )

        with (
            patch("gguard.gui.inspect_clamav", return_value=status),
            patch(
                "gguard.gui.database_age_label",
                side_effect=lambda value: (
                    "há 2 dias" if value else "idade desconhecida"
                ),
            ),
        ):
            window.engine_selector.setCurrentIndex(1)
            self._wait_for_clamav_status(window)

        text = window.engine_status_label.toolTip()
        self.assertIn("ClamAV 1.5.5", text)
        self.assertIn("28209", text)
        self.assertIn("main 63", text)
        self.assertIn("bytecode 339", text)
        self.assertIn("idade do metadado: há 2 dias", text)
        self.assertIn("atualidade não confirmada", text)

    def test_clamav_unavailable_shows_unknown_versions_and_no_fallback(self) -> None:
        from gguard.clamav import ClamAVStatus

        window = GGuardWindow()
        self.addCleanup(window.close)
        window.show()
        unavailable = ClamAVStatus(
            executable=None,
            engine_version=None,
            daily_version=None,
            daily_build_time=None,
            database_directory=None,
            databases=(),
            diagnostics=("ClamAV não disponível",),
        )
        with patch("gguard.gui.inspect_clamav", return_value=unavailable):
            window.engine_selector.setCurrentIndex(1)
            self._wait_for_clamav_status(window)

        self.assertEqual(window.engine_selector.currentData(), "clamav")
        self.assertIn("ClamAV indisponível", window.engine_status_label.text())
        self.assertIn("não configura o executável", window.engine_status_label.text())
        self.assertIn("Clique em Definir…", window.engine_status_label.text())
        self.assertIn("clamscan.exe", window.engine_status_label.text())
        self.assertEqual(window.engine_status_label.height(), 48)
        # Tolerância de 2 px: a mesma fonte renderiza 1 px maior em alguns sistemas.
        self.assertLessEqual(
            window.engine_status_label.heightForWidth(
                window.engine_status_label.width()
            ),
            window.engine_status_label.height() + 2,
        )
        central = window.centralWidget()
        logo_rect = QRect(
            window.logo_label.mapTo(central, QPoint(0, 0)),
            window.logo_label.size(),
        )
        status_rect = QRect(
            window.engine_status_label.mapTo(central, QPoint(0, 0)),
            window.engine_status_label.size(),
        )
        self.assertGreater(status_rect.top(), logo_rect.bottom())
        self.assertFalse(status_rect.intersects(logo_rect))
        self.assertIn(
            "não foi possível determinar",
            window.engine_status_label.toolTip(),
        )
        self.assertIn(
            "não muda automaticamente",
            window.engine_status_label.toolTip(),
        )

    def test_clamav_metadata_is_refreshed_when_reselected(self) -> None:
        from unittest.mock import Mock

        from gguard.clamav import ClamAVStatus

        statuses = (
            ClamAVStatus(
                executable="fake-clamscan",
                engine_version="1.5.5",
                daily_version="28209",
                daily_build_time="first",
                database_directory=None,
                databases=(),
            ),
            ClamAVStatus(
                executable="fake-clamscan",
                engine_version="1.5.5",
                daily_version="28210",
                daily_build_time="second",
                database_directory=None,
                databases=(),
            ),
        )
        inspect = Mock(side_effect=statuses)
        window = GGuardWindow()
        self.addCleanup(window.close)

        with patch("gguard.gui.inspect_clamav", inspect):
            window.engine_selector.setCurrentIndex(1)
            self._wait_for_clamav_status(window)
            self.assertIn("28209", window.engine_status_label.text())
            window.engine_selector.setCurrentIndex(0)
            window.engine_selector.setCurrentIndex(1)
            self._wait_for_clamav_status(window)

        self.assertEqual(inspect.call_count, 2)
        self.assertIn("28210", window.engine_status_label.text())

    def _wait_for_clamav_status(self, window) -> None:
        event_loop = QEventLoop()
        poller = QTimer()
        poller.setInterval(10)

        def finish_when_ready() -> None:
            if window._clamav_status_thread is None:
                event_loop.quit()

        poller.timeout.connect(finish_when_ready)
        poller.start()
        QTimer.singleShot(5000, event_loop.quit)
        event_loop.exec()
        poller.stop()
        self.app.processEvents()

    def test_cancel_button_preserves_partial_results_and_marks_scan_incomplete(self) -> None:
        from gguard.models import FileScanResult, ScanReport, ScanStatus

        started = threading.Event()
        partial_result = FileScanResult(
            Path("checked.txt"),
            ScanStatus.UNCLASSIFIED,
            sha256="a" * 64,
        )

        def wait_for_cancel(path, signatures, on_result, cancel_event, **_options):
            on_result(partial_result)
            started.set()
            cancel_event.wait(3)
            return ScanReport(results=[partial_result], cancelled=cancel_event.is_set())

        window = GGuardWindow()
        self.addCleanup(window.close)

        def stop_worker() -> None:
            if window._thread is not None and window._thread.isRunning():
                window._cancel_scan()
                window._thread.wait(5000)
            self.app.processEvents()

        self.addCleanup(stop_worker)
        window.show()
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "target.txt"
            target.write_text("conteudo", encoding="utf-8")
            window._set_path(str(target))
            with patch("gguard.gui.scan_path", side_effect=wait_for_cancel):
                window._start_scan()
                self.assertTrue(started.wait(2))
                self.assertTrue(window.cancel_button.isVisible())
                window._cancel_scan()
                self.assertTrue(window._cancel_requested)

                event_loop = QEventLoop()
                poller = QTimer()
                poller.setInterval(10)

                def quit_when_finished() -> None:
                    if window.scan_button.isEnabled():
                        event_loop.quit()

                poller.timeout.connect(quit_when_finished)
                poller.start()
                QTimer.singleShot(5000, event_loop.quit)
                event_loop.exec()
                poller.stop()
                self.app.processEvents()

        self.assertEqual(window.results.count(), 1)
        self.assertIn("interrompida", window.status_label.full_text.lower())
        self.assertIn("parcial", window.status_label.full_text.lower())
        self.assertIn("1 analisado", window.summary_label.full_text)
        self.assertTrue(window.scan_button.isEnabled())

    def test_demo_button_displays_fixture_as_demonstration(self) -> None:
        from gguard.cli import DEFAULT_SIGNATURES

        database_before = DEFAULT_SIGNATURES.read_bytes()
        window = GGuardWindow()
        self.addCleanup(window.close)
        window.show()
        window.demo_button.click()

        event_loop = QEventLoop()
        poller = QTimer()
        poller.setInterval(10)

        def quit_when_finished() -> None:
            if window.demo_button.isEnabled():
                event_loop.quit()

        poller.timeout.connect(quit_when_finished)
        poller.start()
        QTimer.singleShot(5000, event_loop.quit)
        event_loop.exec()
        poller.stop()
        self.app.processEvents()

        self.assertEqual(window.results.count(), 1)
        self.assertIn("DEMONSTRAÇÃO", window.results.item(0).text())
        self.assertIn("não representa detecção de malware", window.results.item(0).toolTip())
        self.assertIn("Não é detecção de malware", window.status_label.full_text)
        self.assertEqual(DEFAULT_SIGNATURES.read_bytes(), database_before)

    def test_save_report_button_exports_to_user_selected_path(self) -> None:
        import json

        from gguard.models import FileScanResult, ScanReport, ScanStatus

        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "alvo.txt"
            report_path = Path(temp_dir) / "relatorio.json"
            window = GGuardWindow()
            self.addCleanup(window.close)
            report = ScanReport(
                results=[
                    FileScanResult(target, ScanStatus.UNCLASSIFIED, sha256="e" * 64)
                ],
                target=target,
            )
            window._on_finished(report, None)
            self.assertTrue(window.save_report_button.isEnabled())

            with (
                patch(
                    "gguard.gui.QFileDialog.getSaveFileName",
                    return_value=(str(report_path), "Relatório JSON (*.json)"),
                ),
                patch("gguard.gui._show_themed_message") as show_information,
            ):
                window.save_report_button.click()

            payload = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["target"], str(target))
            self.assertEqual(payload["results"][0]["sha256"], "e" * 64)
            show_information.assert_called_once()

    def test_imported_report_shows_only_match_and_error_for_existing_investigation(self) -> None:
        from PySide6.QtGui import QFontMetrics
        from PySide6.QtWidgets import QDialog, QTextBrowser

        from gguard.models import FileScanResult, ScanReport, ScanStatus
        from gguard.reporting import save_report_json
        from gguard.signatures import SignatureRecord

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            signature = SignatureRecord(
                identifier="fixture-detection",
                name="Detecção importada",
                description="Descrição de fixture",
                source="Teste local",
                sha256=("a" * 64,),
                reviewed_at="2026-12-01",
                revision=1,
            )
            report_path = root / "analysis.json"
            save_report_json(
                ScanReport(
                    results=[
                        FileScanResult(
                            root / "status-error.ipak",
                            ScanStatus.ERROR,
                            error="Can't get file status",
                        ),
                        FileScanResult(
                            root / "signature-match.bin",
                            ScanStatus.MATCH,
                            sha256="a" * 64,
                            signature_name=signature.name,
                            signature=signature,
                        ),
                        FileScanResult(
                            root / "not-classified.txt",
                            ScanStatus.UNCLASSIFIED,
                            sha256="b" * 64,
                        ),
                        FileScanResult(root / "no-detection.txt", ScanStatus.CLEAN),
                    ],
                    target=root,
                    engine="clamav",
                ),
                report_path,
            )
            window = GGuardWindow()
            self.addCleanup(window.close)
            window.show()
            with patch(
                "gguard.gui.QFileDialog.getOpenFileName",
                return_value=(str(report_path), "Relatório JSON (*.json)"),
            ):
                window.open_report_button.click()

            self.assertEqual(window.results.count(), 2)
            self.assertIn("ERRO", window.results.item(0).text())
            self.assertIn("CORRESPONDÊNCIA", window.results.item(1).text())
            self.assertIn("4 itens", window.summary_label.full_text)
            self.assertIn("det. 1", window.summary_label.full_text)
            self.assertIn("1 sem detecção", window.summary_label.toolTip())
            self.assertIn("1 não classificados", window.summary_label.toolTip())
            self.assertIn("2 erro(s)/correspondência(s)", window.status_label.text())
            self.assertEqual(window.size().width(), 600)
            self.assertEqual(window.size().height(), 700)
            self.assertLessEqual(
                QFontMetrics(window.summary_label.font()).horizontalAdvance(
                    window.summary_label.text()
                ),
                window.summary_label.width(),
            )
            open_rect = QRect(
                window.open_report_button.mapTo(window.centralWidget(), QPoint(0, 0)),
                window.open_report_button.size(),
            )
            save_rect = QRect(
                window.save_report_button.mapTo(window.centralWidget(), QPoint(0, 0)),
                window.save_report_button.size(),
            )
            self.assertFalse(open_rect.intersects(save_rect))
            self.assertEqual(window._active_engine, "clamav")
            self.assertFalse(window.save_report_button.isEnabled())
            self.assertNotIn(
                "not-classified.txt",
                "\n".join(
                    window.results.item(index).text()
                    for index in range(window.results.count())
                ),
            )
            self.assertNotIn(
                str(root / "status-error.ipak"),
                window.status_label.full_text,
            )

            captured_details = []

            def capture_dialog(dialog):
                browser = dialog.findChild(QTextBrowser, "investigationDetails")
                captured_details.append(browser.toPlainText())
                return QDialog.DialogCode.Accepted

            with patch("gguard.gui.QDialog.exec", new=capture_dialog):
                window.results.setCurrentRow(0)
                window._investigate_selected_result()
                window.results.setCurrentRow(1)
                window._investigate_selected_result()

            self.assertIn("Can't get file status", captured_details[0])
            self.assertIn("Causas possíveis", captured_details[0])
            self.assertIn("Detecção importada", captured_details[1])
            self.assertIn("não é confirmação", captured_details[1])

    def test_import_rejects_unsupported_report_without_replacing_current_results(self) -> None:
        import json

        from gguard.models import FileScanResult, ScanStatus

        with tempfile.TemporaryDirectory() as temp_dir:
            report_path = Path(temp_dir) / "unknown-version.json"
            report_path.write_text(
                json.dumps({"schema_version": 99}),
                encoding="utf-8",
            )
            window = GGuardWindow()
            self.addCleanup(window.close)
            existing = FileScanResult(Path("existing-error.txt"), ScanStatus.ERROR, error="error")
            window.results.addItem(window._format_result(existing))
            window.summary_label.setText("Resultados atuais")
            with (
                patch(
                    "gguard.gui.QFileDialog.getOpenFileName",
                    return_value=(str(report_path), "Relatório JSON (*.json)"),
                ),
                patch("gguard.gui._show_themed_message") as show_error,
            ):
                window.open_report_button.click()

            self.assertEqual(window.results.count(), 1)
            self.assertEqual(window.summary_label.text(), "Resultados atuais")
            show_error.assert_called_once()
            self.assertIn("versão", show_error.call_args.args[2])

    def test_save_report_button_does_not_write_until_path_is_selected(self) -> None:
        from gguard.models import ScanReport

        with tempfile.TemporaryDirectory() as temp_dir:
            window = GGuardWindow()
            self.addCleanup(window.close)
            window._on_finished(ScanReport(target=Path(temp_dir)), None)

            with patch("gguard.gui.QFileDialog.getSaveFileName", return_value=("", "")):
                window.save_report_button.click()

            self.assertEqual(list(Path(temp_dir).iterdir()), [])

    def test_save_report_button_asks_before_replacing_existing_file(self) -> None:
        from PySide6.QtWidgets import QMessageBox

        from gguard.models import ScanReport

        window = GGuardWindow()
        self.addCleanup(window.close)
        window._on_finished(ScanReport(), None)
        with tempfile.TemporaryDirectory() as temp_dir:
            report_path = Path(temp_dir) / "existing.json"
            report_path.write_text("preservar", encoding="utf-8")
            with (
                patch(
                    "gguard.gui.QFileDialog.getSaveFileName",
                    return_value=(str(report_path), "Relatório JSON (*.json)"),
                ),
                patch(
                    "gguard.gui._show_themed_message",
                    return_value=QMessageBox.StandardButton.No,
                ) as ask_confirmation,
            ):
                window.save_report_button.click()

            ask_confirmation.assert_called_once()
            self.assertEqual(report_path.read_text(encoding="utf-8"), "preservar")



@unittest.skipIf(QApplication is None, "PySide6 não está instalado")
class GuardGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def _window(self, temp_dir: str) -> "GGuardWindow":
        settings = QSettings(
            str(Path(temp_dir) / "settings.ini"), QSettings.Format.IniFormat
        )
        window = GGuardWindow(settings, enable_tray=False)
        self.addCleanup(window.close)
        return window

    def test_guard_starts_and_stops_with_saved_folders(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            watched = Path(temp_dir) / "vigiada"
            watched.mkdir()
            window = self._window(temp_dir)
            window._save_guard_folders([watched])
            self.assertEqual(window.guard_badge.text(), "DESLIGADA")

            self.assertTrue(window.start_guard())
            self.addCleanup(window.stop_guard, remember=False)
            self.assertTrue(window.guard_running)
            self.assertEqual(window.guard_badge.text(), "ATIVA")
            self.assertEqual(window.guard_toggle_button.text(), "Desligar guarda")
            self.assertTrue(window.guard_enabled_in_settings())
            self.assertIn("vigiada", window.guard_status_label.full_text)

            window.stop_guard()
            self.assertFalse(window.guard_running)
            self.assertEqual(window.guard_badge.text(), "DESLIGADA")
            self.assertFalse(window.guard_enabled_in_settings())

    def test_guard_without_valid_folder_explains_problem(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            window = self._window(temp_dir)
            window._save_guard_folders([Path(temp_dir) / "nao-existe"])
            window._settings.setValue("guard/removable", False)
            self.assertFalse(window.start_guard())
            self.assertIn("Nenhuma pasta válida", window.guard_status_label.full_text)

    def test_guard_detection_updates_status_and_history(self) -> None:
        from datetime import datetime

        from gguard.guard import GuardEvent
        from gguard.models import FileScanResult, ScanStatus

        with tempfile.TemporaryDirectory() as temp_dir:
            window = self._window(temp_dir)
            event = GuardEvent(
                timestamp=datetime.now(),
                result=FileScanResult(
                    path=Path(temp_dir) / "suspeito.exe",
                    status=ScanStatus.MATCH,
                    sha256="0" * 64,
                    signature_name="Assinatura de teste",
                ),
            )
            with patch("gguard.gui._show_themed_message") as message:
                window._on_guard_event(event)
            message.assert_called_once()
            self.assertIn("suspeito.exe", window.status_label.full_text)
            self.assertEqual(window._guard_history, [event])
            self.assertEqual(window.results.count(), 0)


@unittest.skipIf(QApplication is None, "PySide6 não está instalado")
class QuarantineGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_isolate_selected_result_after_confirmation(self) -> None:
        from PySide6.QtWidgets import QMessageBox

        from gguard.models import FileScanResult, HeuristicFinding, ScanStatus
        from gguard.quarantine import Quarantine

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            target = root / "boleto.pdf.exe"
            target.write_bytes(b"x")
            settings = QSettings(str(root / "s.ini"), QSettings.Format.IniFormat)
            window = GGuardWindow(settings, enable_tray=False)
            self.addCleanup(window.close)
            window._quarantine = Quarantine(root / "q")
            result = FileScanResult(
                target,
                ScanStatus.SUSPICIOUS,
                sha256="0" * 64,
                findings=(HeuristicFinding("extensao-dupla", "alta", "Extensão dupla", "d"),),
            )
            window.results.addItem(window._format_result(result))
            window.results.setCurrentRow(0)
            self.assertTrue(window.isolate_button.isEnabled())

            with patch(
                "gguard.gui._show_themed_message",
                return_value=QMessageBox.StandardButton.No,
            ):
                window._isolate_selected_result()
            self.assertTrue(target.exists())

            with patch(
                "gguard.gui._show_themed_message",
                return_value=QMessageBox.StandardButton.Yes,
            ):
                window._isolate_selected_result()
            self.assertFalse(target.exists())
            self.assertEqual(len(window._quarantine.entries()), 1)
            self.assertIn("ISOLADO", window.results.item(0).text())
            self.assertFalse(window.isolate_button.isEnabled())

    def test_quarantine_dialog_restores_and_trusts(self) -> None:
        from PySide6.QtWidgets import QMessageBox

        from gguard.gui import QuarantineDialog
        from gguard.quarantine import Quarantine, TrustedHashes

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            target = root / "x.hta"
            target.write_bytes(b"conteudo")
            quarantine = Quarantine(root / "q")
            entry = quarantine.isolate(target, "Suspeito: teste")
            trusted = TrustedHashes(root / "t.json")
            settings = QSettings(str(root / "s.ini"), QSettings.Format.IniFormat)
            window = GGuardWindow(settings, enable_tray=False)
            self.addCleanup(window.close)
            dialog = QuarantineDialog(window, quarantine, trusted)
            self.assertEqual(dialog.entry_list.count(), 1)
            dialog.entry_list.setCurrentRow(0)
            self.assertTrue(dialog.restore_button.isEnabled())
            with patch(
                "gguard.gui._show_themed_message",
                return_value=QMessageBox.StandardButton.Yes,
            ):
                dialog._restore_selected()
            self.assertEqual(target.read_bytes(), b"conteudo")
            self.assertTrue(trusted.contains(entry.sha256))
            self.assertFalse(dialog.restore_button.isEnabled())


@unittest.skipIf(QApplication is None, "PySide6 não está instalado")
class SpiderResolutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_spider_goes_green_after_guard_alerts_are_isolated(self) -> None:
        from datetime import datetime

        from PySide6.QtWidgets import QMessageBox

        from gguard.guard import GuardEvent
        from gguard.models import FileScanResult, HeuristicFinding, ScanStatus
        from gguard.quarantine import Quarantine, TrustedHashes

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            files = [root / "KMSpico Activator.exe", root / "AnyDesk.lnk"]
            for index, path in enumerate(files):
                path.write_bytes(bytes([index + 1]))
            window = GGuardWindow(
                QSettings(str(root / "s.ini"), QSettings.Format.IniFormat), enable_tray=False
            )
            self.addCleanup(window.close)
            window._quarantine = Quarantine(root / "q")
            window._trusted = TrustedHashes(root / "t.json")
            finding = HeuristicFinding("nome-suspeito", "alta", "t", "d")
            for index, path in enumerate(files):
                event = GuardEvent(
                    datetime.now(),
                    FileScanResult(
                        path, ScanStatus.SUSPICIOUS, sha256=str(index) * 64, findings=(finding,)
                    ),
                    source="inicial",
                )
                window._on_guard_event(event)
            self.assertEqual(window.spider.state, "suspicious")

            with patch(
                "gguard.gui._show_themed_message",
                return_value=QMessageBox.StandardButton.Yes,
            ):
                window.isolate_file(files[0], "teste")
                self.assertEqual(window.spider.state, "suspicious")  # AnyDesk ainda está lá
                window.isolate_file(files[1], "teste")
            self.assertEqual(window.spider.state, "done")


@unittest.skipIf(QApplication is None, "PySide6 não está instalado")
@unittest.skipIf(os.environ.get("GGUARD_SKIP_PROCESS_TESTS") == "1", "sem subprocessos")
class ServiceModeGuiTests(unittest.TestCase):
    """Janela como cliente do serviço real, em outro processo."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def pump(self, predicate, timeout=30.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.app.processEvents()
            if predicate():
                return True
            time.sleep(0.05)
        return predicate()

    def test_panel_closes_guard_keeps_running_and_panel_reattaches(self) -> None:
        from gguard.service import InstanceLock, ServicePaths, is_locked

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            watched = root / "Downloads"
            watched.mkdir()
            data = root / "dados"
            paths = ServicePaths(data)
            panel_lock = InstanceLock(paths.panel_lock)
            self.assertTrue(panel_lock.acquire())
            with patch.dict(os.environ, {"GGUARD_DATA_DIR": str(data)}):
                settings = QSettings(str(root / "s.ini"), QSettings.Format.IniFormat)
                settings.setValue("guard/folders", [str(watched)])
                settings.setValue("guard/removable", False)
                window = GGuardWindow(settings, enable_tray=False, use_service=True)
                self.assertTrue(window.start_guard())
                service_process = getattr(window._guard, "_process", None)
                try:
                    self.assertTrue(window.guard_running)
                    self.assertEqual(window.guard_badge.text(), "ATIVA")
                    (watched / "free_robux.exe").write_bytes(b"x")
                    with patch("gguard.gui._show_themed_message"):
                        self.assertTrue(self.pump(lambda: bool(window._guard_history)))
                    self.assertTrue(window._guard_history[-1].is_suspicious)
                    self.assertEqual(window.spider.state, "suspicious")

                    window.close()  # fecha o painel…
                    self.assertTrue(is_locked(paths.lock))  # …a guarda continua

                    reopened = GGuardWindow(settings, enable_tray=False, use_service=True)
                    self.addCleanup(reopened.close)
                    self.assertTrue(reopened.attach_to_running_service())
                    self.assertEqual(reopened.guard_badge.text(), "ATIVA")
                    # O alerta já visto não é repetido ao reabrir.
                    self.assertEqual(reopened._guard_history, [])
                    reopened.stop_guard()
                    self.assertFalse(is_locked(paths.lock))
                finally:
                    if is_locked(paths.lock):
                        paths.command.write_text('{"id": "x", "acao": "parar"}', encoding="utf-8")
                        self.pump(lambda: not is_locked(paths.lock), 10)
                    if service_process is not None:
                        service_process.wait(10)  # recolhe o processo da guarda
                    panel_lock.release()  # Windows: soltar antes de apagar a pasta


@unittest.skipIf(QApplication is None, "PySide6 não está instalado")
class RansomwareGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def ransomware_event(self, folder: Path, pid: int):
        from datetime import datetime

        from gguard.guard import GuardEvent
        from gguard.models import FileScanResult, HeuristicFinding, ScanStatus
        from gguard.ransomware import SuspectProcess

        return GuardEvent(
            datetime.now(),
            FileScanResult(
                folder,
                ScanStatus.SUSPICIOUS,
                findings=(HeuristicFinding("ransomware", "alta", "Possível ransomware", "d"),),
            ),
            processes=(SuspectProcess(pid, "cifrador", None, 5e6),),
        )

    def test_alert_turns_red_shows_processes_and_kills_after_confirmation(self) -> None:
        import subprocess
        import sys

        from PySide6.QtWidgets import QMessageBox

        from gguard.gui import RansomwareDialog

        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir)
            window = GGuardWindow(
                QSettings(str(folder / "s.ini"), QSettings.Format.IniFormat), enable_tray=False
            )
            self.addCleanup(window.close)
            victim = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
            self.addCleanup(victim.kill)
            event = self.ransomware_event(folder, victim.pid)
            seen: list[str] = []
            with patch.object(
                RansomwareDialog, "exec", lambda dialog: seen.append(window.spider.state)
            ):
                window._on_guard_event(event)
            self.assertEqual(seen, ["threat"])  # vermelho enquanto o alerta está aberto
            self.assertEqual(window.spider.state, "done")  # tratado: volta ao verde
            self.assertTrue(window._guard_history[-1].is_ransomware)

            dialog = RansomwareDialog(window, event)
            self.addCleanup(dialog.close)
            self.assertTrue(dialog.kill_button.isEnabled())
            with patch(
                "gguard.gui._show_themed_message", return_value=QMessageBox.StandardButton.No
            ):
                dialog._kill_selected()
            self.assertIsNone(victim.poll())  # recusou: continua vivo
            data = folder / "dados"
            with (
                patch.dict(os.environ, {"GGUARD_DATA_DIR": str(data)}),
                patch(
                    "gguard.gui._show_themed_message",
                    return_value=QMessageBox.StandardButton.Yes,
                ),
            ):
                dialog._kill_selected()
            victim.wait(5)
            self.assertFalse(dialog.kill_button.isEnabled())
            from gguard import audit

            entry = audit.read_entries(path=data / "auditoria.jsonl")[0]
            self.assertEqual(entry.action, "encerrar-processo")
            self.assertEqual(entry.outcome, "ok")

    def test_settings_dialog_saves_ransomware_options(self) -> None:
        from gguard.gui import GuardDialog

        with tempfile.TemporaryDirectory() as temp_dir:
            window = GGuardWindow(
                QSettings(str(Path(temp_dir) / "s.ini"), QSettings.Format.IniFormat),
                enable_tray=False,
            )
            self.addCleanup(window.close)
            dialog = GuardDialog(window, [], [], ransomware=True, canaries=False)
            self.assertTrue(dialog.ransomware_checkbox.isChecked())
            self.assertTrue(dialog.canaries_checkbox.isEnabled())
            dialog.ransomware_checkbox.setChecked(False)
            self.assertFalse(dialog.canaries_checkbox.isEnabled())


@unittest.skipIf(QApplication is None, "PySide6 não está instalado")
class ProcessAlertGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_urgent_process_alert_opens_threat_dialog_and_medium_does_not(self) -> None:
        from datetime import datetime

        from gguard.guard import GuardEvent
        from gguard.gui import GuardDialog, ThreatDialog
        from gguard.models import FileScanResult, HeuristicFinding, ScanStatus
        from gguard.ransomware import SuspectProcess

        def event(severity: str) -> GuardEvent:
            return GuardEvent(
                datetime.now(),
                FileScanResult(
                    Path("C:/Users/ana/Downloads/nota.exe"),
                    ScanStatus.SUSPICIOUS,
                    findings=(
                        HeuristicFinding(
                            "powershell-escondido", severity, "Comando escondido", "d"
                        ),
                        HeuristicFinding("processo", "media", "Programa em execução", "PID 9"),
                    ),
                ),
                source="processo",
                processes=(SuspectProcess(9, "powershell.exe", None, 0.0),),
            )

        with tempfile.TemporaryDirectory() as temp_dir:
            window = GGuardWindow(
                QSettings(str(Path(temp_dir) / "s.ini"), QSettings.Format.IniFormat),
                enable_tray=False,
            )
            self.addCleanup(window.close)
            titles: list[str] = []
            with patch.object(
                ThreatDialog, "exec", lambda dialog: titles.append(dialog.windowTitle())
            ):
                window._on_guard_event(event("media"))
                self.assertEqual(titles, [])  # média: só histórico
                window._on_guard_event(event("alta"))
            self.assertEqual(titles, ["PROGRAMA SUSPEITO — GGUARD"])
            dialog = ThreatDialog(window, event("alta"))
            self.addCleanup(dialog.close)
            self.assertTrue(dialog.kill_button.isEnabled())

            settings_dialog = GuardDialog(window, [], [], processes=False)
            self.assertFalse(settings_dialog.processes_checkbox.isChecked())


@unittest.skipIf(QApplication is None, "PySide6 não está instalado")
class IsolationSafetyGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_windows_tools_and_ransomware_folders_cannot_be_isolated(self) -> None:
        from datetime import datetime

        from gguard.guard import GuardEvent
        from gguard.gui import GuardDialog
        from gguard.models import FileScanResult, HeuristicFinding, ScanStatus

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            tool = root / "powershell.exe"
            tool.write_bytes(b"x")
            dropper = root / "KMSpico Activator.exe"
            dropper.write_bytes(b"x")

            def alert(path: Path, rule: str, source: str) -> GuardEvent:
                finding = HeuristicFinding(rule, "alta", "t", "d")
                return GuardEvent(
                    datetime.now(),
                    FileScanResult(path, ScanStatus.SUSPICIOUS, findings=(finding,)),
                    source=source,
                )

            history = [
                alert(tool, "powershell-escondido", "processo"),
                alert(root, "ransomware", "guarda"),
                alert(dropper, "nome-suspeito", "processo"),
            ]
            window = GGuardWindow(
                QSettings(str(root / "s.ini"), QSettings.Format.IniFormat), enable_tray=False
            )
            self.addCleanup(window.close)
            dialog = GuardDialog(window, [], history, on_isolate=lambda *_: True)
            self.addCleanup(dialog.close)
            enabled = []
            for row in range(dialog.history_list.count()):  # mais recente primeiro
                dialog.history_list.setCurrentRow(row)
                enabled.append(dialog.isolate_alert_button.isEnabled())
            self.assertEqual(enabled, [True, False, False])


@unittest.skipIf(QApplication is None, "PySide6 não está instalado")
class SecurityWordsGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_option_is_saved_and_applied_to_manual_scans(self) -> None:
        from gguard import heuristics
        from gguard.gui import GuardDialog

        self.addCleanup(heuristics.set_security_words, False)
        with tempfile.TemporaryDirectory() as temp_dir:
            settings = QSettings(str(Path(temp_dir) / "s.ini"), QSettings.Format.IniFormat)
            window = GGuardWindow(settings, enable_tray=False)
            self.addCleanup(window.close)
            self.assertFalse(heuristics.security_words_enabled())
            dialog = GuardDialog(window, [], [], security_words=False)
            self.assertFalse(dialog.security_words_checkbox.isChecked())
            settings.setValue("guard/security_words", True)
            reopened = GGuardWindow(settings, enable_tray=False)
            self.addCleanup(reopened.close)
            self.assertTrue(heuristics.security_words_enabled())


@unittest.skipIf(QApplication is None, "PySide6 não está instalado")
class TrayMenuStyleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_tray_menu_has_dark_background_and_readable_text(self) -> None:
        from gguard.gui import TRAY_MENU_STYLE

        with tempfile.TemporaryDirectory() as temp_dir:
            window = GGuardWindow(
                QSettings(str(Path(temp_dir) / "s.ini"), QSettings.Format.IniFormat),
                enable_tray=False,
                use_service=True,
            )
            self.addCleanup(window.close)
            window._build_tray()
            self.addCleanup(window.tray.hide)
            self.assertEqual(window._tray_menu.styleSheet(), TRAY_MENU_STYLE)
            self.assertIn("background: #061a13", TRAY_MENU_STYLE)
            texts = [action.text() for action in window._tray_menu.actions() if action.text()]
            self.assertIn("Fechar o painel (a guarda continua)", texts)


@unittest.skipIf(QApplication is None, "PySide6 não está instalado")
class SignaturesDialogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def make_dialog(self):
        from gguard.feeds import FeedDatabase, FeedUpdater
        from gguard.gui import SignaturesDialog

        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        folder = Path(temp.name)
        database = FeedDatabase(folder / "feed.sqlite3")
        self.addCleanup(database.close)
        updater = FeedUpdater(database, folder=folder)
        dialog = SignaturesDialog(None, updater, folder, audit_path=folder / "auditoria.jsonl")
        self.addCleanup(dialog.close)
        return dialog, folder

    def test_without_key_only_import_is_available(self) -> None:
        dialog, _folder = self.make_dialog()
        self.assertFalse(dialog.update_button.isEnabled())
        self.assertFalse(dialog.full_button.isEnabled())
        self.assertTrue(dialog.import_button.isEnabled())
        self.assertIn("sem chave", dialog.status_label.text())
        self.assertIn("auth.abuse.ch", dialog.intro_label.text())

    def test_saving_key_hides_it_and_enables_update(self) -> None:
        from gguard.feeds import load_auth_key

        dialog, folder = self.make_dialog()
        key = "abcdef0123456789abcdef0123456789abcdef01234567"
        dialog.key_edit.setText(key)
        self.assertEqual(dialog.key_edit.echoMode(), dialog.key_edit.EchoMode.Password)
        dialog._save_key()
        self.assertEqual(load_auth_key(folder), key)
        self.assertEqual(dialog.key_edit.text(), "")
        self.assertIn("Chave salva", dialog.key_edit.placeholderText())
        self.assertTrue(dialog.update_button.isEnabled())
        self.assertNotIn(key, dialog.status_label.text())

    def test_import_runs_in_background_and_audits(self) -> None:
        from gguard import audit

        dialog, folder = self.make_dialog()
        listing = folder / "lista.txt"
        listing.write_text("\n".join(["c" * 64, "d" * 64]), encoding="utf-8")
        dialog._start(import_path=listing)
        dialog.wait_worker()
        for _ in range(20):
            self.app.processEvents()
        self.assertIn("✓ Importação: 2 hashes", dialog.progress_label.text())
        self.assertIn("2 hashes de malware", dialog.status_label.text())
        entries = audit.read_entries(path=folder / "auditoria.jsonl")
        self.assertEqual(entries[-1].action, "assinaturas")

    def test_guard_dialog_has_signatures_button(self) -> None:
        from gguard.gui import GuardDialog

        opened: list[bool] = []
        dialog = GuardDialog(None, [], [], on_open_signatures=lambda: opened.append(True))
        self.addCleanup(dialog.close)
        self.assertTrue(dialog.open_signatures_button.isEnabled())
        dialog.open_signatures_button.click()
        self.assertEqual(opened, [True])


@unittest.skipIf(QApplication is None, "PySide6 não está instalado")
class ScheduleUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_dialog_reads_and_returns_schedule(self) -> None:
        from gguard.gui import GuardDialog
        from gguard.schedule import ScheduleConfig

        config = ScheduleConfig(True, "semanal", 2, 9, "computador")
        dialog = GuardDialog(None, [], [], schedule=config)
        self.addCleanup(dialog.close)
        self.assertEqual(dialog.schedule_config(), config)
        dialog.schedule_frequency.setCurrentIndex(1)  # todo dia
        self.assertFalse(dialog.schedule_weekday.isEnabled())
        dialog.schedule_checkbox.setChecked(False)
        self.assertFalse(dialog.schedule_hour.isEnabled())
        self.assertEqual(dialog.schedule_config().frequency, "diaria")
        self.assertFalse(dialog.schedule_config().enabled)
        self.assertFalse(dialog.scan_now_button.isEnabled())  # sem guarda/serviço

    def test_scan_now_button_calls_service_and_explains(self) -> None:
        from gguard.gui import GuardDialog

        calls: list[int] = []
        dialog = GuardDialog(
            None, [], [], schedule_status={"ativa": True}, on_scan_now=lambda: calls.append(1)
            or True
        )
        self.addCleanup(dialog.close)
        dialog.scan_now_button.click()
        self.assertEqual(calls, [1])
        self.assertFalse(dialog.scan_now_button.isEnabled())
        self.assertIn("segundo plano", dialog.schedule_status_label.text())

    def test_status_line(self) -> None:
        from gguard.gui import describe_schedule_status

        self.assertIn("ligue a guarda", describe_schedule_status(None))
        self.assertEqual(
            describe_schedule_status(
                {
                    "ativa": True,
                    "ultima": "2026-12-13T12:04:00",
                    "resumo": "812 arquivo(s), 0 alerta(s), ~2 min",
                    "proxima": "2026-12-20T12:00",
                    "atrasada": False,
                }
            ),
            "Última: 13/12 12:04 (812 arquivo(s), 0 alerta(s), ~2 min) · próxima: 20/12 12:00",
        )
        self.assertIn(
            "atrasada", describe_schedule_status({"ativa": True, "atrasada": True})
        )
        self.assertIn("Verificando agora… 500", describe_schedule_status(
            {"rodando": True, "progresso": 500}
        ))

    def test_settings_roundtrip_and_defaults(self) -> None:
        from gguard.schedule import ScheduleConfig
        from gguard.settings import save_schedule_config, schedule_config

        with tempfile.TemporaryDirectory() as temp:
            settings = QSettings(str(Path(temp) / "s.ini"), QSettings.Format.IniFormat)
            self.assertEqual(schedule_config(settings), ScheduleConfig())
            wanted = ScheduleConfig(True, "diaria", 0, 3, "computador")
            save_schedule_config(settings, wanted)
            settings.sync()
            again = QSettings(str(Path(temp) / "s.ini"), QSettings.Format.IniFormat)
            self.assertEqual(schedule_config(again), wanted)

    def test_scheduled_scan_result_reaches_status_and_spider(self) -> None:
        from gguard.guard import DriveEvent
        from gguard.models import FileScanResult, HeuristicFinding, ScanReport, ScanStatus

        with tempfile.TemporaryDirectory() as temp:
            window = GGuardWindow(
                QSettings(str(Path(temp) / "s.ini"), QSettings.Format.IniFormat),
                enable_tray=False,
                use_service=True,
            )
            self.addCleanup(window.close)
            report = ScanReport(target=Path(""))
            report.results.append(
                FileScanResult(
                    path=Path(temp) / "boleto.pdf.exe",
                    status=ScanStatus.SUSPICIOUS,
                    sha256="a" * 64,
                    findings=(HeuristicFinding("extensao-dupla", "alta", "Extensão dupla", "x"),),
                )
            )
            with patch.object(window, "show_from_tray"):
                window._on_drive_event(
                    DriveEvent("verificacao-agendada", Path(""), report, checked=812)
                )
            self.assertIn("1 alerta(s) em 812 arquivo(s)", window.status_label.full_text)
            self.assertEqual(window.spider.state, "suspicious")


@unittest.skipIf(QApplication is None, "PySide6 não está instalado")
class FalseAlarmTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def alert(self, name: str):
        from datetime import datetime

        from gguard.guard import GuardEvent
        from gguard.models import FileScanResult, HeuristicFinding, ScanStatus

        return GuardEvent(
            timestamp=datetime(2026, 12, 16, 18, 6),
            result=FileScanResult(
                path=Path(self.temp) / name,
                status=ScanStatus.SUSPICIOUS,
                sha256=(name.encode().hex() * 64)[:64],
                findings=(HeuristicFinding("nome-suspeito", "alta", "Nome", "x"),),
            ),
            source="inicial",
        )

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = temp.name

    def test_trust_several_selected_alerts(self) -> None:
        from gguard.gui import GuardDialog

        received: list = []
        events = [self.alert("Patcher.dll"), self.alert("Synth.exe")]
        dialog = GuardDialog(
            None, [], events, on_trust=lambda files: received.append(files) or True
        )
        self.addCleanup(dialog.close)
        self.assertFalse(dialog.trust_alert_button.isEnabled())
        dialog.history_list.selectAll()
        self.assertTrue(dialog.trust_alert_button.isEnabled())
        dialog.trust_alert_button.click()
        self.assertEqual(len(received[0]), 2)
        self.assertEqual({path.name for path, _ in received[0]}, {"Patcher.dll", "Synth.exe"})
        texts = [dialog.history_list.item(i).text() for i in range(2)]
        self.assertTrue(all(text.startswith("✓ CONFIÁVEL") for text in texts))
        self.assertFalse(dialog.trust_alert_button.isEnabled())

    def test_window_trust_marks_hash_and_resolves(self) -> None:
        from gguard.quarantine import TrustedHashes

        window = GGuardWindow(
            QSettings(str(Path(self.temp) / "s.ini"), QSettings.Format.IniFormat),
            enable_tray=False,
            use_service=True,
        )
        self.addCleanup(window.close)
        window._trusted = TrustedHashes(Path(self.temp) / "confiaveis.json")
        path = Path(self.temp) / "Patcher.dll"
        digest = "ab" * 32
        from PySide6.QtWidgets import QMessageBox

        with patch("gguard.gui._show_themed_message", return_value=QMessageBox.StandardButton.No):
            self.assertFalse(window.trust_files([(path, digest)]))
        self.assertFalse(window._trusted.contains(digest))
        with patch(
            "gguard.gui._show_themed_message", return_value=QMessageBox.StandardButton.Yes
        ):
            self.assertTrue(window.trust_files([(path, digest)]))
        self.assertTrue(window._trusted.contains(digest))
        self.assertIn(path, window._resolved_paths)

    def test_ignored_folders_dialog_and_settings(self) -> None:
        from gguard.gui import GuardDialog, IgnoredFoldersDialog
        from gguard.settings import guard_ignored_folders, save_guard_ignored_folders

        fl = Path(self.temp) / "FL Studio"
        dialog = IgnoredFoldersDialog(None, [])
        self.addCleanup(dialog.close)
        self.assertTrue(dialog.add_folder(fl))
        self.assertFalse(dialog.add_folder(fl))  # sem repetir
        self.assertEqual(dialog.folders(), [fl])
        guard_dialog = GuardDialog(None, [], [], ignored_folders=[fl])
        self.addCleanup(guard_dialog.close)
        self.assertIn("FL Studio", guard_dialog.ignored_label.text())
        self.assertEqual(guard_dialog.ignored_folders(), [fl])
        settings = QSettings(str(Path(self.temp) / "s.ini"), QSettings.Format.IniFormat)
        self.assertEqual(guard_ignored_folders(settings), [])
        save_guard_ignored_folders(settings, [fl])
        self.assertEqual(guard_ignored_folders(settings), [fl])


@unittest.skipIf(QApplication is None, "PySide6 não está instalado")
class SyncAlertUiTests(unittest.TestCase):
    def test_sync_attention_cannot_be_isolated(self) -> None:
        from datetime import datetime

        from gguard.guard import GuardEvent
        from gguard.gui import _isolatable
        from gguard.models import FileScanResult, HeuristicFinding, ScanStatus

        event = GuardEvent(
            timestamp=datetime(2026, 12, 17, 0, 4),
            result=FileScanResult(
                path=Path(r"C:\Users\Daniel\OneDrive"),
                status=ScanStatus.SUSPICIOUS,
                findings=(
                    HeuristicFinding(
                        "ransomware-sincronizacao", "media", "Provável sincronização", "x"
                    ),
                ),
            ),
        )
        self.assertFalse(event.is_ransomware)
        self.assertFalse(_isolatable(event))  # é a pasta inteira, não um arquivo


def tearDownModule() -> None:
    # Fecha o banco de assinaturas online aberto pelas janelas dos testes.
    from gguard.feeds import forget_shared_databases

    forget_shared_databases()



@unittest.skipIf(QApplication is None, "PySide6 não está instalado")
class AuditMenuTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.audit_path = self.root / "auditoria.jsonl"
        self.script = self.root / "scripts" / "publicar.ps1"
        self.script.parent.mkdir()
        self.script.write_text("Write-Host ok", encoding="utf-8")
        from gguard.scanner import _hash_file

        self.sha = _hash_file(self.script)

    def record(self, action, target, rules, *, kind="heuristica", source="guarda", sha=True):
        from gguard import audit

        audit.record(
            action,
            target=target,
            reason={"tipo": kind, "regras": rules, "descricao": "Script ou programa baixado"},
            source=source,
            details={"sha256": self.sha if sha else None},
            path=self.audit_path,
        )

    def actions(self, menu) -> dict[str, bool]:
        return {a.text(): a.isEnabled() for a in menu.actions() if a.text()}

    def test_file_alert_offers_decisions_and_calls_the_panel(self) -> None:
        from gguard.gui import AuditDialog

        self.record("alerta", self.script, ["script-de-fora"])
        calls: list = []
        dialog = AuditDialog(
            None,
            self.audit_path,
            on_isolate=lambda path, reason: calls.append(("isolar", path, reason)) or True,
            on_trust=lambda path, digest: calls.append(("confiar", path, digest)) or True,
            on_ignore_folder=lambda folder: calls.append(("ignorar", folder)) or True,
        )
        self.addCleanup(dialog.close)
        item = dialog.entry_list.item(0)
        menu = dialog.build_menu(item)
        options = self.actions(menu)
        self.assertTrue(options["🔒  Isolar na quarentena…"])
        self.assertTrue(options["✓  Confiar neste arquivo…"])
        self.assertTrue(options["🚫  Ignorar esta pasta…"])
        self.assertIn("📂  Abrir local do arquivo", options)
        self.assertIn("Ver detalhes", options)
        by_text = {a.text(): a for a in menu.actions()}
        by_text["✓  Confiar neste arquivo…"].trigger()
        by_text["🚫  Ignorar esta pasta…"].trigger()
        by_text["🔒  Isolar na quarentena…"].trigger()
        self.assertEqual(
            [call[0] for call in calls], ["confiar", "ignorar", "isolar"]
        )
        self.assertEqual(calls[0][2], self.sha)
        self.assertEqual(calls[1][1], self.script.parent)
        self.assertIn("Script ou programa baixado", calls[2][2])
        self.assertIn("✓ CONFIÁVEL", item.text())

    def test_missing_file_ransomware_and_windows_tools_cannot_be_isolated(self) -> None:
        from gguard.gui import AuditDialog

        self.record("alerta", self.root / "sumiu.exe", ["extensao-dupla"])
        self.record("alerta", self.root / "OneDrive", ["ransomware"], kind="ransomware", sha=False)
        self.record(
            "alerta",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            ["powershell-escondido"],
            source="processo",
        )
        self.record("guarda-ligada", None, [], kind="x", sha=False)
        dialog = AuditDialog(None, self.audit_path, on_isolate=lambda *a: True,
                             on_trust=lambda *a: True, on_ignore_folder=lambda *a: True)
        self.addCleanup(dialog.close)
        powershell, ransomware, missing = (
            self.actions(dialog.build_menu(dialog.entry_list.item(i))) for i in (1, 2, 3)
        )
        guard_on = self.actions(dialog.build_menu(dialog.entry_list.item(0)))
        self.assertFalse(missing["🔒  Isolar na quarentena…"])
        self.assertFalse(missing["✓  Confiar neste arquivo…"])
        self.assertIn("(o arquivo não está mais nesse lugar)", missing)
        self.assertNotIn("🔒  Isolar na quarentena…", ransomware)  # é a pasta inteira
        self.assertFalse(powershell["🔒  Isolar na quarentena…"])  # ferramenta do Windows
        self.assertFalse(powershell["✓  Confiar neste arquivo…"])
        self.assertEqual(set(guard_on), {"Ver detalhes"})

    def test_window_trusts_only_if_file_is_unchanged_and_ignores_folder(self) -> None:
        from PySide6.QtWidgets import QMessageBox

        from gguard import audit
        from gguard.quarantine import TrustedHashes
        from gguard.settings import guard_ignored_folders

        settings = QSettings(str(self.root / "s.ini"), QSettings.Format.IniFormat)
        window = GGuardWindow(settings, enable_tray=False, use_service=True)
        self.addCleanup(window.close)
        window._trusted = TrustedHashes(self.root / "confiaveis.json")
        yes = QMessageBox.StandardButton.Yes
        with patch("gguard.gui._show_themed_message", return_value=yes) as message:
            self.assertTrue(window.trust_file_from_audit(self.script, self.sha))
            self.assertTrue(window._trusted.contains(self.sha))
            self.script.write_text("Write-Host mudou", encoding="utf-8")
            self.assertFalse(window.trust_file_from_audit(self.script, self.sha))
            self.assertIn("mudou depois do alerta", message.call_args[0][2])
            with patch.object(audit, "audit_path", return_value=self.audit_path):
                self.assertTrue(window.ignore_folder(self.script.parent))
        self.assertEqual(guard_ignored_folders(settings), [self.script.parent])
        self.assertEqual(audit.read_entries(path=self.audit_path)[0].action, "ignorar-pasta")



@unittest.skipIf(QApplication is None, "PySide6 não está instalado")
class ThreadShutdownTests(unittest.TestCase):
    """Fechar o painel logo depois de uma consulta não pode derrubar o programa."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_threads_are_really_finished_when_released(self) -> None:
        import time

        import gguard.gui as gui_module
        from gguard.clamav import ClamAVStatus

        original = gui_module._retire_thread
        finished_states: list[bool] = []

        def spy(thread) -> None:
            original(thread)
            if thread is not None:
                finished_states.append(thread.isFinished())

        def slow_inspect(executable=None):
            time.sleep(0.05)
            return ClamAVStatus(
                executable=None, engine_version=None, daily_version=None,
                daily_build_time=None, database_directory=None, databases=(),
            )

        with tempfile.TemporaryDirectory() as temp:
            window = GGuardWindow(
                QSettings(str(Path(temp) / "s.ini"), QSettings.Format.IniFormat),
                enable_tray=False,
            )
            target = Path(temp) / "arquivo.txt"
            target.write_text("x", encoding="utf-8")
            with patch.object(gui_module, "_retire_thread", spy), patch(
                "gguard.gui.inspect_clamav", slow_inspect
            ):
                window.engine_selector.setCurrentIndex(1)  # consulta o ClamAV numa thread
                deadline = time.monotonic() + 5
                while window._clamav_status_thread is not None and time.monotonic() < deadline:
                    self.app.processEvents()
                    time.sleep(0.01)
                window.engine_selector.setCurrentIndex(0)
                window._set_path(str(target))
                window._start_scan()  # análise SHA-256 em outra thread
                deadline = time.monotonic() + 5
                while window._thread is not None and time.monotonic() < deadline:
                    self.app.processEvents()
                    time.sleep(0.01)
            window.close()
            self.app.processEvents()
        self.assertGreaterEqual(len(finished_states), 2)
        self.assertTrue(all(finished_states))



@unittest.skipIf(QApplication is None, "PySide6 não está instalado")
class UpdateNoticeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.settings = QSettings(str(Path(temp.name) / "s.ini"), QSettings.Format.IniFormat)
        self.window = GGuardWindow(self.settings, enable_tray=False)
        self.addCleanup(self.window.close)

    def wait_check(self) -> None:
        import time

        deadline = time.monotonic() + 5
        while self.window._update_thread is not None and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.01)
        self.app.processEvents()

    def test_manual_check_with_new_version_offers_the_download_page(self) -> None:
        from PySide6.QtWidgets import QMessageBox

        from gguard.updates import UpdateInfo

        newer = UpdateInfo("9.0.0", "https://github.com/srfernandes777-pixel/gguard/releases/tag/v9.0.0")
        with patch("gguard.gui.fetch_latest", return_value=newer), patch(
            "gguard.gui._show_themed_message", return_value=QMessageBox.StandardButton.Yes
        ) as message, patch("gguard.gui.QDesktopServices.openUrl") as open_url:
            self.assertTrue(self.window.check_for_updates(manual=True))
            self.wait_check()
        self.assertIn("9.0.0", message.call_args[0][2])
        self.assertIn("não baixa nada sozinho", message.call_args[0][2])
        self.assertEqual(open_url.call_args[0][0].toString(), newer.url)
        self.assertEqual(self.window.available_update, newer)
        self.assertEqual(self.settings.value("updates/notified"), "9.0.0")
        self.assertIsNotNone(self.settings.value("updates/last_check"))

    def test_manual_check_up_to_date_and_failure_are_explained(self) -> None:
        from gguard import __version__
        from gguard.updates import UpdateError, UpdateInfo

        with patch("gguard.gui.fetch_latest", return_value=UpdateInfo(__version__, "x")), patch(
            "gguard.gui._show_themed_message"
        ) as message:
            self.window.check_for_updates(manual=True)
            self.wait_check()
        self.assertIn("versão mais recente", message.call_args[0][2])
        self.assertIsNone(self.window.available_update)
        offline = UpdateError("sem conexão com o GitHub")
        with patch("gguard.gui.fetch_latest", side_effect=offline), patch(
            "gguard.gui._show_themed_message"
        ) as message:
            self.window.check_for_updates(manual=True)
            self.wait_check()
        self.assertIn("sem conexão com o GitHub", message.call_args[0][2])

    def test_automatic_check_respects_option_and_daily_limit(self) -> None:
        import time

        with patch("gguard.gui.fetch_latest") as fetch:
            self.settings.setValue("updates/enabled", False)
            self.assertFalse(self.window.check_for_updates())
            self.settings.setValue("updates/enabled", True)
            self.settings.setValue("updates/last_check", time.time())
            self.assertFalse(self.window.check_for_updates())  # já consultou hoje
        fetch.assert_not_called()

    def test_option_in_settings_dialog(self) -> None:
        from gguard.gui import GuardDialog

        dialog = GuardDialog(None, [], [], notify_updates=False)
        self.addCleanup(dialog.close)
        self.assertFalse(dialog.updates_checkbox.isChecked())
        self.assertIn("1 vez por dia", dialog.updates_checkbox.text())


if __name__ == "__main__":
    unittest.main()
