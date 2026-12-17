import ast
import io
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from gguard import __version__
from gguard.control import QUIT_MESSAGE, prepare_uninstall, stop_everything
from gguard.ransomware import CanaryManager
from gguard.service import InstanceLock, ServicePaths, is_locked, read_json

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import release_notes  # noqa: E402
import windows_version_info  # noqa: E402


class StopEverythingTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.paths = ServicePaths(Path(temp.name))
        self.paths.folder.mkdir(parents=True, exist_ok=True)

    def test_nothing_running_is_success_and_sends_nothing(self) -> None:
        sent: list[bytes] = []
        self.assertTrue(stop_everything(self.paths, timeout=1, send_to_panel=sent.append))
        self.assertEqual(sent, [])

    def test_asks_panel_first_then_stops_service_by_command(self) -> None:
        panel = InstanceLock(self.paths.panel_lock)
        service = InstanceLock(self.paths.lock)
        self.assertTrue(panel.acquire())
        self.assertTrue(service.acquire())
        sent: list[bytes] = []

        def fake_panel(message: bytes) -> bool:
            sent.append(message)
            panel.release()  # o painel sai, mas a guarda (serviço) ainda está viva
            return True

        def fake_service() -> None:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                command = read_json(self.paths.command)
                if command and command.get("acao") == "parar":
                    service.release()
                    return
                time.sleep(0.05)

        watcher = threading.Thread(target=fake_service)
        watcher.start()
        try:
            self.assertTrue(stop_everything(self.paths, timeout=5, send_to_panel=fake_panel))
        finally:
            watcher.join(6)
            service.release()
            panel.release()
        self.assertEqual(sent, [QUIT_MESSAGE])
        self.assertFalse(is_locked(self.paths.lock))

    def test_reports_failure_when_something_does_not_close(self) -> None:
        service = InstanceLock(self.paths.lock)
        self.assertTrue(service.acquire())
        try:
            self.assertFalse(stop_everything(self.paths, timeout=0.5, send_to_panel=lambda m: True))
        finally:
            service.release()

    def test_uninstall_removes_canaries(self) -> None:
        protected = self.paths.folder / "Documentos"
        protected.mkdir()
        canaries = CanaryManager(self.paths.canaries)
        canaries.ensure([protected])
        self.assertTrue(any(protected.iterdir()))
        self.assertTrue(prepare_uninstall(self.paths, timeout=1, send_to_panel=lambda m: True))
        self.assertEqual(list(protected.iterdir()), [])


class DesktopEntryTests(unittest.TestCase):
    def test_parar_and_desinstalar_flags_do_not_open_the_window(self) -> None:
        from gguard import desktop

        with patch("gguard.control.stop_everything", return_value=True) as stop, patch.object(
            sys, "argv", ["GGUARD.exe", "--parar"]
        ):
            self.assertEqual(desktop.main(), 0)
        stop.assert_called_once()
        with patch("gguard.control.prepare_uninstall", return_value=False) as prepare, patch.object(
            sys, "argv", ["GGUARD.exe", "--desinstalar"]
        ):
            self.assertEqual(desktop.main(), 1)
        prepare.assert_called_once()

    def test_cli_parar(self) -> None:
        from gguard.cli import main

        output = io.StringIO()
        with patch("gguard.control.stop_everything", return_value=True), redirect_stdout(output):
            self.assertEqual(main(["parar"]), 0)
        self.assertIn("GGUARD fechado", output.getvalue())


class VersionInfoTests(unittest.TestCase):
    def test_render_is_valid_python_with_four_numbers(self) -> None:
        text = windows_version_info.render("1.0.0")
        tree = ast.parse(text, mode="eval")  # o PyInstaller avalia o arquivo como Python
        self.assertIsInstance(tree.body, ast.Call)
        self.assertIn("filevers=(1, 0, 0, 0)", text)
        self.assertIn("StringStruct('ProductVersion', '1.0.0')", text)
        self.assertEqual(windows_version_info.version_numbers("1.2"), (1, 2, 0, 0))
        self.assertEqual(windows_version_info.project_version(), __version__)


class ReleaseNotesTests(unittest.TestCase):
    def test_current_version_has_changelog_notes(self) -> None:
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        notes = release_notes.build_notes(f"v{__version__}", changelog, __version__)
        section = release_notes.changelog_section(__version__, changelog)
        self.assertTrue(notes.startswith(section))
        self.assertGreater(len(section), 40)
        self.assertIn("GGUARD-Instalador.exe", notes)
        self.assertIn(__version__, notes)
        self.assertIn("Executar assim mesmo", notes)
        self.assertNotIn("## [", notes)  # só a seção desta versão

    def test_wrong_tag_or_missing_section_fails(self) -> None:
        with self.assertRaises(SystemExit):
            release_notes.build_notes("v9.9.9", "## [9.9.9]\n- x\n", "1.0.0")
        with self.assertRaises(SystemExit):
            release_notes.build_notes("v2.0.0", "## [1.0.0]\n- x\n", "2.0.0")

    def test_project_versions_agree(self) -> None:
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(f'version = "{__version__}"', pyproject)


class ReleaseWorkflowTests(unittest.TestCase):
    def test_release_uploads_fixed_names_used_by_the_site(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        for name in ("GGUARD-Instalador.exe", "GGUARD-Portatil.zip"):
            self.assertIn(f"publicar\\{name}", workflow)


class PinnedDependencyTests(unittest.TestCase):
    """O que os testes do GitHub usam é exatamente o que vai no instalador."""

    def test_constraints_match_packaging_and_are_used_everywhere(self) -> None:
        try:
            import tomllib
        except ImportError:  # Python 3.10
            self.skipTest("tomllib precisa do Python 3.11+")

        pins = {}
        for line in (ROOT / "constraints.txt").read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                name, version = line.split("==")
                pins[name.lower()] = version
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        for requirement in project["project"]["optional-dependencies"]["packaging"]:
            name, version = requirement.split("==")
            self.assertEqual(pins[name.lower()], version, name)
        for runtime in project["project"]["dependencies"]:
            self.assertIn("<", runtime, f"{runtime} precisa de limite de versão maior")
        for path in (".github/workflows/testes.yml", ".github/workflows/release.yml", "build.bat"):
            self.assertIn("-c constraints.txt", (ROOT / path).read_text(encoding="utf-8"), path)


class InstallerScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.raw = (ROOT / "installer" / "gguard.iss").read_bytes()
        self.text = self.raw.decode("utf-8-sig")

    def test_utf8_bom_and_crlf_so_inno_reads_accents(self) -> None:
        self.assertTrue(self.raw.startswith(b"\xef\xbb\xbf"))
        self.assertNotIn(b"\n", self.raw.replace(b"\r\n", b""))
        self.assertIn("Área de Trabalho", self.text)

    def test_per_user_install_and_matching_app_identity(self) -> None:
        self.assertIn("PrivilegesRequired=lowest", self.text)
        self.assertIn(r"DefaultDirName={localappdata}\Programs\GGUARD", self.text)
        identity = re.search(r'#define AppUserModelID "([^"]+)"', self.text)
        assert identity is not None
        gui = (ROOT / "gguard" / "gui.py").read_text(encoding="utf-8")
        self.assertIn(f'SetCurrentProcessExplicitAppUserModelID("{identity.group(1)}")', gui)

    def test_installer_uses_the_app_own_stop_and_uninstall_flags(self) -> None:
        desktop = (ROOT / "gguard" / "desktop.py").read_text(encoding="utf-8")
        for flag in ("--parar", "--desinstalar", "--background"):
            self.assertIn(flag, self.text)
            self.assertIn(f'"{flag}"', desktop)
        from gguard.autostart import RUN_KEY, VALUE_NAME

        self.assertIn(f'Subkey: "{RUN_KEY}"', self.text)
        self.assertIn(f'ValueName: "{VALUE_NAME}"', self.text)

    def test_build_bat_is_crlf_and_builds_installer(self) -> None:
        build = (ROOT / "build.bat").read_bytes()
        self.assertNotIn(b"\n", build.replace(b"\r\n", b""))
        self.assertIn(b"installer\\gguard.iss", build)
        self.assertIn(b"--version-file", build)


@unittest.skipIf(os.environ.get("QT_QPA_PLATFORM") is None, "precisa do Qt offscreen")
class PanelMessageTests(unittest.TestCase):
    def test_quit_message_from_another_process_reaches_the_panel(self) -> None:
        """Como o instalador: ``GGUARD.exe --parar`` roda em outro processo."""
        try:
            from PySide6.QtCore import QCoreApplication
            from PySide6.QtWidgets import QApplication

            from gguard.gui import PanelInstance
        except ImportError:
            self.skipTest("PySide6 não está instalado")
        app = QApplication.instance() or QApplication([])
        user = f"teste{os.getpid()}"
        with tempfile.TemporaryDirectory() as temp, patch.dict(
            os.environ, {"GGUARD_DATA_DIR": temp, "USERNAME": user, "USER": user}
        ):
            panel = PanelInstance()
            self.assertTrue(panel.acquire())
            got: list[str] = []
            panel.on_show_requested = lambda: got.append("mostrar")
            panel.on_quit_requested = lambda: got.append("sair")
            sender = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    "from gguard.control import QUIT_MESSAGE, _default_panel_sender;"
                    "print(_default_panel_sender(QUIT_MESSAGE))",
                ],
                cwd=str(ROOT),
                env={**os.environ, "QT_QPA_PLATFORM": "offscreen"},
                stdout=subprocess.PIPE,
                text=True,
            )
            deadline = time.monotonic() + 20
            while sender.poll() is None and time.monotonic() < deadline:
                QCoreApplication.processEvents()
                time.sleep(0.02)
            for _ in range(50):  # últimos sinais depois que o outro lado saiu
                QCoreApplication.processEvents()
                time.sleep(0.01)
            output = sender.communicate(timeout=10)[0]
            panel.release()  # Windows: soltar a trava antes de apagar a pasta
            self.assertEqual(output.strip(), "True")
            self.assertEqual(got, ["sair"])
            del app

    def test_connection_without_request_does_nothing(self) -> None:
        try:
            from PySide6.QtCore import QCoreApplication
            from PySide6.QtNetwork import QLocalSocket
            from PySide6.QtWidgets import QApplication

            from gguard.gui import PanelInstance
        except ImportError:
            self.skipTest("PySide6 não está instalado")
        app = QApplication.instance() or QApplication([])
        user = f"vazio{os.getpid()}"
        with tempfile.TemporaryDirectory() as temp, patch.dict(
            os.environ, {"GGUARD_DATA_DIR": temp, "USERNAME": user, "USER": user}
        ):
            panel = PanelInstance()
            self.assertTrue(panel.acquire())
            got: list[str] = []
            panel.on_show_requested = lambda: got.append("mostrar")
            panel.on_quit_requested = lambda: got.append("sair")
            socket = QLocalSocket()
            socket.connectToServer(PanelInstance._name())
            for _ in range(50):
                QCoreApplication.processEvents()
                time.sleep(0.01)
            socket.disconnectFromServer()
            for _ in range(50):
                QCoreApplication.processEvents()
                time.sleep(0.01)
            panel.release()
            self.assertEqual(got, [])
            del app

if __name__ == "__main__":
    unittest.main()
