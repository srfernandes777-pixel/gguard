import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from gguard import heuristics
from gguard.heuristics import analyze_file, check_drive_root
from gguard.models import ScanStatus
from gguard.scanner import scan_path


def rules(findings) -> set[str]:
    return {finding.rule for finding in findings}



def make_hidden(path: Path) -> None:
    """Pasta oculta de verdade: no Windows o ponto no nome não esconde nada."""
    if os.name == "nt":
        import ctypes

        ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x2)  # FILE_ATTRIBUTE_HIDDEN

class HeuristicTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, name: str, content: bytes = b"conteudo") -> Path:
        path = self.root / name
        path.write_bytes(content)
        return path

    def test_double_extension_is_flagged(self) -> None:
        findings, _ = analyze_file(self.write("boleto.pdf.exe"))
        self.assertEqual(rules(findings), {"extensao-dupla"})
        self.assertEqual(findings[0].severity, "alta")

    def test_extension_hidden_behind_several_fake_ones(self) -> None:
        for name in ("Teste.pdf.exe.bat", "programa.exe.bat", "foto.jpg.png.vbs"):
            findings, _ = analyze_file(self.write(name))
            self.assertIn("extensao-dupla", rules(findings), name)
        for name in (
            "Teste.pdf.exe.txt",
            "notas.bat.txt",
            "backup.tar.gz",
            "Node.js.lnk",
            "python-3.12.1.exe",
            "jquery.min.js",
        ):
            findings, _ = analyze_file(self.write(name))
            self.assertEqual(findings, [], name)

    def test_double_extension_with_spaces_is_flagged(self) -> None:
        findings, _ = analyze_file(self.write("foto.jpg      .scr"))
        self.assertIn("extensao-dupla", rules(findings))

    def test_normal_names_are_not_flagged(self) -> None:
        for name in ("setup.exe", "relatorio.final.pdf", "foto.jpg", "app.tar.gz", "LEIAME"):
            findings, _ = analyze_file(self.write(name))
            self.assertEqual(findings, [], name)

    def test_right_to_left_override_is_flagged(self) -> None:
        findings, _ = analyze_file(self.write("fatura\u202efdp.exe"))
        self.assertIn("nome-invertido", rules(findings))

    def test_executable_disguised_as_document(self) -> None:
        findings, _ = analyze_file(self.write("contrato.pdf", b"MZ\x90\x00resto"))
        self.assertIn("executavel-disfarcado", rules(findings))

    def test_real_pdf_is_not_flagged(self) -> None:
        findings, _ = analyze_file(self.write("contrato.pdf", b"%PDF-1.7"))
        self.assertEqual(findings, [])

    def test_shortcut_running_hidden_command(self) -> None:
        target = "C:\\Windows\\System32\\cmd.exe".encode("utf-16-le")
        args = "/c start x.vbs & explorer Fotos".encode("utf-16-le")
        findings, _ = analyze_file(self.write("Fotos.lnk", b"L\x00\x00\x00" + target + args))
        self.assertIn("atalho-perigoso", rules(findings))

    def test_plain_shortcut_to_cmd_is_not_flagged(self) -> None:
        target = "C:\\Windows\\System32\\cmd.exe".encode("utf-16-le")
        findings, _ = analyze_file(self.write("Prompt.lnk", b"L\x00\x00\x00" + target))
        self.assertEqual(findings, [])

    def test_script_only_flagged_when_from_outside(self) -> None:
        script = self.write("instalar.vbs")
        self.assertEqual(analyze_file(script)[0], [])
        findings, _ = analyze_file(script, removable=True)
        self.assertEqual(rules(findings), {"script-de-fora"})
        self.assertEqual(findings[0].severity, "alta")
        common, _ = analyze_file(self.write("build.bat"), removable=True)
        self.assertEqual(common[0].severity, "media")

    def test_downloaded_script_uses_mark_of_the_web(self) -> None:
        script = self.write("nota.hta")
        with patch.object(heuristics, "read_origin", return_value=(3, "https://exemplo.test/x")):
            findings, origin = analyze_file(script)
        self.assertEqual(rules(findings), {"script-de-fora"})
        self.assertEqual(origin, "https://exemplo.test/x")
        with patch.object(heuristics, "read_origin", return_value=(1, None)):
            self.assertEqual(analyze_file(script)[0], [])

    def test_hidden_folder_replaced_by_shortcut(self) -> None:
        (self.root / ".Trabalhos").mkdir()
        make_hidden(self.root / ".Trabalhos")
        self.write(".Trabalhos.lnk")
        (self.root / "Visivel").mkdir()
        self.write("autorun.inf", b"[autorun]\nopen=x.exe")
        alerts = check_drive_root(self.root)
        found = {(path.name, finding.rule) for path, finding in alerts}
        self.assertEqual(
            found,
            {(".Trabalhos", "pasta-trocada-por-atalho"), ("autorun.inf", "autorun")},
        )

    def test_scanner_marks_suspicious_without_signature(self) -> None:
        self.write("boleto.pdf.exe")
        self.write("normal.txt")
        report = scan_path(self.root, {})
        statuses = {result.path.name: result.status for result in report.results}
        self.assertEqual(statuses["boleto.pdf.exe"], ScanStatus.SUSPICIOUS)
        self.assertEqual(statuses["normal.txt"], ScanStatus.UNCLASSIFIED)
        self.assertEqual(len(report.suspicious), 1)

    def test_scanner_can_disable_heuristics(self) -> None:
        self.write("boleto.pdf.exe")
        report = scan_path(self.root, {}, heuristics=False)
        self.assertEqual(report.results[0].status, ScanStatus.UNCLASSIFIED)



class SuspiciousNameTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def analyze(self, name: str):
        path = self.root / name
        path.write_bytes(b"x")
        return analyze_file(path)[0]

    def test_suspicious_words_are_flagged(self) -> None:
        cases = {
            "Hacker Tools.exe": "alta",
            "h4ck3r.exe": "alta",
            "GTA.V.Crack.zip": "alta",
            "free_robux_2024.exe": "alta",
            "Minecraft_ModMenu.exe": "alta",
            "Office KMSpico Activator.exe": "alta",
            "PasswordStealer.exe": "alta",
            "Hacker Tools.lnk": "alta",
            "UAC_Bypass.ps1": "alta",
        }
        for name, severity in cases.items():
            findings = [f for f in self.analyze(name) if f.rule == "nome-suspeito"]
            self.assertEqual(len(findings), 1, name)
            self.assertEqual(findings[0].severity, severity, name)

    def test_common_names_are_not_flagged(self) -> None:
        for name in (
            "Receita de crackers.pdf",
            "Rattan chair.jpg",
            "Relatório anual.pdf",
            "Antivirus setup.exe",
            "ESP_32_firmware.bin",
            "logger.py",
            "IObit Unlocker.exe",
            "Minecraft.exe",
            "setup_x64_v3.12.1.exe",
            "Pirates.exe",
            "GGUARD-0.9-ransomware.zip",
            "Antivirus Free Setup.exe",
            "Relatório de malware 2026.pdf",
            "Treinamento phishing.pptx",
            "Minerador de dados.exe",
            "Trojan Horse - documentário.mp4",
            # Arquivos que não rodam código (FL Studio, imagens, textos):
            "Curso de hacker.pdf",
            "Patcher.png",
            "Patcher.nfo",
            "Patcher.fst",
            "Crack Keygen.txt",
            # Termos comuns em áudio/plugins:
            "Patcher.dll",
            "midi_bypass.py",
            "Bypass Switch.exe",
        ):
            self.assertEqual(
                [f.rule for f in self.analyze(name) if f.rule == "nome-suspeito"], [], name
            )

    def test_user_word_list(self) -> None:
        with tempfile.TemporaryDirectory() as data:
            Path(data, "palavras-suspeitas.txt").write_text(
                "# minhas palavras\nboletofalso\n", encoding="utf-8"
            )
            with patch.dict(os.environ, {"GGUARD_DATA_DIR": data}):
                rules_found = rules(self.analyze("BoletoFalso.pdf"))
        self.assertIn("nome-suspeito", rules_found)

    def test_startup_folder(self) -> None:
        startup = (
            self.root / "AppData" / "Roaming" / "Microsoft" / "Windows"
            / "Start Menu" / "Programs" / "Startup"
        )
        startup.mkdir(parents=True)
        (startup / "atualizador.exe").write_bytes(b"x")
        (startup / "Teams.lnk").write_bytes(b"x")
        (startup / "notas.txt").write_bytes(b"x")
        exe = analyze_file(startup / "atualizador.exe")[0]
        self.assertEqual([(f.rule, f.severity) for f in exe], [("inicializacao", "alta")])
        lnk = analyze_file(startup / "Teams.lnk")[0]
        self.assertEqual([(f.rule, f.severity) for f in lnk], [("inicializacao", "media")])
        self.assertEqual(analyze_file(startup / "notas.txt")[0], [])


class SystemNameTests(unittest.TestCase):
    def test_windows_process_names_outside_windows(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            for name in ("svchost_update.exe", "lsass.exe", "csrss.scr"):
                (root / name).write_bytes(b"x")
                findings = analyze_file(root / name)[0]
                self.assertIn("nome-de-sistema", rules(findings), name)
            for name in ("Explorer++.exe", "services.txt", "meu_servico.exe"):
                (root / name).write_bytes(b"x")
                self.assertNotIn("nome-de-sistema", rules(analyze_file(root / name)[0]), name)
            with patch.dict(os.environ, {"WINDIR": str(root)}):
                with patch.object(heuristics, "_inside_windows_dir", return_value=True):
                    self.assertEqual(analyze_file(root / "lsass.exe")[0], [])


class SecurityWordsOptionTests(unittest.TestCase):
    def tearDown(self) -> None:
        heuristics.set_security_words(False)

    def test_security_words_are_optional(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            for name in ("GGUARD-0.9-ransomware.zip", "malware_sample.exe", "phishing.pdf"):
                (root / name).write_bytes(b"x")
            self.assertEqual(analyze_file(root / "malware_sample.exe")[0], [])

            heuristics.set_security_words(True)
            exe = analyze_file(root / "malware_sample.exe")[0]
            self.assertEqual([(f.rule, f.severity) for f in exe], [("nome-suspeito", "alta")])
            self.assertIn("termo de segurança", exe[0].title)
            # Um PDF não roda código: nem com a opção rigorosa o nome sozinho alerta.
            self.assertEqual(analyze_file(root / "phishing.pdf")[0], [])
            # Palavras de ataque continuam com o título de sempre.
            (root / "keylogger_virus.exe").write_bytes(b"x")
            mixed = analyze_file(root / "keylogger_virus.exe")[0]
            self.assertIn("ferramenta de ataque", mixed[0].title)

    def test_cli_flag_turns_it_on(self) -> None:
        from unittest.mock import patch as mock_patch

        from gguard.cli import main

        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "trojan_builder.zip"
            target.write_bytes(b"x")
            with mock_patch("builtins.print"):
                self.assertEqual(main(["scan", str(target)]), 0)
                self.assertEqual(main(["scan", str(target), "--palavras-seguranca"]), 1)


if __name__ == "__main__":
    unittest.main()
