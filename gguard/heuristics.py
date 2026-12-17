"""Regras de suspeita do GGUARD.

Estas regras procuram *truques* usados para enganar pessoas (nome falso,
atalho disfarçado, script baixado da internet…). Um resultado aqui é um sinal
de alerta, não a confirmação de que o arquivo é um vírus. Tudo é feito
somente com leitura: nada é executado, aberto em outro programa ou alterado.
"""

from __future__ import annotations

import os
import re
import stat
import sys
import unicodedata
from pathlib import Path

from .fileio import open_for_scan
from .models import HeuristicFinding
from .paths import data_dir

ALTA = "alta"
MEDIA = "media"

# Extensões que executam algo quando a pessoa dá dois cliques.
EXECUTABLE_EXTENSIONS = frozenset(
    {
        ".exe", ".scr", ".pif", ".com", ".bat", ".cmd", ".vbs", ".vbe", ".js",
        ".jse", ".wsf", ".wsh", ".hta", ".ps1", ".msi", ".lnk", ".cpl", ".jar",
    }
)
# Scripts que quase ninguém usa de propósito: vindos de fora, são alerta forte.
RARE_SCRIPT_EXTENSIONS = frozenset(
    {".vbs", ".vbe", ".jse", ".wsf", ".wsh", ".hta", ".scr", ".pif", ".com", ".cpl"}
)
# Scripts comuns em projetos de programação: vindos de fora, alerta leve.
COMMON_SCRIPT_EXTENSIONS = frozenset({".js", ".ps1", ".bat", ".cmd"})
SCRIPT_EXTENSIONS = RARE_SCRIPT_EXTENSIONS | COMMON_SCRIPT_EXTENSIONS
# Extensões "inocentes" usadas como isca no nome.
DECOY_EXTENSIONS = frozenset(
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt",
        ".rtf", ".odt", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp",
        ".mp3", ".mp4", ".avi", ".mkv", ".mov", ".wav", ".zip", ".rar", ".7z",
        ".csv", ".html", ".htm",
    }
)
# Extensões de programa usadas como disfarce antes da extensão real
# (programa.exe.bat). ".js" fica de fora: "Node.js.lnk" é um atalho comum.
DISGUISE_PROGRAMS = frozenset({".exe", ".scr", ".com", ".pif", ".msi"})
# Caracteres que invertem a direção do texto: "fotoexe.jpg" pode na verdade
# terminar em ".exe".
BIDI_CHARACTERS = frozenset("‪‫‬‭‮⁦⁧⁨⁩‎‏")

_LNK_MAX_BYTES = 1024 * 1024
_LNK_INTERPRETERS = re.compile(
    rb"(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)\.exe",
    re.IGNORECASE,
)
_LNK_MARKERS = re.compile(
    rb"(/c\b|/k\b|-enc|-encodedcommand|-e\s|-w(indowstyle)?\s+hidden|-nop|"
    rb"http[s]?:|\.vbs|\.js\b|\.jse|\.hta|\.ps1|\.dll|start\s|iex|downloadstring|"
    rb"frombase64string|&)",
    re.IGNORECASE,
)
_ZONE_NAMES = {3: "Internet", 4: "site não confiável"}

# Palavras no nome que indicam pirataria, trapaça em jogos ou ferramentas de
# ataque: as três maiores portas de entrada de vírus em PCs domésticos.
SUSPICIOUS_WORDS: dict[str, str] = {
    **dict.fromkeys(
        (
            "crack", "cracked", "keygen", "activator", "kmspico", "kmsauto",
            # "patcher" saiu: é nome de plugin legítimo (ex.: Patcher do FL Studio).
            "warez", "nulled", "serials", "licensekey", "repack",
        ),
        "pirataria",
    ),
    **dict.fromkeys(
        (
            "cheat", "cheats", "aimbot", "wallhack", "hack", "hacks", "hacked",
            # "bypass" sozinho saiu: em áudio é comum ("bypass" de efeito, MIDI…);
            # continua valendo junto de alvo de ataque (veja SUSPICIOUS_PHRASES).
            "injector", "spoofer", "robux", "vbucks", "modmenu", "freefire",
        ),
        "trapaça em jogos",
    ),
    **dict.fromkeys(
        (
            # Só nomes de ferramenta de ataque. Palavras como “vírus”, “malware”,
            # “ransomware” e “phishing” ficam de fora: aparecem muito mais em
            # antivírus, relatórios e cursos do que em vírus de verdade.
            "hacker", "hacking", "exploit", "payload", "backdoor", "keylogger", "stealer",
            "grabber", "rat", "botnet", "xmrig", "cryptominer", "rootkit", "dropper",
            "bruteforce", "ddos", "booter",
        ),
        "ferramenta de ataque",
    ),
}
# Termos de segurança: opcionais (desligados por padrão), porque aparecem muito
# em antivírus, relatórios e cursos legítimos. Ligue em Configurar… para ser
# mais rigoroso.
SECURITY_CATEGORY = "termo de segurança"
SECURITY_WORDS: dict[str, str] = dict.fromkeys(
    (
        "virus", "malware", "ransomware", "ransom", "spyware", "adware", "phishing",
        "trojan", "worm", "miner", "infostealer",
    ),
    SECURITY_CATEGORY,
)
_security_words_enabled = False


def set_security_words(enabled: bool) -> None:
    """Liga/desliga a suspeita por termos de segurança (vírus, malware…)."""
    global _security_words_enabled
    _security_words_enabled = bool(enabled)


def security_words_enabled() -> bool:
    return _security_words_enabled


# Expressões de mais de uma palavra (comparadas com os tokens já normalizados).
SUSPICIOUS_PHRASES: dict[tuple[str, ...], str] = {
    ("free", "robux"): "trapaça em jogos",
    ("nitro", "generator"): "golpe",
    ("nitro", "gen"): "golpe",
    ("mod", "menu"): "trapaça em jogos",
    ("password", "stealer"): "ferramenta de ataque",
    ("token", "grabber"): "ferramenta de ataque",
    ("account", "checker"): "ferramenta de ataque",
    ("uac", "bypass"): "ferramenta de ataque",
    ("amsi", "bypass"): "ferramenta de ataque",
    ("anticheat", "bypass"): "trapaça em jogos",
    ("hwid", "bypass"): "trapaça em jogos",
    ("crack", "patcher"): "pirataria",
}
# Nome suspeito só importa em arquivo que roda código ou carrega programas:
# um .png, .fst (preset) ou .nfo com "crack" no nome não faz nada sozinho.
NAME_RULE_EXTENSIONS = frozenset(
    {".zip", ".rar", ".7z", ".iso", ".img", ".dll", ".msix", ".appx", ".msixbundle"}
)
_LEET = str.maketrans(
    {"4": "a", "3": "e", "0": "o", "1": "i", "5": "s", "7": "t", "@": "a", "$": "s"}
)
_TOKEN = re.compile(r"[a-z0-9@$]+")
_CAMEL = re.compile(r"(?<=[a-z])(?=[A-Z])")
STARTUP_MARKER = ("start menu", "programs", "startup")
# Processos do Windows que só existem dentro de C:\Windows. Um programa com
# esse nome em outro lugar está se passando pelo sistema.
SYSTEM_PROCESS_NAMES = frozenset(
    {
        "svchost", "lsass", "csrss", "winlogon", "wininit", "smss", "services",
        "spoolsv", "dllhost", "taskhostw", "conhost", "rundll32", "regsvr32",
        "lsm", "dwm", "sihost", "ctfmon", "wuauclt", "msiexec", "taskmgr",
    }
)
_DANGEROUS_IN_STARTUP = EXECUTABLE_EXTENSIONS | frozenset({".dll"})


def _extensions(name: str) -> list[str]:
    parts = name.split(".")
    if len(parts) < 2:
        return []
    return ["." + part.strip().lower() for part in parts[1:]]


def read_origin(path: Path) -> tuple[int | None, str | None]:
    """Lê a "marca da Web" que o Windows grava em arquivos baixados.

    Devolve (ZoneId, endereço de origem). Fora do Windows, ou sem a marca,
    devolve (None, None).
    """
    if sys.platform != "win32":
        return None, None
    try:
        with open(f"{path}:Zone.Identifier", encoding="utf-8", errors="replace") as stream:
            content = stream.read(64 * 1024)
    except OSError:
        return None, None
    zone: int | None = None
    origin: str | None = None
    referrer: str | None = None
    for line in content.splitlines():
        key, _, value = line.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if key == "zoneid":
            try:
                zone = int(value)
            except ValueError:
                zone = None
        elif key == "hosturl" and value:
            origin = value
        elif key == "referrerurl" and value:
            referrer = value
    return zone, origin or referrer


def _normalize_tokens(stem: str) -> list[str]:
    """Quebra o nome em palavras: separadores, camelCase e escrita “l33t”."""
    spaced = _CAMEL.sub(" ", stem)
    plain = unicodedata.normalize("NFKD", spaced).encode("ascii", "ignore").decode().lower()
    tokens: list[str] = []
    for raw in _TOKEN.findall(plain):
        if raw.isdigit():
            continue  # versões como 2024 ou 3.12 não viram letras
        tokens.append(raw.translate(_LEET) if any(ch.isalpha() for ch in raw) else raw)
    return tokens


def _custom_words() -> dict[str, str]:
    """Palavras extras do usuário: uma por linha em palavras-suspeitas.txt."""
    path = data_dir() / "palavras-suspeitas.txt"
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}
    words: dict[str, str] = {}
    for line in lines:
        word = "".join(_normalize_tokens(line.split("#", 1)[0]))
        if word:
            words[word] = "lista pessoal"
    return words


def suspicious_name_words(name: str, *, custom_only: bool = False) -> list[tuple[str, str]]:
    """Palavras suspeitas no nome, com a categoria de cada uma.

    ``custom_only``: só as palavras da lista do usuário (palavras-suspeitas.txt).
    """
    stem = name.rsplit(".", 1)[0] if "." in name else name
    tokens = _normalize_tokens(stem)
    if not tokens:
        return []
    if custom_only:
        vocabulary = dict(_custom_words())
        if not vocabulary:
            return []
    else:
        vocabulary = {
            **(SECURITY_WORDS if _security_words_enabled else {}),
            **SUSPICIOUS_WORDS,
            **_custom_words(),
        }
    # Também compara 2–3 palavras vizinhas grudadas ("Boleto Falso" = "boletofalso").
    candidates = list(tokens)
    for size in (2, 3):
        candidates += ["".join(tokens[i : i + size]) for i in range(len(tokens) - size + 1)]
    found: list[tuple[str, str]] = []
    for token in candidates:
        category = vocabulary.get(token)
        if category is not None and (token, category) not in found:
            found.append((token, category))
    if custom_only:
        return found
    for phrase, category in SUSPICIOUS_PHRASES.items():
        size = len(phrase)
        for index in range(len(tokens) - size + 1):
            if tuple(tokens[index : index + size]) == phrase:
                found.append((" ".join(phrase), category))
                break
    # "modmenu", "freerobux" escritos juntos
    joined = "".join(tokens)
    for phrase, category in SUSPICIOUS_PHRASES.items():
        glued = "".join(phrase)
        if len(tokens) == 1 and glued in joined and (" ".join(phrase), category) not in found:
            found.append((" ".join(phrase), category))
    return found


def _inside_windows_dir(path: Path) -> bool:
    windows = os.environ.get("WINDIR") or os.environ.get("SystemRoot")
    if not windows:
        return False
    return str(path).lower().startswith(windows.lower().rstrip("\\") + "\\")


def is_startup_path(path: Path) -> bool:
    parts = [part.lower() for part in path.parts]
    for index in range(len(parts) - len(STARTUP_MARKER) + 1):
        if tuple(parts[index : index + len(STARTUP_MARKER)]) == STARTUP_MARKER:
            return True
    return False


def _read_head(path: Path, size: int) -> bytes:
    try:
        with open_for_scan(path) as stream:
            return stream.read(size)
    except OSError:
        return b""


def analyze_file(
    path: Path,
    *,
    removable: bool = False,
) -> tuple[list[HeuristicFinding], str | None]:
    """Aplica as regras a um arquivo; devolve (sinais encontrados, origem)."""
    findings: list[HeuristicFinding] = []
    name = path.name
    extensions = _extensions(name)
    final_extension = extensions[-1] if extensions else ""

    zone, origin = read_origin(path)
    from_internet = zone is not None and zone >= 3

    if any(character in BIDI_CHARACTERS for character in name):
        findings.append(
            HeuristicFinding(
                "nome-invertido",
                ALTA,
                "Nome com caracteres que invertem o texto",
                "O nome usa caracteres invisíveis que mudam a ordem das letras na "
                "tela. É um truque para esconder a extensão verdadeira "
                f"(o final real do nome é “{final_extension or 'sem extensão'}”).",
            )
        )

    # Qualquer extensão "isca" antes da final conta: boleto.pdf.exe,
    # boleto.pdf.exe.bat, foto.jpg.scr… Também pega programa.exe.bat (o Windows
    # esconde o ".bat" e a pessoa vê só "programa.exe").
    earlier = extensions[:-1]
    decoys = [extension for extension in earlier if extension in DECOY_EXTENSIONS]
    fake_programs = [extension for extension in earlier if extension in DISGUISE_PROGRAMS]
    if final_extension in EXECUTABLE_EXTENSIONS and (decoys or fake_programs):
        shown = "".join(earlier)
        findings.append(
            HeuristicFinding(
                "extensao-dupla",
                ALTA,
                "Extensão dupla (programa fingindo ser outra coisa)",
                f"Com as extensões escondidas, o Windows mostra só “…{shown}”, mas o "
                f"arquivo é na verdade “{final_extension}”: ao abrir, ele seria "
                "executado como programa.",
            )
        )

    if final_extension in DECOY_EXTENSIONS and _read_head(path, 2) == b"MZ":
        findings.append(
            HeuristicFinding(
                "executavel-disfarcado",
                ALTA,
                "Programa do Windows com extensão de documento",
                f"O conteúdo começa como um executável do Windows (MZ), mas a "
                f"extensão é “{final_extension}”.",
            )
        )

    if final_extension == ".lnk":
        content = _read_head(path, _LNK_MAX_BYTES)
        # Atalhos guardam texto em UTF-16; retira os zeros para buscar em ASCII.
        flattened = content.replace(b"\x00", b"")
        interpreter = _LNK_INTERPRETERS.search(flattened)
        if interpreter is not None and _LNK_MARKERS.search(flattened):
            findings.append(
                HeuristicFinding(
                    "atalho-perigoso",
                    ALTA,
                    "Atalho que executa comandos escondidos",
                    "O atalho chama "
                    f"{interpreter.group(0).decode('ascii', 'replace')} com "
                    "parâmetros de comando. É o golpe típico de vírus de pendrive "
                    "e de anexos: parece uma pasta ou documento, mas roda um programa.",
                )
            )

    if final_extension in SCRIPT_EXTENSIONS and (from_internet or removable):
        where = (
            f"baixado da {_ZONE_NAMES.get(zone or 3, 'Internet')}"
            if from_internet
            else "em um pendrive/unidade removível"
        )
        findings.append(
            HeuristicFinding(
                "script-de-fora",
                ALTA if final_extension in RARE_SCRIPT_EXTENSIONS else MEDIA,
                "Script ou programa pequeno vindo de fora",
                f"Arquivo “{final_extension}” {where}. Esse tipo de arquivo executa "
                "comandos direto no Windows e é muito usado para instalar vírus.",
            )
        )

    can_carry_code = (
        final_extension in EXECUTABLE_EXTENSIONS
        or final_extension in SCRIPT_EXTENSIONS
        or final_extension in NAME_RULE_EXTENSIONS
    )
    # A lista do próprio usuário vale para qualquer tipo de arquivo.
    words = suspicious_name_words(name, custom_only=not can_carry_code)
    if words:
        listed = ", ".join(f"“{word}” ({category})" for word, category in words)
        only_security = all(category == SECURITY_CATEGORY for _, category in words)
        if only_security:
            title = "Nome com termo de segurança (vírus, malware…)"
            explanation = (
                f"O nome contém {listed}. Pode ser um arquivo legítimo de segurança "
                "(antivírus, relatório, curso), mas também ferramenta ou amostra "
                "maliciosa — confira a origem antes de abrir."
            )
        else:
            title = "Nome típico de pirataria, trapaça ou ferramenta de ataque"
            explanation = (
                f"O nome contém {listed}. Cracks, ativadores, cheats e "
                "“ferramentas de hacker” são a forma mais comum de pegar vírus: "
                "muitas vezes o próprio arquivo é o vírus."
            )
        findings.append(HeuristicFinding("nome-suspeito", ALTA, title, explanation))

    if final_extension in {".exe", ".scr", ".com", ".dll"} and not _inside_windows_dir(path):
        stem = name.rsplit(".", 1)[0]
        impersonated = sorted(
            {token for token in _normalize_tokens(stem) if token in SYSTEM_PROCESS_NAMES}
        )
        if impersonated:
            findings.append(
                HeuristicFinding(
                    "nome-de-sistema",
                    ALTA,
                    "Programa com nome de processo do Windows fora da pasta do Windows",
                    f"“{impersonated[0]}” é um processo do próprio Windows e só deveria "
                    "existir dentro de C:\\Windows. Vírus usam esses nomes para "
                    "passar despercebidos no Gerenciador de Tarefas.",
                )
            )

    if is_startup_path(path) and final_extension in _DANGEROUS_IN_STARTUP:
        findings.append(
            HeuristicFinding(
                "inicializacao",
                MEDIA if final_extension == ".lnk" else ALTA,
                "Programa colocado para iniciar junto com o Windows",
                "Este arquivo está na pasta Inicializar: ele roda sozinho toda vez "
                "que o Windows liga. Vírus fazem isso para voltar depois de "
                "reiniciar. Se você não instalou nada agora, desconfie.",
            )
        )

    return findings, origin


def _is_hidden(path: Path) -> bool:
    try:
        info = path.lstat()
    except OSError:
        return False
    attributes = getattr(info, "st_file_attributes", None)
    if attributes is not None:
        hidden = getattr(stat, "FILE_ATTRIBUTE_HIDDEN", 2)
        system = getattr(stat, "FILE_ATTRIBUTE_SYSTEM", 4)
        return bool(attributes & (hidden | system))
    return path.name.startswith(".")


def check_drive_root(root: Path) -> list[tuple[Path, HeuristicFinding]]:
    """Procura, na raiz de um pendrive, os sinais clássicos de vírus de pendrive."""
    alerts: list[tuple[Path, HeuristicFinding]] = []
    try:
        entries = list(os.scandir(root))
    except OSError:
        return alerts
    names = {entry.name.lower(): entry for entry in entries}
    for entry in entries:
        lowered = entry.name.lower()
        try:
            is_dir = entry.is_dir(follow_symlinks=False)
        except OSError:
            continue
        if is_dir and _is_hidden(Path(entry.path)):
            shortcut = names.get(f"{lowered}.lnk")
            if shortcut is not None:
                alerts.append(
                    (
                        Path(entry.path),
                        HeuristicFinding(
                            "pasta-trocada-por-atalho",
                            ALTA,
                            "Pasta escondida trocada por atalho",
                            f"A pasta “{entry.name}” foi escondida e no lugar dela há "
                            f"o atalho “{shortcut.name}”. Esse é o sinal clássico de "
                            "vírus de pendrive: quem clica no atalho roda o vírus e "
                            "depois vê a pasta, sem perceber nada.",
                        ),
                    )
                )
        elif lowered == "autorun.inf" and not is_dir:
            alerts.append(
                (
                    Path(entry.path),
                    HeuristicFinding(
                        "autorun",
                        MEDIA,
                        "Arquivo autorun.inf no pendrive",
                        "O autorun.inf tentava executar programas automaticamente "
                        "ao conectar o pendrive. O Windows atual ignora isso em "
                        "pendrives, mas a presença dele costuma indicar infecção "
                        "antiga ou programa suspeito.",
                    ),
                )
            )
    return alerts
