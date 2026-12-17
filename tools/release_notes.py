"""Confere a tag do release e extrai as notas da versão do CHANGELOG.md.

Uso (no GitHub Actions): python tools/release_notes.py v1.0.0 build/release-notes.md
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SMARTSCREEN = """
---

**Primeira vez instalando?** O instalador não tem assinatura digital paga, então o
Windows pode mostrar “O Windows protegeu o computador”. Clique em **Mais
informações → Executar assim mesmo**. Instala só para o seu usuário, sem pedir
administrador.

- `GGUARD-Instalador.exe` — instalador da versão {version} (atalho no Menu Iniciar,
  “Iniciar com o Windows”, desinstalar pelo Painel de Controle).
- `GGUARD-Portatil.zip` — sem instalar: extraia e abra `GGUARD.exe`.

Link que sempre baixa a versão mais nova:
`https://github.com/srfernandes777-pixel/gguard/releases/latest/download/GGUARD-Instalador.exe`
"""


def project_version() -> str:
    text = (ROOT / "gguard" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'__version__\s*=\s*"([^"]+)"', text)
    if match is None:
        raise SystemExit("versão não encontrada em gguard/__init__.py")
    return match.group(1)


def changelog_section(version: str, changelog: str) -> str:
    pattern = re.compile(
        rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)", re.MULTILINE | re.DOTALL
    )
    match = pattern.search(changelog)
    if match is None:
        raise SystemExit(f"CHANGELOG.md não tem a seção ## [{version}]")
    return match.group(1).strip()


def build_notes(tag: str, changelog: str, version: str) -> str:
    if tag.lstrip("v") != version:
        raise SystemExit(
            f"a tag {tag} não bate com a versão do código ({version}); "
            "atualize gguard/__init__.py e pyproject.toml"
        )
    return changelog_section(version, changelog) + "\n" + SMARTSCREEN.format(version=version)


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("uso: release_notes.py TAG ARQUIVO_SAIDA")
        return 2
    version = project_version()
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    notes = build_notes(argv[1], changelog, version)
    target = Path(argv[2])
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(notes, encoding="utf-8")
    print(f"Notas da versão {version} gravadas em {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
