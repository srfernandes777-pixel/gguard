"""Gera o arquivo de versão do GGUARD.exe (Propriedades > Detalhes no Windows).

Uso: python tools/windows_version_info.py build/version_info.txt
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = """# Gerado por tools/windows_version_info.py — não edite.
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers={numbers},
    prodvers={numbers},
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable('041604B0', [
        StringStruct('CompanyName', 'GGUARD'),
        StringStruct('FileDescription', 'GGUARD'),
        StringStruct('FileVersion', '{version}'),
        StringStruct('InternalName', 'GGUARD'),
        StringStruct('LegalCopyright', 'Projeto educacional GGUARD'),
        StringStruct('OriginalFilename', 'GGUARD.exe'),
        StringStruct('ProductName', 'GGUARD'),
        StringStruct('ProductVersion', '{version}'),
        StringStruct('Comments', 'Antivírus educacional: guarda 24h, quarentena e assinaturas')
      ])
    ]),
    VarFileInfo([VarStruct('Translation', [1046, 1200])])
  ]
)
"""


def project_version() -> str:
    text = (ROOT / "gguard" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'__version__\s*=\s*"([^"]+)"', text)
    if match is None:
        raise SystemExit("versão não encontrada em gguard/__init__.py")
    return match.group(1)


def version_numbers(version: str) -> tuple[int, int, int, int]:
    parts = [int(part) for part in re.findall(r"\d+", version)[:4]]
    parts += [0] * (4 - len(parts))
    return (parts[0], parts[1], parts[2], parts[3])


def render(version: str) -> str:
    return TEMPLATE.format(version=version, numbers=version_numbers(version))


def main(argv: list[str]) -> int:
    target = Path(argv[1]) if len(argv) > 1 else ROOT / "build" / "version_info.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render(project_version()), encoding="utf-8")
    print(f"Versão {project_version()} gravada em {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
