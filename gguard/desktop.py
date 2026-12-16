"""Ponto de entrada do executável do Windows (GGUARD.exe)."""

import sys


def main() -> int:
    arguments = sys.argv[1:]
    if "--desinstalar" in arguments:
        # Usado pelo desinstalador: fecha tudo e remove os arquivos-isca.
        from gguard.control import prepare_uninstall

        return 0 if prepare_uninstall() else 1
    if "--parar" in arguments:
        # Usado pelo instalador: fecha painel e guarda sem mudar a configuração.
        from gguard.control import stop_everything

        return 0 if stop_everything() else 1
    if "--service" in arguments:
        # Guarda 24h em segundo plano, sem janela.
        from gguard.service import run_service

        settings = None
        if "--settings" in arguments:
            index = arguments.index("--settings")
            if index + 1 < len(arguments):
                settings = arguments[index + 1]
        return run_service(settings)
    from gguard.gui import run_gui

    return run_gui(background="--background" in arguments)


if __name__ == "__main__":
    raise SystemExit(main())
