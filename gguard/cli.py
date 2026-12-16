import argparse
from collections.abc import Sequence
from pathlib import Path

from .clamav import (
    ClamAVError,
    ClamAVStatus,
    database_age_label,
    inspect_clamav,
    scan_with_clamav,
)
from .feeds import load_all_signatures
from .models import FileScanResult, ScanReport, ScanStatus
from .reporting import save_report_json
from .scanner import scan_path
from .signatures import SignatureFormatError

DEFAULT_SIGNATURES = Path(__file__).parent / "data" / "signatures.json"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gguard",
        description="Scanner educativo de arquivos em modo somente leitura.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan_parser = subparsers.add_parser("scan", help="analisa um arquivo ou pasta")
    scan_parser.add_argument("path", type=Path, help="arquivo ou pasta para analisar")
    scan_parser.add_argument(
        "--palavras-seguranca",
        dest="security_words",
        action="store_true",
        help="também suspeita de nomes com vírus, malware, ransomware, phishing…",
    )
    scan_parser.add_argument(
        "--engine",
        choices=("sha256", "clamav"),
        default="sha256",
        help="motor explícito de análise (padrão: sha256; sem fallback automático)",
    )
    scan_parser.add_argument(
        "--signatures",
        type=Path,
        default=None,
        help="base local para o motor sha256 (padrão: lista incluída no pacote)",
    )
    scan_parser.add_argument(
        "--clamav-executable",
        type=Path,
        help="caminho explícito para clamscan/clamscan.exe (alternativa ao PATH)",
    )
    scan_parser.add_argument(
        "--json-report",
        type=Path,
        help="salva o relatório JSON localmente no caminho informado (não sobrescreve)",
    )
    gui_parser = subparsers.add_parser("gui", help="abre a interface gráfica")
    gui_parser.add_argument(
        "--background",
        action="store_true",
        help="inicia minimizado na bandeja com a guarda 24h ligada",
    )
    guard_parser = subparsers.add_parser(
        "guard",
        help="vigia pastas em tempo real e analisa cada arquivo novo (Ctrl+C encerra)",
    )
    guard_parser.add_argument(
        "folders",
        type=Path,
        nargs="*",
        help="pastas a vigiar (padrão: Downloads, Área de Trabalho e Documentos)",
    )
    guard_parser.add_argument(
        "--signatures",
        type=Path,
        default=None,
        help="base local SHA-256 (padrão: lista incluída no pacote)",
    )
    guard_parser.add_argument(
        "--verbose",
        action="store_true",
        help="mostra também os arquivos sem correspondência",
    )
    audit_parser = subparsers.add_parser(
        "audit", help="mostra a auditoria: alertas e ações, com motivo e resultado"
    )
    audit_parser.add_argument("--limit", type=int, default=50, help="quantas entradas mostrar")
    service_parser = subparsers.add_parser(
        "service",
        help="roda a guarda 24h em segundo plano, sem janela (usado pelo painel)",
    )
    service_parser.add_argument(
        "--settings", default=None, help="arquivo .ini de configurações (testes)"
    )
    quarantine_parser = subparsers.add_parser(
        "quarantine", help="lista, isola, restaura ou exclui arquivos da quarentena"
    )
    quarantine_actions = quarantine_parser.add_subparsers(dest="action", required=True)
    quarantine_actions.add_parser("list", help="mostra os arquivos isolados")
    isolate_parser = quarantine_actions.add_parser("add", help="isola um arquivo")
    isolate_parser.add_argument("path", type=Path)
    isolate_parser.add_argument("--reason", default="Isolado pela linha de comando")
    restore_parser = quarantine_actions.add_parser("restore", help="restaura um arquivo")
    restore_parser.add_argument("id", help="identificador (as primeiras letras bastam)")
    restore_parser.add_argument(
        "--trust", action="store_true", help="confia no arquivo e não alerta mais sobre ele"
    )
    delete_parser = quarantine_actions.add_parser("delete", help="exclui definitivamente")
    delete_parser.add_argument("id")
    for action_parser in (isolate_parser, restore_parser, delete_parser):
        action_parser.add_argument(
            "--yes", action="store_true", help="não pede confirmação"
        )
    guard_parser.add_argument(
        "--palavras-seguranca",
        dest="security_words",
        action="store_true",
        help="também suspeita de nomes com vírus, malware, ransomware, phishing…",
    )
    guard_parser.add_argument(
        "--whole",
        action="store_true",
        help="protege o computador inteiro (todos os discos, só tipos perigosos fora das pastas)",
    )
    guard_parser.add_argument(
        "--no-drives",
        action="store_true",
        help="não vigia nem verifica pendrives/HDs externos ao conectar",
    )
    feeds_parser = subparsers.add_parser(
        "assinaturas",
        help="hashes reais de malware do MalwareBazaar (abuse.ch): chave, atualizar, importar",
    )
    feeds_actions = feeds_parser.add_subparsers(dest="action", required=True)
    feeds_actions.add_parser("status", help="quantos hashes há e quando atualizou")
    feeds_actions.add_parser(
        "chave", help="pede a Auth-Key do abuse.ch (sem eco) e guarda protegida"
    )
    feeds_actions.add_parser("apagar-chave", help="apaga a chave salva")
    update_parser = feeds_actions.add_parser("atualizar", help="baixa a lista do abuse.ch")
    update_parser.add_argument(
        "--completa", action="store_true", help="baixa a base completa (dezenas de MB)"
    )
    import_parser = feeds_actions.add_parser(
        "importar", help="importa um CSV/TXT/ZIP baixado pelo navegador"
    )
    import_parser.add_argument("arquivo", type=Path)
    subparsers.add_parser(
        "parar", help="fecha o painel e desliga a guarda (sem mudar a configuração)"
    )
    subparsers.add_parser("demo", help="demonstra uma correspondência com fixture benigna")
    subparsers.add_parser(
        "clamav-info",
        help="mostra as versões locais do mecanismo e das bases ClamAV",
    )
    return parser


def _print_clamav_status(status: ClamAVStatus) -> None:
    if status.executable is None:
        print("ClamAV: não disponível.")
    else:
        print(f"Executável: {status.executable}")
    print(f"Versão do mecanismo: {status.engine_version or 'não foi possível determinar'}")
    print(
        "Base diária reportada pelo clamscan: "
        f"{status.daily_version or 'versão desconhecida'} "
        f"({status.daily_build_time or 'data desconhecida'})"
    )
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
            print(f"Base {name}: não foi possível determinar ({reason})")
            print(f"Idade do metadado {name}: {database_age_label(None)}")
            continue
        print(
            f"Base {name}: versão {database.version or 'não foi possível determinar'}; "
            f"compilada em {database.build_time or 'data não foi possível determinar'}; "
            f"idade do metadado: {database_age_label(database.build_time)}"
        )
    for diagnostic in status.diagnostics:
        print(f"Aviso: {diagnostic}")
    print(
        "O GGUARD não verifica se as definições estão atuais e não as atualiza."
    )


def _print_result(result: FileScanResult) -> None:
    if result.status is ScanStatus.MATCH:
        record = result.signature
        if record is None:
            details = result.signature_name or "Registro de assinatura indisponível"
        else:
            details = (
                f"{record.name} [{record.identifier}] — {record.description}; "
                f"fonte: {record.source}; "
                f"revisão: {record.reviewed_at or 'não informada'}"
                f"/{record.revision if record.revision is not None else 'legado'}"
            )
            if record.source_url:
                details += f"; URL: {record.source_url}"
        if result.sha256:
            print(
                f"[CORRESPONDÊNCIA] {result.path} — {details} "
                f"(SHA-256: {result.sha256})"
            )
        else:
            print(f"[CORRESPONDÊNCIA] {result.path} — ClamAV: {details}")
    elif result.status is ScanStatus.CLEAN:
        print(f"[SEM DETECÇÃO CLAMAV] {result.path}")
    elif result.status is ScanStatus.SUSPICIOUS:
        print(f"[SUSPEITO] {result.path}")
        for finding in result.findings:
            print(f"    • {finding.title} (gravidade {finding.severity}): {finding.detail}")
        if result.origin:
            print(f"    Origem: {result.origin}")
    elif result.status is ScanStatus.UNCLASSIFIED:
        print(f"[NÃO CLASSIFICADO] {result.path} (SHA-256: {result.sha256})")
    else:
        print(f"[ERRO] {result.path}: {result.error}")


def _print_report(report: ScanReport) -> None:
    for result in report.results:
        _print_result(result)

    summary = (
        f"\nResumo: {len(report.results)} arquivo(s), "
        f"{len(report.matches)} correspondência(s), "
        f"{len(report.suspicious)} suspeito(s)"
    )
    if report.engine == "clamav":
        summary += f", {len(report.clean)} sem detecção ClamAV"
    else:
        summary += f", {len(report.unclassified)} não classificado(s)"
    summary += (
        f", {len(report.errors)} erro(s), "
        f"{report.skipped_symlinks} link(s) simbólico(s) ignorado(s)."
    )
    print(summary)
    if report.skipped_symlinks and not report.results:
        print("Alvo simbólico ignorado; o link e seu destino não foram analisados.")
    if report.engine == "clamav":
        print(
            f"Motor: ClamAV local ({report.engine_executable or 'clamscan'}). "
            "O GGUARD não confirma nem atualiza a atualidade "
            "das assinaturas; atualize-as diretamente pelo ClamAV."
        )
        for diagnostic in report.engine_diagnostics:
            print(f"ClamAV: {diagnostic}")
        print(
            "Sem detecção pelo ClamAV não prova segurança. A integração não é "
            "certificada nem oferece proteção em tempo real."
        )
    if report.unclassified:
        print(
            "Aviso: não classificado NÃO significa seguro. "
            "A lista local pode estar incompleta."
        )
    if report.cancelled:
        print("Aviso: análise interrompida; o resultado é parcial e inconclusivo.")


def _print_demo_report(report: ScanReport) -> None:
    print("DEMONSTRAÇÃO LOCAL — fixture textual benigna criada pelo GGUARD.")
    if report.matches:
        record = report.matches[0].signature
        if record is None:
            raise RuntimeError("registro de demonstração não foi retornado pelo scanner")
        print(
            f"CORRESPONDÊNCIA DE DEMONSTRAÇÃO: {record.name} [{record.identifier}]"
        )
        print(f"Descrição: {record.description}")
        print(f"Fonte: {record.source}")
        print(
            "Resultado: o scanner comparou a fixture com a assinatura temporária "
            "corretamente. Isto NÃO é detecção de malware."
        )
        return
    if report.cancelled:
        print("Demonstração cancelada antes de terminar.")
        return
    raise RuntimeError("não foi encontrada a correspondência esperada na demonstração")


def _confirm(question: str, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    try:
        answer = input(f"{question} [s/N] ")
    except EOFError:
        return False
    return answer.strip().lower() in {"s", "sim", "y", "yes"}


def _run_quarantine(args: argparse.Namespace) -> int:
    from .quarantine import DEFAULT_TRUSTED, Quarantine, QuarantineError, free_name

    quarantine = Quarantine()
    try:
        if args.action == "list":
            entries = quarantine.entries()
            if not entries:
                print("A quarentena está vazia.")
            for entry in entries:
                print(f"{entry.identifier[:8]}  {entry.quarantined_at}  {entry.original_path}")
                print(f"          {entry.reason}")
            return 0
        if args.action == "add":
            if not _confirm(f"Isolar {args.path}?", args.yes):
                print("Nada foi feito.")
                return 1
            entry = quarantine.isolate(args.path, args.reason)
            print(f"Isolado: {entry.original_path} (id {entry.identifier[:8]})")
            return 0
        entry = quarantine.get(args.id)
        if args.action == "restore":
            original = Path(entry.original_path)
            target = free_name(original) if original.exists() else original
            if not _confirm(f"Restaurar {entry.name} em {target}?", args.yes):
                print("Nada foi feito.")
                return 1
            if args.trust:
                DEFAULT_TRUSTED.add(entry.sha256)
            print(f"Restaurado em: {quarantine.restore(entry.identifier, target)}")
            return 0
        if not _confirm(f"Excluir {entry.name} para sempre? Não dá para desfazer.", args.yes):
            print("Nada foi feito.")
            return 1
        quarantine.delete(entry.identifier)
        print(f"Excluído definitivamente: {entry.name}")
        return 0
    except (QuarantineError, OSError) as error:
        print(f"Erro: {error}")
        return 2


def _run_guard(
    folders: list[Path],
    signatures_path: Path | None,
    *,
    verbose: bool,
    no_drives: bool = False,
    whole: bool = False,
) -> int:
    import time
    from datetime import datetime

    from .guard import (
        DriveEvent,
        GuardEvent,
        RealTimeGuard,
        default_protected_folders,
        default_watch_folders,
        guard_data_dir,
    )

    try:
        signatures = load_all_signatures(signatures_path or DEFAULT_SIGNATURES)
    except (OSError, SignatureFormatError) as error:
        print(f"Erro: {error}")
        return 2

    def on_event(event: GuardEvent) -> None:
        stamp = event.timestamp.strftime("%H:%M:%S")
        if event.source == "processo" and event.is_alert:
            print(f"[{stamp}] [PROGRAMA SUSPEITO] {event.result.path}")
            for finding in event.result.findings:
                print(f"    • {finding.title}: {finding.detail}")
            return
        if event.is_ransomware:
            print(f"[{stamp}] !!! POSSÍVEL RANSOMWARE em {event.result.path}")
            for finding in event.result.findings:
                print(finding.detail)
            return
        if event.is_alert or event.is_error or verbose:
            print(f"[{stamp}] ", end="")
            _print_result(event.result)
        elif event.note:
            print(f"[{stamp}] [{event.note.upper()}] {event.result.path}")

    log_path = guard_data_dir() / "deteccoes.jsonl"
    def on_drive(event: DriveEvent) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        if event.kind == "verificacao-inicial" and event.report is not None:
            print(
                f"[{stamp}] Verificação inicial: {len(event.report.results)} arquivo(s) "
                f"de risco, {event.alerts} alerta(s)."
            )
        elif event.kind == "verificada" and event.report is not None:
            print(
                f"[{stamp}] Unidade {event.root} verificada: "
                f"{len(event.report.results)} item(ns), {event.alerts} alerta(s)."
            )
        else:
            print(f"[{stamp}] Unidade {event.root} {event.kind}.")

    guard = RealTimeGuard(
        signatures,
        on_event,
        detection_log=log_path,
        watch_removable=not no_drives,
        on_drive=on_drive,
        whole_computer=whole,
        initial_scan=True,
        ransomware_protection=True,
        protected_folders=default_protected_folders(),
        process_protection=True,
    )
    try:
        watched = guard.start(folders or default_watch_folders())
    except (OSError, ValueError) as error:
        print(f"Erro ao ligar a guarda: {error}")
        return 2
    print("GGUARD de guarda. Pastas vigiadas:")
    broad = set(guard.broad_roots)
    for folder in watched:
        suffix = " (computador inteiro: só tipos perigosos)" if folder in broad else ""
        print(f"  • {folder}{suffix}")
    if not no_drives:
        print("  • pendrives e HDs externos (verificados ao conectar)")
    print(f"Detecções também são gravadas em: {log_path}")
    print("Pressione Ctrl+C para encerrar.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        guard.stop()
    stats = guard.stats
    print(
        f"\nGuarda encerrada: {stats.analyzed} analisado(s), "
        f"{stats.detections} detecção(ões), {stats.suspicious} suspeito(s), "
        f"{stats.errors} erro(s)."
    )
    return 1 if stats.detections or stats.suspicious else 0


def _run_feeds(args: argparse.Namespace) -> int:
    import getpass

    from . import audit
    from .feeds import (
        AUTH_PORTAL,
        FeedError,
        FeedUpdater,
        delete_auth_key,
        save_auth_key,
    )

    updater = FeedUpdater()
    try:
        if args.action == "status":
            print(updater.database.status().describe())
            return 0
        if args.action == "chave":
            print(f"Crie uma chave grátis em {AUTH_PORTAL} e cole abaixo (não aparece na tela).")
            save_auth_key(getpass.getpass("Auth-Key: "))
            print("Chave salva. Teste com: gguard assinaturas atualizar")
            return 0
        if args.action == "apagar-chave":
            delete_auth_key()
            print("Chave apagada (os hashes já baixados continuam valendo).")
            return 0
        if args.action == "atualizar":
            print("Baixando do abuse.ch…")
            result = updater.update(full=args.completa)
        else:
            result = updater.import_file(args.arquivo)
    except FeedError as error:
        print(f"Erro: {error}")
        audit.record("assinaturas", source="linha-de-comando", reason=str(error), outcome="falhou")
        return 2
    print(result.describe())
    audit.record(
        "assinaturas",
        source="linha-de-comando",
        reason=result.describe(),
        details={"recebidos": result.received, "total": result.total},
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if getattr(args, "security_words", False):
        from .heuristics import set_security_words

        set_security_words(True)
    if args.command == "gui":
        try:
            from .gui import run_gui

            return run_gui(background=args.background)
        except ImportError:
            print(
                "Erro: a interface gráfica requer PySide6. "
                "Instale as dependências com 'python -m pip install -e .'."
            )
            return 2

    if args.command == "demo":
        try:
            from .demo import run_demo

            report = run_demo()
            _print_demo_report(report)
        except (OSError, ValueError, RuntimeError) as error:
            print(f"Erro na demonstração local: {error}")
            return 2
        return 2 if report.cancelled else 0

    if args.command == "audit":
        from .audit import read_entries

        entries = read_entries(limit=max(1, args.limit))
        if not entries:
            print("Nada registrado ainda.")
        for entry in reversed(entries):
            print(entry.line())
        return 0

    if args.command == "service":
        from .service import run_service

        return run_service(args.settings)

    if args.command == "quarantine":
        return _run_quarantine(args)

    if args.command == "assinaturas":
        return _run_feeds(args)

    if args.command == "parar":
        from .control import stop_everything

        stopped = stop_everything()
        print("GGUARD fechado." if stopped else "O GGUARD não fechou a tempo.")
        return 0 if stopped else 1

    if args.command == "guard":
        return _run_guard(
            args.folders,
            args.signatures,
            verbose=args.verbose,
            no_drives=args.no_drives,
            whole=args.whole,
        )

    if args.command == "clamav-info":
        status = inspect_clamav()
        _print_clamav_status(status)
        return 0 if status.engine_version is not None else 2

    if args.engine == "sha256" and args.clamav_executable is not None:
        print("Erro: --clamav-executable só pode ser usado com --engine clamav.")
        return 2
    if args.engine == "clamav" and args.signatures is not None:
        print("Erro: --signatures só pode ser usado com --engine sha256.")
        return 2

    try:
        if args.engine == "sha256":
            signatures = load_all_signatures(args.signatures or DEFAULT_SIGNATURES)
            report = scan_path(args.path, signatures)
        else:
            report = scan_with_clamav(
                args.path,
                executable=args.clamav_executable,
            )
    except (OSError, ValueError, SignatureFormatError, ClamAVError) as error:
        print(f"Erro: {error}")
        return 2

    _print_report(report)
    if args.json_report is not None:
        try:
            saved_path = save_report_json(report, args.json_report)
        except OSError as error:
            print(f"Erro ao salvar relatório JSON: {error}")
            return 2
        print(f"Relatório JSON salvo em: {saved_path}")

    if report.cancelled:
        return 2
    if report.engine == "clamav" and report.engine_exit_code is not None:
        return report.engine_exit_code
    if report.errors:
        return 2
    if report.matches or report.suspicious:
        return 1
    return 0
