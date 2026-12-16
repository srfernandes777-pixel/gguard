import hashlib
import json
import tempfile
from datetime import date
from pathlib import Path
from threading import Event

from .models import ScanReport
from .scanner import ResultCallback, scan_path
from .signatures import load_signatures

_DEMO_CONTENT = (
    "GGUARD: texto benigno gerado localmente para demonstrar uma comparação SHA-256.\n"
)


def run_demo(
    on_result: ResultCallback | None = None,
    cancel_event: Event | None = None,
) -> ScanReport:
    """Executa uma comparação ilustrativa em arquivos descartáveis e benignos."""
    with tempfile.TemporaryDirectory(prefix="gguard-demo-") as temporary_directory:
        demo_dir = Path(temporary_directory)
        fixture_path = demo_dir / "fixture-benigna.txt"
        database_path = demo_dir / "assinaturas-demo.json"
        fixture_path.write_text(_DEMO_CONTENT, encoding="utf-8")
        digest = hashlib.sha256(fixture_path.read_bytes()).hexdigest()

        signature_database = {
            "schema_version": 1,
            "signatures": [
                {
                    "id": "DEMONSTRACAO",
                    "name": "DEMONSTRAÇÃO",
                    "description": (
                        "Fixture textual benigna gerada localmente para demonstrar "
                        "a comparação; não representa malware."
                    ),
                    "source": "fixture local gerada pelo GGUARD",
                    "sha256": [digest],
                    "reviewed_at": date.today().isoformat(),
                    "revision": 1,
                }
            ],
        }
        with database_path.open("w", encoding="utf-8") as signature_file:
            json.dump(signature_database, signature_file, ensure_ascii=False, indent=2)

        report = scan_path(
            fixture_path,
            load_signatures(database_path),
            on_result=on_result,
            cancel_event=cancel_event,
        )
        if not report.cancelled and not report.matches:
            raise RuntimeError("a fixture local não correspondeu à assinatura de demonstração")
        return report
