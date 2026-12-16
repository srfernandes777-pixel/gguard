import unittest

from gguard.cli import DEFAULT_SIGNATURES
from gguard.demo import run_demo
from gguard.models import ScanStatus


class DemoTests(unittest.TestCase):
    def test_demo_matches_a_benign_temporary_fixture(self) -> None:
        report = run_demo()

        self.assertEqual(len(report.matches), 1)
        result = report.matches[0]
        self.assertEqual(result.status, ScanStatus.MATCH)
        self.assertEqual(result.signature.identifier, "DEMONSTRACAO")
        self.assertEqual(result.signature.name, "DEMONSTRAÇÃO")
        self.assertIn("não representa malware", result.signature.description)
        self.assertEqual(result.signature.source, "fixture local gerada pelo GGUARD")
        self.assertFalse(result.path.exists())

    def test_demo_does_not_change_the_packaged_signature_database(self) -> None:
        database_before = DEFAULT_SIGNATURES.read_bytes()

        run_demo()

        self.assertEqual(DEFAULT_SIGNATURES.read_bytes(), database_before)


if __name__ == "__main__":
    unittest.main()
