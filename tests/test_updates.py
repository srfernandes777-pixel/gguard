import io
import json
import unittest
import urllib.error

from gguard import __version__
from gguard.updates import (
    RELEASES_PAGE,
    UpdateError,
    check_due,
    fetch_latest,
    is_newer,
    parse_version,
    safe_release_url,
)


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def opener_for(payload, seen=None):
    def opener(request, timeout):
        if seen is not None:
            seen.append(request)
        if isinstance(payload, Exception):
            raise payload
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        return FakeResponse(body)

    return opener


class VersionTests(unittest.TestCase):
    def test_compares_numbers_not_text(self) -> None:
        self.assertEqual(parse_version("v1.10.2"), (1, 10, 2))
        self.assertEqual(parse_version("2.0"), (2, 0, 0))
        self.assertIsNone(parse_version("v1.2.3-beta"))
        self.assertTrue(is_newer("1.10.0", "1.9.9"))
        self.assertTrue(is_newer("v1.1.1", "1.1.0"))
        self.assertFalse(is_newer("1.1.0", "1.1.0"))
        self.assertFalse(is_newer("1.0.9", "1.1.0"))
        self.assertFalse(is_newer("lixo", "1.1.0"))

    def test_only_links_of_this_repository_are_opened(self) -> None:
        good = "https://github.com/srfernandes777-pixel/gguard/releases/tag/v1.2.0"
        self.assertEqual(safe_release_url(good), good)
        for bad in (
            "http://github.com/srfernandes777-pixel/gguard/releases/tag/v1.2.0",
            "https://github.com.evil.com/srfernandes777-pixel/gguard/releases/x",
            "https://github.com/outra-pessoa/gguard/releases/tag/v9",
            "https://evil.com/GGUARD-Instalador.exe",
            None,
            42,
        ):
            self.assertEqual(safe_release_url(bad), RELEASES_PAGE)

    def test_once_a_day(self) -> None:
        self.assertTrue(check_due(None, 1000.0))
        self.assertFalse(check_due(1000.0, 1000.0 + 3600))
        self.assertTrue(check_due(1000.0, 1000.0 + 24 * 3600))
        self.assertTrue(check_due(1000.0, 500.0))  # relógio voltou: consulta


class FetchTests(unittest.TestCase):
    def test_reads_latest_release(self) -> None:
        seen: list = []
        info = fetch_latest(
            opener_for(
                {
                    "tag_name": "v9.1.0",
                    "html_url": "https://github.com/srfernandes777-pixel/gguard/releases/tag/v9.1.0",
                    "draft": False,
                    "prerelease": False,
                },
                seen,
            )
        )
        self.assertEqual(info.version, "9.1.0")
        self.assertTrue(info.is_newer)
        self.assertEqual(info.current, __version__)
        self.assertTrue(info.url.endswith("/v9.1.0"))
        self.assertEqual(
            seen[0].full_url,
            "https://api.github.com/repos/srfernandes777-pixel/gguard/releases/latest",
        )
        self.assertIn("GGUARD/", seen[0].get_header("User-agent"))

    def test_same_version_is_not_newer(self) -> None:
        info = fetch_latest(opener_for({"tag_name": f"v{__version__}", "html_url": None}))
        self.assertFalse(info.is_newer)
        self.assertEqual(info.url, RELEASES_PAGE)

    def test_errors_become_friendly(self) -> None:
        cases = [
            (urllib.error.HTTPError("x", 403, "x", {}, None), "limitou"),
            (urllib.error.HTTPError("x", 404, "x", {}, None), "nenhuma versão"),
            (urllib.error.URLError("sem rede"), "sem conexão"),
            (b"<html>", "formato inesperado"),
            ({"tag_name": "v2.0.0", "prerelease": True}, "formato inesperado"),
            ({"tag_name": "nightly"}, "não entendi"),
            (b"x" * (600 * 1024), "grande demais"),
        ]
        for payload, expected in cases:
            with self.assertRaises(UpdateError) as caught:
                fetch_latest(opener_for(payload))
            self.assertIn(expected, str(caught.exception))

if __name__ == "__main__":
    unittest.main()
