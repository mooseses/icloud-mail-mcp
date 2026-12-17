"""Offline tests: the HTML sanitizer checks every srcset candidate, not only
the leading one."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mail_compose import _bad_url, sanitize_html  # noqa: E402

PNG = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="


class SrcsetTests(unittest.TestCase):
    def test_javascript_after_leading_candidate_is_stripped(self):
        value = "https://example.com/a.jpg 1x, javascript:alert(1) 2x"
        self.assertTrue(_bad_url(value, "srcset"))
        out, removed = sanitize_html(f'<img src="https://example.com/a.jpg" srcset="{value}">')
        self.assertNotIn("srcset", out)
        self.assertNotIn("javascript:", out)
        self.assertIn("unsafe links", removed)

    def test_legit_multi_candidate_set_survives(self):
        value = f"{PNG} 1x, https://example.com/photo.jpg 2x"
        self.assertFalse(_bad_url(value, "srcset"))
        out, removed = sanitize_html(f'<img srcset="{value}">')
        self.assertIn("srcset=", out)
        self.assertIn("https://example.com/photo.jpg 2x", out)
        self.assertNotIn("unsafe links", removed)

    def test_inline_svg_candidate_stays_blocked(self):
        svg = "data:image/svg+xml,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%2F%3E"
        for value in (f"{svg} 1x", f"https://example.com/a.jpg 1x, {svg} 2x"):
            self.assertTrue(_bad_url(value, "srcset"), value)
            out, removed = sanitize_html(f'<img srcset="{value}">')
            self.assertNotIn("svg", out)
            self.assertIn("unsafe links", removed)


if __name__ == "__main__":
    unittest.main()
