"""Check repository-relative inline links used in the foundation documents."""
import re
from pathlib import Path
import unittest
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]


class FoundationDocuments(unittest.TestCase):
    def test_relative_links(self):
        documents = [*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md"),
                     *(ROOT / ".github").rglob("*.md")]
        for document in documents:
            fenced = False
            for line in document.read_text().splitlines():
                if line.startswith("```"):
                    fenced = not fenced
                    continue
                if fenced:
                    continue
                for target in re.findall(r"\[[^\]]+\]\(([^) ]+)\)", line):
                    url = urlsplit(target)
                    if url.scheme or not url.path:
                        continue
                    with self.subTest(document=document.name, target=target):
                        self.assertTrue((document.parent / unquote(url.path)).is_file())
            self.assertFalse(fenced, f"unclosed code fence in {document}")
