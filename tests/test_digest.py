"""Offline tests: the catalog is faked and files go to a temporary folder."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import digest


def entry(number, added="2026-01-01", **extra):
    return {"cveID": f"CVE-2026-{number}", "dateAdded": added, "vendorProject": "V", "product": "P", **extra}


class Digest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "README.md").write_text(f"top\n{digest.START}\nold\n{digest.END}\nbottom\n", encoding="utf-8")
        for name, value in {
            "ROOT": self.root,
            "SEEN": self.root / "data" / "seen.txt",
            "README": self.root / "README.md",
        }.items():
            patcher = mock.patch.object(digest, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_with(self, *entries):
        catalog = {"vulnerabilities": list(entries)} if entries else None
        with mock.patch.object(digest, "fetch", return_value=catalog), mock.patch("builtins.print"):
            digest.main()

    def page(self):
        (page,) = self.root.glob("digests/*/*/*.md")
        return page.read_text(encoding="utf-8")

    def test_lists_only_new_entries(self):
        digest.write(digest.SEEN, "CVE-2026-1\n")
        self.run_with(entry(1), entry(2))
        self.assertIn("CVE-2026-2", self.page())
        self.assertNotIn("CVE-2026-1]", self.page())

    def test_second_run_changes_nothing(self):
        self.run_with(entry(1))
        before = self.page()
        self.run_with(entry(1), entry(2))
        self.assertEqual(self.page(), before)

    def test_retries_after_an_outage(self):
        self.run_with()
        self.assertIn(digest.UNAVAILABLE, self.page())
        self.run_with(entry(1))
        self.assertNotIn(digest.UNAVAILABLE, self.page())

    def test_readme_keeps_its_other_text(self):
        self.run_with(entry(1))
        text = digest.README.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("top\n") and text.endswith("bottom\n"))
        self.assertNotIn("old", text)

    def test_table_cells_are_escaped(self):
        self.assertEqual(digest.cell("a|b\n<img>"), "a\\|b &lt;img&gt;")


if __name__ == "__main__":
    unittest.main()
