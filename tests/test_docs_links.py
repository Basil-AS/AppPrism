import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.check_markdown_links import check_markdown_links


class MarkdownLinkTests(unittest.TestCase):
    def test_accepts_existing_relative_links_and_ignores_external_links(self) -> None:
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "guide.md").write_text("# Guide\n", encoding="utf-8")
            (root / "README.md").write_text(
                "[Guide](guide.md) [section](#guide) "
                "[web](https://example.com) ![image](guide.md)\n",
                encoding="utf-8",
            )

            self.assertEqual(check_markdown_links(root), [])

    def test_reports_missing_relative_targets(self) -> None:
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "README.md").write_text(
                "[missing](docs/not-here.md)\n", encoding="utf-8"
            )

            issues = check_markdown_links(root)

            self.assertEqual(len(issues), 1)
            self.assertIn("docs/not-here.md", issues[0])

    def test_decodes_spaces_and_ignores_mailto_links(self) -> None:
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "Research Notes.md").write_text("# Notes\n", encoding="utf-8")
            (root / "README.md").write_text(
                "[notes](Research%20Notes.md) [mail](mailto:a@example.com)\n",
                encoding="utf-8",
            )

            self.assertEqual(check_markdown_links(root), [])

    def test_ignores_markdown_in_installed_npm_dependencies(self) -> None:
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            package = root / "web" / "node_modules" / "dependency"
            package.mkdir(parents=True)
            (package / "README.md").write_text(
                "[upstream file](missing.md)", encoding="utf-8"
            )

            self.assertEqual(check_markdown_links(root), [])


if __name__ == "__main__":
    unittest.main()
