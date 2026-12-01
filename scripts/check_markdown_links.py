"""Check local file targets in Markdown links without network access."""

from __future__ import annotations

import re
from os import walk
from pathlib import Path
from urllib.parse import unquote, urlsplit

_LINK = re.compile(r"!?\[[^\]]*\]\(([^\n)]*)\)")
_FENCE = re.compile(r"^\s*(```+|~~~+).*$", re.MULTILINE)


def _without_fenced_code(markdown: str) -> str:
    lines = markdown.splitlines()
    result: list[str] = []
    fence: str | None = None
    for line in lines:
        marker = _FENCE.match(line)
        if marker:
            token = marker.group(1)
            if fence is None:
                fence = token[0]
            elif token[0] == fence:
                fence = None
            result.append("")
        else:
            result.append("" if fence else line)
    return "\n".join(result)


def _destination(contents: str) -> str:
    value = contents.strip()
    if value.startswith("<"):
        closing = value.find(">")
        return value[1:closing] if closing >= 0 else value[1:]
    return value.split(maxsplit=1)[0] if value else ""


def check_markdown_links(root: Path) -> list[str]:
    """Return missing local link targets under *root*; external URLs are skipped."""
    root = root.resolve()
    issues: list[str] = []
    files = []
    for folder, directories, names in walk(root):
        directories[:] = [
            name
            for name in directories
            if not name.startswith(".") and name != "node_modules"
        ]
        files.extend(
            Path(folder) / name
            for name in names
            if name.endswith(".md") and not name.startswith(".")
        )
    for markdown_path in sorted(files):
        contents = _without_fenced_code(markdown_path.read_text(encoding="utf-8"))
        for match in _LINK.finditer(contents):
            destination = unquote(_destination(match.group(1)))
            if not destination:
                continue
            parsed = urlsplit(destination)
            if parsed.scheme or parsed.netloc or destination.startswith("#"):
                continue
            target = (markdown_path.parent / parsed.path).resolve()
            if not target.is_relative_to(root) or not target.exists():
                relative_source = markdown_path.relative_to(root)
                issues.append(f"{relative_source}: missing local target {destination}")
    return issues


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    issues = check_markdown_links(root)
    if issues:
        print("\n".join(issues))
        return 1
    print("All local Markdown links point to existing files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
