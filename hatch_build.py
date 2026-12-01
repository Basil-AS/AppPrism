"""Guard distribution of the compiled browser UI."""

from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class BrowserNoticeHook(BuildHookInterface):
    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        if version == "editable":
            return

        bundle = Path(self.root) / "web" / "dist"
        notice = bundle / "THIRD-PARTY-NOTICES.txt"
        if not any(path != notice and path.is_file() for path in bundle.rglob("*")):
            return

        if not notice.is_file() or not notice.read_bytes().strip():
            raise RuntimeError(
                "web/dist contains browser assets but THIRD-PARTY-NOTICES.txt "
                "is missing or empty. Run npm --prefix web run build before building the wheel."
            )
