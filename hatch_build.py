"""Guard distribution of the compiled browser UI."""

from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class BrowserNoticeHook(BuildHookInterface):
    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        if version == "editable":
            return

        app_package = Path(self.root) / "src" / "appprism"
        for name in ("worker-runtime.json", "worker-image.tar"):
            artifact = app_package / name
            if artifact.is_file():
                build_data.setdefault("force_include", {})[str(artifact)] = (
                    f"appprism/{name}"
                )

        bundle = Path(self.root) / "web" / "dist"
        notice = bundle / "THIRD-PARTY-NOTICES.txt"
        if not any(path != notice and path.is_file() for path in bundle.rglob("*")):
            return

        if not notice.is_file() or not notice.read_bytes().strip():
            raise RuntimeError(
                "web/dist contains browser assets but THIRD-PARTY-NOTICES.txt "
                "is missing or empty. Run npm --prefix web run build before building the wheel."
            )
