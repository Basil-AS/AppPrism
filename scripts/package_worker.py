"""Package the built ARM64 worker image with the locally validated host pin."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path

from appprism.worker import analysis_config_sha256


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--image-tag", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"appprism/worker:[A-Za-z0-9._-]{1,120}", args.image_tag):
        parser.error("invalid worker image tag")
    root = Path(__file__).resolve().parents[1]
    pin_path = root / "workers" / "validated-runtime.json"
    pin = json.loads(pin_path.read_text("utf-8"))
    expected = {
        "schema_version",
        "host_version",
        "server_version",
        "runc_commit",
        "tool_name",
        "tool_version",
    }
    if type(pin) is not dict or set(pin) != expected or pin["schema_version"] != 1:
        raise SystemExit("validated runtime metadata is malformed")
    image_id = subprocess.run(
        ["docker", "image", "inspect", args.image_tag, "--format", "{{.Id}}"],
        check=True,
        text=True,
        capture_output=True,
    ).stdout.strip()
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id):
        raise SystemExit("worker image ID is invalid")
    image_sha256 = image_id.removeprefix("sha256:")
    image_tag = f"appprism/worker:sha256-{image_sha256}"
    subprocess.run(["docker", "image", "tag", image_id, image_tag], check=True)
    app_dir = root / "src" / "appprism"
    (app_dir / "worker-runtime.json").write_text(
        json.dumps(
            {
                **pin,
                "image_id": image_id,
                "image_sha256": image_sha256,
                "config_sha256": analysis_config_sha256(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ),
        "utf-8",
    )
    subprocess.run(
        [
            "docker",
            "image",
            "save",
            "--output",
            str(app_dir / "worker-image.tar"),
            image_tag,
        ],
        check=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
