# Contributing

Feature pull requests target `develop`. Release pull requests target `main`. Describe the behavior you changed, the verification you ran, and any dependencies or external datasets involved.

Run the same checks as CI from the repository root:

```sh
uv sync --locked --python 3.13
uv run --locked pytest -q
uv run --locked ruff check .
uv run --locked ruff format --check .
npm --prefix web ci
npm --prefix web test
npm --prefix web run build
python3 scripts/check_markdown_links.py
```

Use synthetic or project-owned fixtures and document any third-party license or source terms. Keep third-party APKs, credentials, and private research outside the repository and public CI.
