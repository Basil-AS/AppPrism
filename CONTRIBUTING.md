# Contributing

Feature pull requests target `develop`. Release pull requests target `main`. Describe the behavior you changed, the verification you ran, and any dependencies or external datasets involved.

Start with [AGENTS.md](AGENTS.md) and the next unfinished card in the
[implementation plan](docs/implementation-plan.md). The [roadmap](docs/roadmap.md)
separates implemented code from integrated product capabilities. Keep changes
focused on a reproducible user-visible result and update these existing documents
instead of creating another active plan.

Run the same checks as CI from the repository root:

```sh
uv sync --locked --python 3.13 --extra worker
uv run --locked --extra worker pytest -q
uv run --locked ruff check .
uv run --locked ruff format --check .
npm --prefix web ci
npm --prefix web test
npm --prefix web run build
python3 scripts/check_markdown_links.py
uv build --wheel --no-sources
git diff --check
```

The worker extra enables contract tests against actual Androguard instructions
constructed from owned bytes; it does not authorize parsing third-party APKs on
the host. Hardware-dependent runtime tests and a clean installed-wheel scenario
are separate. Record skipped/unavailable checks explicitly. Rebuild and package
the worker after extractor/KB changes; generated worker artifacts stay out of Git.

Use synthetic or project-owned fixtures and document any third-party license or source terms. Keep third-party APKs, credentials, and private research outside the repository and public CI.
