# Руководство для контрибьюторов (Contributing)

## Рабочий процесс

1. Создавайте ветку от `develop` (или `main`, если изменения предназначены для hotfix).
2. Держите изменения атомарными и покрывайте новую логику тестами.
3. Не коммитьте локальные APK, базы данных, секреты, логи или служебные файлы агентов.
4. Используйте формат сообщений коммитов [Conventional Commits](https://www.conventionalcommits.org/).

## Локальная проверка перед Pull Request

```bash
uv sync --locked --python 3.13
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked pytest -q
npm --prefix web ci
npm --prefix web test
npm --prefix web run build
uv run --locked python scripts/check_markdown_links.py
```

Если изменения затрагивают `src/appprism/worker.py`, `src/appprism/analyzers/` или `workers/Dockerfile`, пересоберите образ и прогоните контейнерный E2E-тест:

```bash
docker build -t appprism/worker:v2 -f workers/Dockerfile .
uv run --locked pytest -q tests/test_worker_supervisor.py -k docker
```

## Правила для базы знаний (KB v2)

- Каждое правило в `src/appprism/knowledge/packs/*.json` обязано указывать допустимый `source_ids`, лицензию из разрешённого SPDX-списка (`sources.json`), `evidence_tier` (`E0` или `E1`), `category_id` и честное описание `limitations`.
- Запрещено повышать статические совпадения выше `E1` или добавлять правила без проверенной лицензии источника.
- Проверяйте положительные и отрицательные пары (например, `hasTransport(4)` против `hasTransport(1)`).
