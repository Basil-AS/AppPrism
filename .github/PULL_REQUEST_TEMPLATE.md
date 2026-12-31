## Краткое описание / Summary
<!-- Опишите изменения и причину -->

## Тип изменений / Type of Change
- [ ] Исправление ошибки (`fix`)
- [ ] Новая возможность (`feat`)
- [ ] Рефакторинг / производительность (`refactor` / `perf`)
- [ ] Документация / CI (`docs` / `ci`)

## Чек-лист проверки / Verification Checklist
- [ ] `uv run --locked ruff check .` и `ruff format --check .`
- [ ] `uv run --locked pytest -q`
- [ ] `npm --prefix web test && npm --prefix web run build`
- [ ] `uv run --locked python scripts/check_markdown_links.py`
- [ ] Нет персональных данных, локальных путей, токенов и служебных файлов агентов
- [ ] Статические находки не завышены выше `E0`/`E1`
