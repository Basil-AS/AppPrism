# AppPrism: roadmap

Актуализировано для релиза `v0.2.0`. Исходная база: [`README.md`](../README.md), [`CHANGELOG.md`](../CHANGELOG.md) и [архитектура](architecture/overview.md).

## Выполненные этапы (R0–R7)

| Этап | Результат | Статус |
| --- | --- | --- |
| R0 — Security & Foundation | Проверка CMS-подписей F-Droid (`openssl cms -verify`), лимиты сжатия ZIP, SQLite `WAL` + `read_snapshot`, перезагружаемая сессия (`HttpOnly` cookie + `X-AppPrism-CSRF`), потоковый импорт в приватный staging. | Готово (`v0.2.0`) |
| R1 — Binary Static Engine v2 | Чисто Python-парсер `appprism-static 2.0.0`: AXML, NSC, потоковый разбор всех `classes*.dex` (DEX 035–041) с константной пропагацией, ELF32/ELF64, фреймворки, `resources.arsc`, подписи v1/v2/v3 (`apksigner`). | Готово (`v0.2.0`) |
| R2 — Cross-Platform Isolation | Супервизор с автовыбором Docker/Podman → Linux `bwrap` → `process_sandbox` (`--require-container`), проверка capabilities (`MemoryLimit`, `PidsLimit`, `seccomp`), живой контейнерный E2E. | Готово (`v0.2.0`) |
| R3 — Modular KB v2 | `229` типизированных правил в `12` категориях и `24` `data_categories` с O(1) индексацией, строгой нормализацией доменов и типизированными координатами (`DexLocation`, `ManifestLocation`, `NativeLocation`, `ResourceLocation`, `ArchiveLocation`). | Готово (`v0.2.0`) |
| R4 — Persistence, Queue & BuildStore | Неизменяемые `analysis_runs`, gzip-снимки `analysis_observations`, мгновенная переоценка KB без перепарсинга APK, `JobRunner` с `idempotency_key`/отменой/восстановлением и живая синхронизация `BuildStore`. | Готово (`v0.2.0`) |
| R5 — Diff, Export & CLI v2 | Семантический `diff_runs()` (`scope_changed`, `toolchain_changed`), офлайн-экспорт JSON/SARIF 2.1.0/Markdown/HTML (с полным экранированием), полный CLI (`analyze`, `import`, `list`, `diff`, `export`, `gc`, `setup-worker`, `doctor`). | Готово (`v0.2.0`) |
| R6 — Modular Workspace UI v2 | Светлая и тёмная темы, строгая CSP, 5 вкладок отчёта, живая очередь, просмотрщик Diff, F-Droid с `include_archive`, сквозной Playwright E2E без ошибок и CSP-нарушений. | Готово (`v0.2.0`) |
| R7 — Docs & CI/CD | RU + EN документация, `CHANGELOG.md`, шаблоны Issues/PR, матричный CI (`ubuntu-latest` + `macos-15`) с контейнерным smoke-тестом и релизный пайплайн с `SHA256SUMS.txt` и CycloneDX SBOM. | Готово (`v0.2.0`) |

## Следующие шаги (после v0.2.0)

- **Включение `apksigner` / JRE в опциональный расширенный образ воркера** (`appprism/worker:full`) для полной криптографической проверки подписей внутри изолированного контейнера без установки SDK на хосте.
- **Расширение KB v2 и бенчмарк на большом корпусе:** добавление правил с позитивными/негативными фикстурами для `method_call_arg` и межпроцедурных taint-обёртков.
- **Дополнительные адаптеры источников:** подключение новых репозиториев (только при наличии разрешённых API и лицензионной совместимости) с сохранением автономной работы локального каталога.
- **Опциональный динамический раннер (`E3`):** изолированная Android-среда со синтетическими учётными записями и контролируемой сетью для проверки гипотез рантайм-выполнения.
