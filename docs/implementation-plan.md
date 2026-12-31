# AppPrism: архивный план восстановления (v0.1.0 → v0.2.0)

Это единственный активный список работ. Краткое состояние — в
[roadmap](roadmap.md), общие правила контрибуции — в [CONTRIBUTING.md](../CONTRIBUTING.md).
> **Примечание:** исторический план восстановления v0.1.0 → v0.2.0; все ключевые этапы (движок v2, KB v2, кроссплатформенная изоляция, persistence/queue/diff/export, UI v2) реализованы в `v0.2.0` (см. [CHANGELOG.md](../CHANGELOG.md)).
Исходная проверенная ревизия: `develop@99931c6`, 3 декабря 2026 года.
Формулировка «есть модель/тест/эксперимент» не означает «доступно пользователю».

## 1. Диагноз и уже выполненное R0

Рабочая основа существует: loopback API, браузер, точное хранилище исходных
файлов, F-Droid, supervisor, static extractor и matcher. Основные разрывы —
между этими частями и пользовательским сценарием. Переписывать стек не нужно.

| Воспроизведённая проблема | Исправление R0 | Проверка |
|---|---|---|
| SOCKS/malformed proxy ломает старт локального сервиса через eager F-Droid client | Ленивый request-scoped client, SOCKS dependency, понятная ошибка только источника | `tests/test_fdroid.py`: сервис/каталог живы при недоступном transport |
| После bundle import внутренние blobs без provenance попадают в библиотеку и ломают UI | Список самостоятельных импортов отделён от внутренних blobs | `tests/test_catalog_api.py`: контейнер открывается, повторный импорт member работает |
| UI предлагает анализ только для `.apk` | Доступны поддерживаемые APK/APKS/XAPK/APKM; readiness виден заранее | `web/scripts/analysis.test.mjs`, API tests, production build |
| Partial без `analysis.json` после timeout/OOM/output cap вызывает `StopIteration`/500 | Контролируемая ошибка с причиной, проверка наличия/формата документа | `tests/test_catalog_api.py`: каждый отказ и malformed output |
| Дубли APK в контейнере нарушают уникальность job manifest | Анализируется набор уникальных hashes; provenance сохраняется | API regression с одинаковыми bytes в двух member paths |
| Setup сообщает успех до полной проверки runtime; checkout выглядит готовым | `doctor`, authenticated readiness, финальная проверка setup, проверка stale config | `tests/test_cli.py`, `tests/test_worker_supervisor.py` |
| DEX byte offsets ошибочно объявлены code units | Проверка/деление смещения на 2 | Adapter tests с настоящим iterator Androguard |
| Дескриптор вызова обрезается на пробеле между аргументами | Полный descriptor и canonical normalization | Настоящие Instruction35c/3rc и два overload AppMetrica |
| Результат исчезает при фильтрации/переходе к Sources | Состояние поднято выше строк/страниц текущей сессии | UI-module checks; долговременное сохранение остаётся R2 |

Первый локальный запуск исходного набора дал 272 passed / 6 skipped / 7 failed /
20 errors из-за SOCKS-инициализации. Это факт воспроизведения в данной среде,
а не утверждение, что исходный CI падает: его окружение было другим.
Шесть platform skips относятся к Darwin ACL на Linux. Итоговые проверки R0
записываются в PR после интеграции всех изменений.

`main` содержал `--prerelease`, которого не было в `develop`; это различие
сохранено в recovery-изменении. Старые исследования не удаляются, но больше
не задают текущий статус реализации.

## 2. Как брать карточку

Один PR — один проверяемый результат или тесно связанные исправления одного
пути. Перед началом укажи ID, входные данные, текущий дефект и ожидаемый выход.
Не обещай «поддержка готова» до проверки установленного продукта.

В каждой карточке ниже указаны существующие точки интеграции. Новые имена
таблиц/модулей/endpoint, явно помеченные как предлагаемые, ещё не реализованы.
Агент вправе уточнить узкую реализацию, сохранив поведение и контракты.

## R1. Воспроизводимый запуск и recovery alpha

**Результат:** скачанный/собранный wheel открывает браузер и анализирует
собственные известные APK в проверенной среде. Это ближайшая задача.

**Работать в:** `tests/fixtures/apk/`, `workers/Dockerfile`,
`scripts/package_worker.py`, `.github/workflows/ci.yml`,
`.github/workflows/release.yml`, `README.md`. Существующие synthetic container
tests сохраняются, но не выдаются за проверку Android manifest/signature/DEX.

1. Добавить минимальные собственные Android-исходники и воспроизводимую сборку:
   один monolithic APK и base + code-bearing feature. Test key одноразовый,
   не используется вне fixtures. Зафиксировать ожидаемые package/versionCode,
   вызов API/overload, DEX и результат reference disassembly.
2. Запускать реальный worker image с protocol=1 на этих fixture. Проверять
   не только exit code, но JSON, точный member hash, ожидаемый finding,
   координату и coverage. Ошибочный/усечённый input должен давать явный отказ.
3. Проверить wheel в отдельном свежем окружении, а не импорт из checkout:
   UI/assets/notices + packaged image/runtime, `/healthz`, открытие сессии.
4. На поддерживаемом Apple Silicon Mac выполнить команды ниже, импорт/анализ
   обоих fixture, повторный запуск и проверку cleanup после отказа. Записать
   версии инструментов, image/config hash, итог сценария без личных путей.
5. Поднять patch-версию в `pyproject.toml`, lockfile и пока отдельно отображаемую
   версию в `web/src/App.tsx`. Через feature PR →
   `develop`, release PR → `main`, version tag выпустить recovery **prerelease**.
   Проверить реальную ссылку и SHA-256 скачанного архива.

```sh
docker build --platform linux/arm64 --tag appprism/worker:local -f workers/Dockerfile .
uv run --locked python scripts/package_worker.py --image-tag appprism/worker:local
npm --prefix web run build
uv build --wheel --no-sources
uv run --locked appprism setup-worker
uv run --locked appprism doctor --json
uv run --locked appprism open
```

Для clean-install использовать wheel из `dist` в отдельном окружении и
`appprism` из него. Команды `uv run` выше проверяют checkout, а не установку.
Docker build требует доступного build daemon; setup использует отдельный
`appprism-worker` profile. Сгенерированные image/runtime не коммитятся.

**Готово:** реальные fixture совпали с ожиданиями в собранном image и
установленном приложении; поддерживаемый runtime проверен; release скачивается.
**Нет подходящего Mac:** закончить fixture/image/обычные проверки, указать
точный оставшийся hardware scenario. Не ослаблять pin и не писать «проверено».
Независимую работу R2 продолжать можно.

## R2. Сохранённый результат и восстановление сессии

**Результат:** пользователь анализирует файл, обновляет страницу, перезапускает
сервис и снова открывает тот же результат. Минимальный JSON export работает.

**Работать в:** `db.py`, `api.py`, `api_security.py`, `web/src/session.ts`,
`web/src/analysis.ts`, `web/src/App.tsx`; узкий новый модуль хранения runs.

1. Добавить миграцию SQLite для immutable run: ID, input/member hashes,
   extractor/image/config/KB/schema revisions, status, timestamps, coverage
   и проверенный результат. Записывать результат атомарно после существующей
   `_validate_analysis_document`; не доверять произвольным worker paths.
2. Сохранить результат до ответа HTTP. Вернуть `run_id`; добавить чтение run и
   список runs артефакта. Предлагаемые маршруты: `GET /api/v1/runs/{id}` и
   `GET /api/v1/artifacts/{sha256}/runs`. Старый run никогда не перезаписывается.
3. UI загружает историю из API; React state — кэш, а не источник истины.
   Добавить кнопку повторного открытия и JSON-выгрузки проверенного run.
4. Реализовать same-origin session recovery. Выбрать минимальный механизм
   (например, server-issued HttpOnly session cookie + отдельная CSRF-защита),
   сохранить Host/Origin checks, loopback, CSP и отсутствие токенов в URL/logs.
   Не решать reload постоянным bearer в localStorage.
5. При новом процессе старые credentials не принимаются; `appprism open`
   создаёт новую сессию, история при этом сохраняется на диске.

**Проверить:** migration существующего каталога; два одинаковых запуска дают
разные run IDs; rollback/ошибка записи не создаёт «готовый» пустой run;
reload без повторного анализа; restart с новой сессией; JSON равен сохранённому
результату. Fixtures/API tests плюс браузерный сценарий.
**Готово:** import → analyze → reload → restart → open run → export проходит.
Пока используется синхронный анализ; очередь — отдельная R3.

## R3. Очередь, отмена и восстановление заданий

**Результат:** анализ не зависит от времени жизни HTTP-запроса или вкладки.

**Работать в:** `api.py`, `db.py`, новый узкий job runner, существующие
`worker_supervisor.supervise(cancel=...)`, `worker_manifest.py`, UI анализа.

1. Добавить durable job record и одну service-owned очередь. Начальный предел —
   один выполняемый анализ; не внедрять Redis/Celery или распределённый брокер.
2. POST запуска возвращает `202` и job ID. UI опрашивает status; повторный
   сетевой запрос с тем же idempotency key не создаёт второй worker.
3. Состояния: queued/running/completed/partial/failed/cancelled/unavailable.
   После restart бывший running получает failed с причиной interrupted,
   queued обрабатывается согласно явно выбранной политике восстановления.
   Сохранять job → container/staging identity до запуска. При старте сервиса
   сверять и очищать только принадлежащие ему остатки, подтверждать cleanup
   до retry; изменение статуса в БД не останавливает оставшийся Docker container.
   Не использовать глобальный Docker prune.
4. Cancel вызывает существующий cancellation event, дожидается cleanup и
   сохраняет конечное состояние. Retry создаёт новый job/run с прежними inputs.
5. Импорт и список каталога остаются отзывчивыми, пока идёт анализ.

**Проверить:** два задания; закрытие вкладки; cancel queued/running; restart в
середине выполнения; timeout/OOM/output cap; повреждённый result; повторный POST.
Проверять число запущенных workers, отсутствие прежнего контейнера после
restart и конечные состояния, не только schema.
**Готово:** задания не застревают навечно, результат связан с R2 run,
отмена действительно останавливает worker и не уничтожает старые результаты.

## R4. Реальные сборки и обязательная поддержка split

**Результат:** standalone split из разных импортов собираются в проверяемую
сборку; неполный набор можно анализировать и позднее дополнить.

**Работать в:** `worker.py`, `workers/Dockerfile` (закреплённые apksigner/JRE),
`models.py`, `builds.py`, `build_store.py`,
`importer.py`, `api.py`, UI библиотеки. Модель/SQLite/resolver уже написаны:
подключить их, а не создавать заново.

1. В worker извлечь package, longVersionCode, split role/name, uses-split,
   requiredSplitTypes/splitTypes, SDK/ABI/variant metadata и manifest observations.
2. Выполнить закреплённый `apksigner` в той же изоляции. Различать valid,
   invalid, unsigned, unavailable; digest сертификата не равен verified signature.
   Передавать current signer/lineage и версию verifier в существующие модели.
3. Сохранить observations для точных hashes; вызвать `BuildStore.reconcile`.
   Импорт base позже должен создавать новый immutable snapshot/resolution,
   сохраняя прежний scope и его runs.
4. Добавить build list/detail/grouping review API/UI. Показывать части,
   недостающие зависимости, конфликт версий/подписей, варианты и unknown expected
   set. Не объединять варианты контейнера в одну устанавливаемую сборку молча.
5. Анализ job получает точный выбранный member set/snapshot, а не все файлы
   с похожим именем. Неполный set разрешён с явными ограничениями.

**Проверить:** monolithic; base+feature DEX; ABI/config-only; split без base;
поздний base; разные versionCode/signers; unsigned/tampered; дубли имён/bytes;
missing uses-split; два TOC variants; order independence; сохранность старого run.
**Готово:** сценарии проходят через импорт/API/UI на собственных валидных
fixture. Изолированные unit tests resolver недостаточны.

## R5. Coverage, точные evidence и большие приложения

**Результат:** полезные данные сохраняются при частичном отказе; видно,
какие member/DEX/стадии реально проверены. Большой APK не требует полной модели
в RAM до начала оценки правил.

**Работать в:** `analyzers/androguard.py`, `worker.py`, `worker_result.py`,
`locations.py`, `knowledge/__init__.py`, run storage и UI coverage.

Разделить на два последовательных небольших PR:

1. **R5a: контракт покрытия.** На каждый member/DEX/stage сохранять status,
   seen/processed/omitted, причину пропуска и digest. Использовать `DexLocation`
   в реальном payload. Перехватывать отказ отдельного member; не терять уже
   полученные результаты других. Native-only/config-only — отсутствие применимой
   DEX-стадии при непроверенных других видах содержимого, а не «чистое приложение».
2. **R5b: ограниченная обработка.** Выдавать observations сегментами,
   индексировать/сохранять батчами, оценивать правила без полного накопления
   всех совпадений. Текущий срез 5000 findings применяется слишком поздно,
   после формирования полной модели/observations/matches. Перенести контроль
   бюджетов внутрь обработки, сохранить checkpoints и immutable прежние runs.
   Добавить API/UI-действие переоценки: новый run ссылается на сохранённое
   extraction и новую KB; тест подтверждает, что parser не вызывался.

**Проверить:** malformed DEX среди исправных; отказ второго member; ресурсный
лимит до/после первого сохранённого сегмента; пустой DEX и native-only split;
точные byte/code-unit locations; повторное открытие partial после restart.
На масштабируемом собственном fixture измерить elapsed/RSS/output bytes и
причину остановки. Разрешённый private APK допустим локально, не в публичном CI.
**Готово:** известен полный доступный scope, обработанный scope и пропуски;
KB-only evaluation повторно использует сохранённые observations без APK parser.
Не заменять работу простым увеличением 150k methods / 500k callsites.

## R6. Аргументы и проверяемые выводы

**Результат:** правила различают конкретные значения и неизвестность.

**Работать в:** узкий модуль local semantics в `analyzers/`, matcher predicates,
собственные instruction/APK fixtures. Сначала один законченный тип правила.

1. Минимальная propagation локальных constants: moves, clobber, branch joins,
   unknown, invoke/range, wide arguments. Без нового полного decompiler framework.
2. Пары положительный/отрицательный: TRANSPORT_VPN/Wi-Fi; NOT_VPN/иная capability;
   Settings `android_id`/другой key; proxy keys/посторонний System property.
3. Отдельно отображать API reference, resolved argument, локальное использование
   результата, запись event field и построение запроса. Unknown argument не
   превращать в подтверждение VPN detection; request не равен доставке.
4. После этих пар добавить одну воспроизводимую source → field → serialization
   relation с негативным fixture, где поле объявлено, но не заполняется.

**Готово:** каждый новый смысл имеет положительный и отрицательный сценарий
с точной evidence-цепочкой. Версия правила/экстрактора сохраняется с run;
нет заявлений о выполнении или передаче на основании одной static reference.

## R7. Сравнение, отчёты и управление данными

**Результат:** два сохранённых запуска можно осмысленно сравнить и экспортировать.

**Работать в:** run/build storage, API, UI. Использовать observations R5;
для первого сравнения достаточно существующих E0/E1 без ожидания всего R6.

1. Diff раздельно показывает изменение APK/member set, extractor/config и KB.
   Добавленный split означает изменившийся scope, а не автоматически новое
   поведение. Несопоставимые/partial scopes заметны.
2. HTML/JSON report включает input hashes, инструменты, scope, findings,
   evidence и limitations. Preview проверяет отсутствие личных путей/секретов.
3. Удаление учитывает shared blob references и связанные runs; backup/restore
   возвращает каталог и результаты согласованно, включая SQLite WAL lifecycle.

**Готово:** сравнение двух fixture версий, KB-only change и late split arrival
даёт разные объяснения; export и restore проверены независимым чтением.

## R8. Магазины и дальнейшее расширение

**Результат:** выбранную версию можно получить из магазина и
проанализировать существующим путём без отдельной логики анализа.

Порядок: Google Play → RuStore → AppGallery. F-Droid сохраняется как
вспомогательный работающий источник. Сначала изучить существующие API проектов
`Basil-AS/google-play-downloader`, `Basil-AS/rustore-downloader`,
`Basil-AS/appgallery-downloader`; не разрабатывать их дубликаты внутри AppPrism.

Один adapter за раз: search → version/profile → download → exact-byte import
→ provenance → build resolution → существующий analysis job. Не добавлять
произвольный URL fetch в локальный API. Учесть unavailable storefront/auth,
истечение ссылок, integrity, лимиты, отмену и неполные наборы. Секреты остаются
локальными. Отказ магазина не ломает импорт локального APK.

**Готово:** одна доступная версия проходит весь путь; недоступная
версия объясняет отказ; сохранены источник, hashes и scope. Затем следующий
adapter. Linux worker, dynamic Android, JNI/AOT/JS и automation — отдельные
последующие карточки после доказанной потребности, без изменения этого MVP.

## 3. Единая приёмка и отчёт агента

Общие команды — в [CONTRIBUTING.md](../CONTRIBUTING.md). CI также устанавливает worker
extra, чтобы проверки настоящих instruction API Androguard не пропускались.
Это всё ещё не аппаратная проверка изоляции или полноценный APK pipeline.

Итог каждой карточки состоит из пяти пунктов:

1. Какое пользовательское действие заработало.
2. Какие файлы/контракты изменены и почему.
3. Точная команда/fixture, наблюдаемый результат и ссылка на CI.
4. Что не проверено, с конкретной причиной; без общего «всё готово».
5. Commit/PR/release и следующая единственная карточка.

Если проверка падает, исправлять её реальную причину. Если внешний доступ
недоступен, завершить всё независимое и обозначить один воспроизводимый blocker.
Не начинать новый аудит, не генерировать ещё один план и не выдавать заглушку
за готовую интеграцию.
