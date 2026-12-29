# Политика безопасности (Security Policy)

## Модель угроз и границы защиты

AppPrism обрабатывает недоверенные APK- и split-архивы локально на машине исследователя:

- **Сетевой контур API:** сервер привязывается строго к `127.0.0.1` (`SO_REUSEADDR`). Мутирующие запросы защищены одноразовым bootstrap-секретом, `HttpOnly; SameSite=Strict` cookie (`appprism_session`), Bearer-токеном в памяти браузера, заголовком `X-AppPrism-CSRF` и проверкой `Origin` / `Referer` / `Sec-Fetch-Site`.
- **Заголовки браузера:** строгий `Content-Security-Policy` (`default-src 'self'; style-src 'self'; script-src 'self'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- **Приём файлов и архивов:** потоковая запись загрузок в приватный каталог `0700`, ограничение размеров multipart (`MAX_CONTAINER_BYTES`) и JSON (`1 MiB`), запрет symlink/FIFO/traversal, контроль коэффициента сжатия ZIP (`MAX_MEMBER_COMPRESSION_RATIO`), чтение blob-объектов с `O_NOFOLLOW`.
- **Проверка F-Droid:** криптографическая верификация `index-v1.jar` через `openssl cms -verify -binary` **до** чтения и разбора `index-v1.json`.
- **Изоляция анализа:** предпочтительно запускать анализ внутри контейнерного бэкенда (`Docker` / `Podman`) с `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--ipc=none`, non-root UID/GID `1000:1000` и лимитами CPU/RAM/PID/tmpfs. Для строгих сценариев используйте `--require-container` (или `APPPRISM_REQUIRE_CONTAINER=1`), чтобы исключить fallback на `bwrap` / `process_sandbox`.
- **Экспорт отчётов:** HTML-экспорт экранирует все недоверенные строки из APK, запрещает скрипты и внешние ресурсы (`default-src 'none'`).

## Сообщение об уязвимостях

Если вы обнаружили уязвимость, **не создавайте публичный Issue**. Используйте приватный канал [GitHub Security Advisories](https://github.com/Basil-AS/AppPrism/security/advisories) с описанием шагов воспроизведения, версии AppPrism и ожидаемого влияния.

Не прикладывайте к отчётам приватные ключи, токены, личные данные или чужие проприетарные APK.
