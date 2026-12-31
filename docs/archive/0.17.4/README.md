**Архив версии 0.17.4.** Актуальные инструкции находятся в корне проекта.

# ocjail-go

Go-версия `ocjail` — запуск OpenCode внутри эфемерной microVM (`microsandbox` 0.8.5) по декларативному `./ocjail.toml`. Лежит рядом с Python-версией (`../ocjail`) и развивает её схему конфига. Устройство, границы доверия и инварианты описаны в [ARCHITECTURE.md](ARCHITECTURE.md).

## Главное отличие: на хосте не нужен Docker/Podman

- **Один исполняемый файл** `ocjail` для хоста: конфиг, образ, preload, сеть, запуск — всё внутри. Python, uv, pip, Docker и Podman на хосте не нужны.
- **Preload-образы** из `[docker].preload` тянутся напрямую из registry через `go-containerregistry` и сохраняются в docker-archive tar для гостевого Docker. `docker pull`/`docker save` на хосте не используются.
- **Образ microVM** собирается без хостового Docker:
  1. `go-containerregistry` тянет фиксированный базовый образ `ubuntu:24.04` под платформу `linux/<arch>`;
  2. `ocjail` поднимает временную **builder microVM** из этого базового образа (egress только DNS + public TCP 80/443 для apt и загрузки инструментов, ingress закрыт, смонтирован только временный каталог сборки, без `config_dir` и ключей);
  3. внутри builder microVM выполняется сгенерированный скрипт: `apt-get`, установка актуальных `uv`, `glab`, Node.js LTS и `pnpm`, установка `apt_packages`/`uv_packages`/`pnpm_packages`, копирование `opencode` и гостевого helper'а, экспорт всего rootfs в `rootfs.tar.gz` (с xattrs);
  4. `go-containerregistry` добавляет rootfs-слой поверх базового образа, обновляет конфиг (env, `WorkingDir=/workspace`, Cmd/Entrypoint), пишет docker-archive tar, и `microsandbox.Image.Load` импортирует его как локальный образ `ocjail:local`. Базовые слои сохраняются, поэтому файлы вроде `/etc/hosts`, `/etc/resolv.conf`, `/tmp` остаются из базового образа.
- **Гостевые helper'ы на Go**: `ocjail-prepare` и `ocjail-doctor` собираются в статические Linux-бинарники (`amd64`/`arm64`) и вшиваются в основной бинарь (`go:embed`). В образе это один `/usr/local/bin/ocjail-guest` + симлинки `ocjail-prepare`/`ocjail-doctor`.
- **Вшиты**: только шаблон скрипта сборки и гостевые бинарники. CA не вшит: для `https://` обязателен явный `[endpoint].ca_cert` (или явный `insecure_skip_verify = true`); для `http://` CA не нужен.
- **Инструменты в образе**: актуальные на момент сборки `uv` (единственный менеджер Python-пакетов), `glab`, Node.js LTS и `pnpm` (менеджер Node-пакетов). Python-пакеты ставятся через `uv pip install --system --break-system-packages` из `uv_packages`, Node-пакеты — через `pnpm add -g` из `pnpm_packages`, pip не используется. Дополнительно builder ставит PowerShell 7 LTS, если в apt есть `dotnet-sdk-8.0`, и Ghidra 11.4.2 headless (`analyzeHeadless`), если в apt есть Java (JDK 21). Скачанные apt-пакеты, uv/pnpm/npm/NuGet-кэши и архивы Node/glab/Ghidra кэшируются на хосте в `config.CacheDir()/builder` и переиспользуются при повторных сборках; для обновления версий инструментов нужен `ocjail apply --rebuild` (при необходимости очисти соответствующий кэш).
- **OpenCode ELF не вшит**: скачивается по HTTPS (ELF, `.tar.gz`, `.zip`) с проверкой SHA-256, либо берётся локальный путь/PATH. Перед сборкой образа проверяется, что это исполняемый Linux ELF под архитектуру гостя (`amd64`/`arm64`), а не просто файл с сигнатурой ELF.
- **Схема `ocjail.toml`**: `[opencode]`, `[endpoint]`, `[image]`, `[sandbox]`, `[network]`, `[proxy]`, `[limits]`, `[docker]`, `[[mounts]]`. Каталог проекта автоматически не монтируется; только явные `[[mounts]]` (`readonly = true` по умолчанию).

## Что должно быть на хосте

Устанавливать Docker, Podman, Python, uv, Go или компилятор **не нужно**. Для готового бинаря из `dist/` достаточно:

- Linux x86_64 с glibc ≥ 2.28 (или arm64 с `ocjail-linux-arm64`); на минимальной системе желателен `ca-certificates` для HTTPS-загрузок;
- рабочий `/dev/kvm` и пользователь в группе `kvm` (в VM — nested virtualization);
- `./ocjail.toml` в рабочем каталоге;
- OpenCode Linux ELF: локальный файл (`~/.opencode/bin/opencode`, `PATH`, `[opencode].binary`) или `https://` URL, который `apply` скачает сам;
- существующий `config_dir` OpenCode с `opencode.json` и ключами (`~/.config/opencode` по умолчанию);
- endpoint: `http://` или `https://` (IPv4 или доменное имя, порт явно). Для `https://` нужен явный PEM `[endpoint].ca_cert`, либо явное отключение проверки сертификата `insecure_skip_verify = true`; для `http://` CA не нужен. Доменный `https://` в direct-режиме требует `[network].strict = false`, с прокси работает при `strict = true`;
- на время первого `apply` — сеть до registry, Ubuntu apt-зеркал, `astral.sh`, GitLab, `nodejs.org`, npm registry (из builder VM), а также свободное место под `rootfs.tar.gz` и итоговый tar (для примера с ~100 пакетами — несколько ГБ; закладывать ~10 ГБ) и ресурсы для builder microVM (минимум 2 CPU / 2 ГБ RAM / 20 ГБ root disk).

## Что не вшито в бинарь

| Что | Откуда берётся |
|---|---|
| OpenCode Linux ELF | HTTPS-загрузка в кэш `config.CacheDir()/opencode` или локальный путь/PATH |
| Runtime microsandbox `msb` + `libkrunfw` | `EnsureRuntime` при первом `apply` (в бинаре только FFI-библиотека SDK) |
| Базовый образ `ubuntu:24.04` (фиксированный) | `go-containerregistry` при `apply` |
| Пакеты apt/uv/pnpm из `[image]` | Builder microVM при `apply` |
| `uv`, `glab`, Node.js LTS, `pnpm` | Builder microVM при `apply` (актуальные версии на момент сборки) |
| Собранный образ `ocjail:local` | Создаётся при `apply` и хранится в кэше microsandbox |
| Preload-образы из `[docker].preload` | `go-containerregistry` → временный build-dir → запекаются в образ `/opt/ocjail/preloads/*.tar` |
| glibc и динамический загрузчик | Linux-бинарь слинкован динамически (cgo) |
| KVM/гипервизор, сеть до endpoint, ключи и `ocjail.toml` | Система и пользователь |

## Auth-прокси (включение по желанию)

В `[proxy]` есть встроенный loopback auth-прокси на хосте. Отдельного `enabled` нет: **отсутствующая или пустая секция `[proxy]` = прямой режим**, а **любая настройка в `[proxy]` автоматически включает прокси**.

```toml
[proxy]
# достаточно раскомментировать любой параметр, чтобы включить прокси:
# allow_paths = ["/models", "/chat/completions", "/responses", "/embeddings", "/completions"]
# max_body_bytes = 8388608
# max_requests_per_minute = 120
# max_requests_total = 1000   # лимит запросов за сессию (0 = без ограничения)
# max_concurrent_requests = 4 # одновременных запросов к upstream
# upstream_timeout = 300   # секунды; таймаут заголовков ответа, SSE не обрезается
```

Как это работает:

- `apply` (и `prepareSession` перед запуском) читает `config_dir/opencode.json(c)` (лимит 4 МиБ) и ищет провайдеров, у которых `providers.<id>.settings.baseURL` (или legacy `provider.<id>.options.baseURL`) равен `endpoint.url`.
- Ключи `apiKey` могут быть `{file:...}` (файл ключа — не больше 64 КиБ), `{env:...}` или литералом — они остаются на хосте и передаются только прокси.
- Для каждого сессии генерируется отдельный токен; в гостевую копию конфига записываются только `baseURL = "{env:OCJAIL_PROXY_URL}"` и `apiKey = "{env:OCJAIL_PROXY_TOKEN_<ID>}"`. Реальные ключи, `secrets/`, `service.json`, `opencode.json.*`-бэкапы и файлы из `{file:...}` в гостевой конфиг не копируются; нецелевые провайдеры получают пустой `apiKey`.
- Гость ходит на `http://host.microsandbox.internal:<session-port><endpoint-path>`. Сеть VM: только DNS + TCP на `host:<session-port>` + ваши `extra_allow`; правило прямого доступа к `endpoint.url:port` убирается.
- Прокси проверяет сессионный токен (`Authorization: Bearer` или `X-API-Key`), метод/путь по `allow_paths` (по умолчанию `/models` — GET/HEAD, остальные — POST), лимит тела, rate-limit (sliding window 60с) и подставляет реальный `Authorization: Bearer <key>` при запросе к endpoint по `http://` или `https://` (для `https://` — с вашим CA или явным `insecure_skip_verify`). Ответы, включая SSE-стриминг, проксируются потоково.
- Метаданные запросов (время, провайдер, метод, путь, статус, байты, длительность; без тел, токенов и ключей) пишутся в `sessions_dir/<session-id>/proxy.jsonl`; в VM монтируется только `guest/`-подкаталог сессии с CA и манифестом, сам `proxy.jsonl` гостю не виден. Путь в audit-логе ограничен 512 байтами (управляющие символы заменяются).
- Тяжёлые загрузки кэшируются на хосте в `config.CacheDir()` (`~/.cache/ocjail` в Linux, `~/Library/Caches/ocjail` в macOS, `%LocalAppData%\ocjail` в Windows; переопределяется `OCJAIL_CACHE_DIR`): `opencode/`, `images/base-<arch>.tar`, `preloads/*.tar`, `builder/{apt,uv,pnpm,npm,nuget,downloads}`, `tmp/`. Кэш не в `sessions_dir` (там по-прежнему только текст). При ошибке сборки скачанные OpenCode/базовый образ/preload-тары и пакетные кэши сохраняются, повторный `apply` их переиспользует; `--refresh-images` перекачивает preload-образы, для обновления OpenCode по тому же URL удали `cache/opencode/opencode`.
- Временные `rootfs.tar.gz` и docker-архив собираемого образа пишутся в `config.CacheDir()/tmp` (не в системный `/tmp`/tmpfs); rootfs-архив удаляется до импорта образа в microsandbox. Для сборки нужно ~2× размера rootfs свободного места на диске кэша — при нехватке `apply` выводит путь, свободный объём и требуемый минимум; диск можно сменить через `OCJAIL_CACHE_DIR`.
- При закрытии сессии прокси завершает активные запросы и закрывает idle keep-alive соединения к endpoint.
- `doctor` при включённом прокси проверяет модель через прокси с сессионным токеном (ожидается только 2xx).

Ограничения текущей реализации прокси:

- Санитизируются `settings.apiKey` / `options.apiKey`; если секреты лежат в других полях конфига или в нестандартных файлах `config_dir` (не `secrets/`, `service.json`, бэкапы и не `{file:...}` из `apiKey`), они не вычищаются — не храните их там при использовании прокси.
- Полноценный e2e-прогон прокси на KVM-хосте (доступ к `host.microsandbox.internal` из microVM) ещё нужно подтвердить перед включением по умолчанию.

## Лимиты ресурсов

Секция `[limits]` задаёт лимиты runtime-сессии (OpenCode/doctor); `0` означает «без ограничения» для каждого параметра:

```toml
[limits]
max_duration = "4h"          # время жизни runtime microVM; можно целое число секунд
max_output_bytes = 67108864  # общий лимит stdout+stderr для non-TTY OpenCode; при превышении процесс убивается
max_tcp_connections = 64     # лимит TCP-соединений runtime VM (DNS/proxy/extra_allow)
max_network_mbps = 0         # лимит полосы runtime VM в обе стороны, Мбит/с (0 = без ограничения)
max_audit_logs = 50          # хранить не более N файлов sessions/*/proxy.jsonl (0 = все)
```

- `max_duration` передаётся в microsandbox `WithMaxDuration` (целые секунды); поддерживаются строки вида `30m`, `4h`, `1h30m`, `45s`, `"0"` или целое число секунд. Максимум — 7 суток. На builder microVM не распространяется (у него свой таймаут скрипта 1ч).
- `max_output_bytes` действует для потокового non-TTY вывода `opencode`: при превышении лимита процесс в VM убивается, `ocjail` возвращает ошибку. Интерактивный TTY-attach не ограничивается (терминал пользователя). Диагностика и builder не ограничиваются этим лимитом.
- `max_tcp_connections` и `max_network_mbps` применяются к сети runtime VM (и direct, и proxy); `max_network_mbps` реализован как token bucket на 1 секунду в каждую сторону (egress+ingress). Builder не ограничивается.
- У `[[mounts]]` есть только `source`, `target`, `readonly`; параметр `quota` удалён.
- В `[proxy]` дополнительно работают `max_requests_total` (лимит запросов за сессию, по умолчанию 1000, `0` = без ограничения) и `max_concurrent_requests` (по умолчанию 4); при превышении — `429` с кодами `request_quota_exceeded` / `too_many_concurrent_requests`.
- `max_audit_logs` ограничивает число сохраняемых `sessions_dir/*/proxy.jsonl` (старые audit-файлы удаляются перед созданием нового; `session.json` и каталоги сессий не удаляются; `0` — хранить все).
- Digest-pinned preload-образы (`postgres@sha256:...`) из-за требования Docker к тегу в docker-archive загружаются в гостевой Docker под детерминированным тегом `<repo>:ocjail-<digest12>` (этот тег сохраняется в манифесте как `tag` и проверяется prepare/doctor); обычные теги работают как раньше.

Что пока **не** ограничивается: число файлов и суммарный объём записей на хостовых каталогах за пределами квоты bind-mount, память/CPU сверх `[sandbox]`, число одновременных TCP-соединений внутри гостевого Docker, бюджет токенов LLM, размер отдельного audit-лога (ограничено только число файлов), а также интерактивный TTY-вывод. Все изменения `[limits]`, `[proxy]` и `mounts` входят в `runtime_fingerprint`.

## Целостность состояния, preload и OpenCode

- Вместо `state_dir` в TOML обязательна секция `[sessions]` с ключом `sessions_dir = "..."` — каталог на хосте для текстовых записей сессий. Внутри только UTF-8 текст: `applied.json`, `<session-id>/session.json`, `<session-id>/proxy.jsonl` (если прокси), `<session-id>/guest/{model-ca.pem,docker-preload.json}`. Бинарники, tar-образы и исполняемые файлы туда никогда не пишутся; запись идёт только через `WriteTextAtomic` (UTF-8, без NUL), каталоги проверяются без следования по симлинкам. `sessions_dir` не может пересекаться с проектом, `config_dir` и `[[mounts]]`.
- `EnsureApplied` (перед `doctor`/запуском OpenCode) проверяет не только `docker-preload.json`, но и каждый preload-тар: плоское имя внутри `/opt/ocjail/state/docker-images/`, уникальность, соответствие digest-ссылки синтетическому `tag`, существование непустого обычного файла (симлинк/каталог/пустой файл отклоняются). При расхождении — `ocjail apply`.
- Preload-образы скачиваются через `go-containerregistry` во временный build-каталог и запекаются builder’ом в образ (`/opt/ocjail/preloads`); на хосте в `sessions_dir` они не хранятся. `apply --refresh-images` пересобирает образ с повторным pull.
- Скачанный OpenCode (ELF или архив) проверяется как ELF под архитектуру гостя до замены `cache/opencode/opencode`; загрузка и распаковка идут через уникальные временные файлы, поэтому ошибка/битый файл не затирает предыдущий рабочий кэш и не конфликтует с параллельным `apply`.
- `endpoint.url` с ненормализованным путём (`..`, `//`, `.` или percent-кодированием) отклоняется при загрузке `ocjail.toml`, а не при старте прокси-сессии; хост может быть IPv4 или доменным именем.

## Что осталось как в Python-версии (пока)

- Для сборки из исходников нужен **C-компилятор** (cgo требуется upstream Go SDK microsandbox). Готовый бинарь из `dist/` компилятора не требует.
- Runtime `msb` + `libkrunfw` устанавливается автоматически при первом `ocjail apply` (Go SDK `EnsureRuntime`).
- Без настроек в `[proxy]` ключи из `config_dir` по-прежнему копируются в `/root/.config/opencode` внутри VM, а egress разрешён на `IP:port` endpoint целиком (как в Python-версии).
- Приватные registry работают через стандартный Docker config/keychain (`~/.docker/config.json`, credential helpers); отдельной настройки для TLS-без-сертификата/HTTP registry (кроме localhost) пока нет.

## Готовые бинарники

В `dist/` лежат собранные версии `0.17.4`:

| Файл | Назначение |
|---|---|
| `dist/ocjail-linux-amd64` | Ubuntu/Linux x86_64 (glibc ≥ 2.28) — основной вариант |
| `dist/ocjail-linux-arm64` | Linux arm64 |
| `dist/ocjail-windows-amd64.exe` | Windows x64 (WHPX), для проверки CLI |

```bash
chmod +x dist/ocjail-linux-amd64
./dist/ocjail-linux-amd64 --version    # ocjail 0.17.4
./dist/ocjail-linux-amd64 --help
```

## Как тестировать рядом с Python-версией

Каталог сессий задаётся в `ocjail.toml` (`[sessions].sessions_dir`), локальный образ фиксирован — `ocjail:local`. Дальше из каталога с `ocjail.toml`:

```bash
/path/to/ocjail-go/dist/ocjail-linux-amd64 apply
/path/to/ocjail-go/dist/ocjail-linux-amd64 doctor
/path/to/ocjail-go/dist/ocjail-linux-amd64 run "ответь ok"
```

Что нужно на хосте для `apply`:

- `/dev/kvm` и доступ пользователя к нему;
- сеть до registry (Docker Hub и т.п.) — для базового образа и preload;
- сеть из builder microVM до Ubuntu apt-зеркал, `astral.sh`, GitLab, `nodejs.org` и npm registry;
- свободное место на диске в `TMPDIR` и `sessions_dir` (текст) под `rootfs.tar.gz` и итоговый tar (для примера с ~100 пакетами это несколько ГБ) и достаточно RAM/диска для builder microVM (минимум 2 CPU / 2 ГБ / 20 ГБ root disk, даже если в `[sandbox]` указано меньше).

Docker/Podman на хосте не требуются.

## Сборка из исходников

Нужны Go ≥ 1.22 и C-компилятор (cgo для microsandbox Go SDK). Docker не нужен. На Ubuntu:

```bash
sudo apt-get install -y build-essential
# Go 1.22+ (например, официальный тарбол go.dev/dl)
./scripts/build.sh
# результат: dist/ocjail-linux-amd64
```

Скрипт `scripts/build.sh`:

1. собирает статические гостевые helper'ы `internal/assets/guest/ocjail-guest-linux-{amd64,arm64}` (`CGO_ENABLED=0 GOOS=linux`);
2. собирает хост-бинарь с `CGO_ENABLED=1` и вшивает helper'ы.

Кросс-сборка через Zig CC (так собраны бинарники в `dist/`):

```bash
GOOS=linux GOARCH=amd64 CC="zig cc -target x86_64-linux-gnu.2.28" ./scripts/build.sh
GOOS=linux GOARCH=arm64 CC="zig cc -target aarch64-linux-gnu.2.28" ./scripts/build.sh
GOOS=windows GOARCH=amd64 CC="zig cc -target x86_64-windows-gnu" ./scripts/build.sh
```

На Windows есть `scripts/build.ps1` (нужен `gcc` в PATH, например w64devkit).

## Тесты

```bash
./scripts/check.sh              # gofmt check + go vet + go test
OCJAIL_RACE=1 ./scripts/check.sh  # плюс race detector
```

На Linux (и в WSL с gcc) проходят все пакеты. `go test` требует cgo, потому что пакеты `internal/sandbox`/`internal/app` импортируют microsandbox Go SDK.

Опциональный сетевой smoke-тест (реальный pull `ubuntu:24.04` с Docker Hub):

```bash
OCJAIL_TEST_NETWORK=1 go test ./internal/registry -run TestPullUbuntuRealRegistry -v
```

Что покрыто тестами:

- `cmd/ocjail`: CLI-диспетчер с внедряемыми зависимостями — версия/help, флаги `apply`, лишние аргументы, коды выхода 0/1/2/130, проброс аргументов в OpenCode, ошибки виртуализации, совпадение `VERSION` и `main.Version`;
- `internal/config`: нормализация URL (IPv4 и домены, нормализованный путь), правило «доменный endpoint в direct-режиме требует `strict=false` или прокси», обязательные `[sessions].sessions_dir` и `ca_cert` для https (либо `insecure_skip_verify=true`; http:// без CA), удалённые ключи (`version`, `image.base`, `pip_packages`, `sandbox.image`, `sandbox.state_dir`, `mounts.quota`, `proxy.enabled`) отклоняются как неизвестные; прокси включается непустой секцией `[proxy]`, проверки пересечений `sessions_dir` с проектом/`config_dir`/mounts, лимит конфига 4 МиБ, `extra_allow`/DNS, mounts, CA, apt/uv/pnpm пакеты, `binary`/`binary_sha256`, `[proxy]`, `[limits]`, `runtime_fingerprint` и `ensure_applied` (applied.json в `sessions_dir`, проверка CA/host paths), поиск конфига только в cwd, fuzz-seeds;
- `internal/jsonc`: JSONC → строгий JSON (комментарии, trailing commas, строки/экранирование, BOM, ошибки), fuzz-seeds;
- `internal/opencodecfg`: поиск провайдеров endpoint в `opencode.json(c)` (v2 `providers.*.settings` и legacy `provider.*.options`), резолв `apiKey` из `{file:}`, `{env:}` и литералов, запрет CR/LF/NUL в ключах, лимиты чтения конфига (4 МиБ) и файла ключа (64 КиБ), строгий разбор одного JSON-объекта без trailing-данных, генерация сессионных токенов/уникальных env-имён, санитизированная копия config_dir без `secrets/`, `service.json`, бэкапов, ключевых файлов (включая symlink на них), очистка;
- `internal/authproxy`: loopback auth-прокси — токен→провайдер/ключ, allowlist путей и методов, лимит тела (known-length и chunked), sliding-window rate-limit, лимит запросов за сессию и одновременных запросов, HTTP/HTTPS upstream (CA или явный insecure_skip_verify), подстановка ключа и удаление гостевого токена, потоковый SSE, JSON-ошибки, audit-лог без секретов (путь ограничен 512 байтами, управляющие символы заменяются), валидация ID/токенов/ключей провайдеров, graceful shutdown с закрытием idle upstream-соединений, ReadTimeout;
- `internal/errs`: единый пользовательский тип ошибки, обёртка `%w`, `IsUser`;
- `internal/fsutil`: атомарная запись файлов (tmp + fsync + rename), замена без следования по симлинку, права, ошибки; `EnsureSubdirectory` — создание/проверка вложенных каталогов состояния без следования по симлинкам и без выхода за корень;
- `internal/image`: рендер скрипта сборки для builder microVM (apt без лишнего `\` перед `rm`, установка актуальных `uv`/`glab`/Node.js LTS/`pnpm` с проверкой checksums, `uv pip install --system --break-system-packages` для `uv_packages`, `pnpm add -g` для `pnpm_packages`, tar-исключения с корректным продолжением строки, установка/симлинки helper'ов), хэш спецификации образа (фиксированный base, скрипт и гостевой helper);
- `internal/registry`: pull из тестового OCI-registry, выбор платформы из multi-arch index, проверка платформы образа, digest→синтетический tag для docker-archive (RepoTags), уникальные временные файлы и атомарная запись/чтение docker-archive tar, закрытие layer-reader'ов при записи архива (нет заблокированных tar-файлов на Windows), progress-callback при записи архива, `MergeEnv`, сборка образа из rootfs tar.gz поверх базового (конфиг, env, WorkingDir, Cmd, round-trip);
- `internal/sandbox`: правила сети (endpoint IPv4/домен, extra IP/домены, DNS для доменного endpoint и доменных правил, strict), proxy-сеть (DNS + host:<port>, без прямого endpoint), лимиты сети (`MaxTCPConnections`, token-bucket `RateLimiter` в обе стороны), `WithMaxDuration`, ограниченная сеть builder'а (DNS + public TCP 80/443, ingress deny), минимальные ресурсы builder'а, `prepareSession` (direct/proxy, запуск прокси, materialize конфига, env с `PNPM_HOME`, cleanup, отказ при симлинковом `logs/`), `pruneProxyLogs` (retention audit-логов), `outputBudget` для лимита вывода, `Destination`, env гостя;
- `internal/app`: `EnsureSessionsDir` (без симлинков), `preparePreloadArchives` с подменяемым puller'ом (pull во временный build-dir, digest→tag, manifest, отказ при симлинке), `BuildImage` с запеканием preloads, `buildReasons`/`printSummary` (sessions/proxy/limits/uv/pnpm), progress-printer, скачивание OpenCode в временный каталог с проверкой ELF под arch гостя и SHA-256, локальный OpenCode, вшитые гостевые бинарники;
- `internal/fsutil`: `WriteFileAtomic`, `WriteTextAtomic` (только UTF-8 без NUL — все файлы сессий), `EnsureSubdirectory`;
- `internal/guest`: `probeHTTP` (200 / 403 `network_policy_denied` / реальный 403 / таймаут), валидация preload-путей, `tag` и соответствия digest↔tag, учёт синтетического tag в prepare/doctor, манифест preload, загрузка CA, копирование `config_dir` со симлинками, `runCommand` с таймаутом и `WaitDelay`, проверка PID dockerd, doctor-проверка модели через прокси (Bearer-токен, только 2xx) и наличия `uv`/`node`/`pnpm`/`glab`.

## Структура

```text
ocjail-go/
├── cmd/
│   ├── ocjail/                  # CLI: apply / doctor / uninstall / запуск OpenCode
│   └── ocjail-guest/            # гостевой helper (собирается только под Linux)
├── internal/
│   ├── app/                     # apply/build/uninstall, OpenCode download, preload, state, virtualization
│   ├── assets/                  # go:embed: builder.sh, guest-бинарники
│   ├── authproxy/               # loopback auth-прокси: токены, allowlist, лимиты, SSE, аудит
│   ├── config/                  # doc/types/parse/network/proxy/mounts/paths/state — ocjail.toml + applied.json
│   ├── errs/                    # пользовательские ошибки (Error, Errorf, IsUser)
│   ├── fsutil/                  # атомарная запись файлов, безопасные подкаталоги состояния
│   ├── guest/                   # guest_linux.go (dispatch), prepare.go, doctor.go, util.go
│   ├── image/                   # рендер builder-скрипта + image_spec_sha256
│   ├── jsonc/                   # JSONC → JSON для OpenCode-конфигов
│   ├── opencodecfg/             # санитизированная копия config_dir + токены провайдеров
│   ├── registry/                # go-containerregistry: pull, tar, сборка образа из rootfs
│   └── sandbox/                 # microsandbox Go SDK: microVM, builder VM, сеть, streaming exec, attach
├── scripts/                     # build.sh / build.ps1 / check.sh
├── dist/                        # готовые бинарники + SHA256SUMS
├── ocjail.example.toml          # пример конфига
├── VERSION                      # единый источник версии для сборки
├── go.mod / go.sum
├── ARCHITECTURE.md              # компоненты, границы доверия, инварианты
└── README.md
```

## Что происходит при `apply` и запуске

```text
ocjail.toml (в cwd)
   │
   ├─ apply:
   │    check KVM/виртуализация → validate host paths → [непустой proxy] проверка opencodecfg.Prepare
   │    → EnsureRuntime (msb + libkrunfw)
   │    → EnsureSessionsDir (текстовый каталог сессий) → найти/скачать OpenCode ELF во временный каталог
   │         (проверка Linux ELF под arch гостя + опционально sha256, атомарный кэш)
   │    → базовый образ: go-containerregistry pull → docker-archive → microsandbox.Image.Load
   │    → builder microVM (ephemeral, egress DNS + public TCP 80/443, только build-dir):
   │         apt-get install ...; uv/glab/Node.js LTS/pnpm; uv_packages; pnpm_packages
   │         → preload tar-ы во временном build-dir → /opt/ocjail/preloads в образе
   │         → /usr/local/bin/opencode + ocjail-guest
   │         → tar rootfs (xattrs) → /opt/ocjail-build/rootfs.tar.gz (bind mount на хост)
   │    → go-containerregistry: rootfs.tar.gz слоем поверх ubuntu:24.04 → docker-archive tar
   │    → microsandbox.Image.Load(..., "ocjail:local") → удалить builder-базовый образ
   │    → preload: go-containerregistry pull каждого [docker].preload → tar + manifest
   │    → applied.json (config_sha256, runtime_fingerprint, opencode_sha256, image_spec_sha256)
   │
   └─ запуск:
        EnsureApplied → prepareSession:
          direct: env как раньше, config_dir как есть, сеть endpoint + extra_allow
          proxy:  opencodecfg.Prepare → authproxy на 127.0.0.1:0 → env (OCJAIL_PROXY_URL/токены)
                  → санитизированный config_dir (secrets не копируются) → сеть DNS + host:<port>
        → microVM (образ, managed root disk, cpus/memory, ephemeral)
        ├─ /opt/ocjail/state (ro)          ← sessions/<id>/guest: только текст (CA, manifest)
        ├─ preload-образы                  ← запечены в образ (/opt/ocjail/preloads)
        ├─ /opt/ocjail/opencode-config (ro) ← config_dir или санитизированная сессионная копия
        ├─ [[mounts]]                      ← только явные каталоги хоста (ro по умолчанию)
        ├─ ocjail-prepare: копирует config/CA/manifest в /root, стартует dockerd, грузит preload
        ├─ opencode (attach в TTY или exec с захватом вывода) / doctor через прокси
        └─ Stop/Close VM → закрыть auth-прокси и удалить сессионный config; root disk и Docker исчезают
```

## Дальнейшие шаги

1. Прогнать auth-прокси, `[limits]` и установку инструментов (`uv`/`glab`/Node.js/`pnpm`) end-to-end на KVM-хосте (доступ к `host.microsandbox.internal`, SSE, все 4 провайдера, `max_duration`, rate-limit).
2. Оставшиеся лимиты: мониторинг/kill-switch, квоты на число файлов и суммарные записи вне bind-mount, бюджет токенов LLM, профили Strict/Developer/Trusted.
3. Настройка для приватных HTTP/insecure registry (если понадобится).
