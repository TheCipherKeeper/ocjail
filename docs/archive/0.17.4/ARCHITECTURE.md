**Архив версии 0.17.4.** Актуальные инструкции находятся в корне проекта.

# Архитектура ocjail-go

Документ описывает компоненты, границы доверия и инварианты, которые поддерживает код. Краткая инструкция пользователя — в [README.md](README.md).

## Компоненты

```text
cmd/ocjail                 CLI: разбор аргументов, DI-runner, сигналы, коды выхода
internal/config            схема ocjail.toml, нормализация путей, applied.json, fingerprint
internal/errs              пользовательские ошибки (Error, Errorf, IsUser)
internal/fsutil            атомарная запись файлов (tmp + fsync + rename), безопасные подкаталоги состояния
internal/image             генерация builder-скрипта и image_spec_sha256
internal/registry          go-containerregistry: pull, docker-archive, сборка образа
internal/jsonc             JSONC → строгий JSON для OpenCode-конфигов
internal/opencodecfg       санитизированная копия config_dir, резолв ключей, сессионные токены
internal/authproxy         loopback auth-прокси: токены→ключи, allowlist, лимиты, SSE, аудит
internal/sandbox           microsandbox Go SDK: runtime VM, builder VM, сеть, proxy-session, streaming exec
internal/guest             статические Linux-хелперы: prepare (dockerd + preload), doctor
internal/app               оркестрация apply/build/uninstall/preload/opencode/state
internal/assets            go:embed: builder.sh, гостевые бинарники amd64/arm64
```

Зависимости направлены внутрь: `cmd → app → {config, image, registry, sandbox, opencodecfg, fsutil, errs}`; `sandbox → {authproxy, opencodecfg}`; `registry` не знает про CLI и печать прогресса (её делает `app`).

## Границы доверия

| Зона | Что там находится | Кому доверяем |
|---|---|---|
| Хост | `ocjail.toml`, `config_dir` OpenCode (включая ключи), `sessions_dir` (только текст), образы в кэше microsandbox | Пользователю хоста |
| Builder microVM | Временная VM для `apt-get`, `uv`/`glab`/Node.js/`pnpm` и `uv_packages`/`pnpm_packages` по `[image]`; видит только временный каталог сборки | Коду `ocjail`; сеть ограничена |
| Auth-прокси на хосте | Реальные API-ключи, сессионные токены, audit-лог (только при непустой `[proxy]`) | Коду `ocjail`; слушает только `127.0.0.1:<ephemeral>` |
| Runtime microVM | OpenCode, Docker daemon, `[[mounts]]`, `config_dir` (ro-копия или санитизированная сессионная копия), сессионные токены | Не доверяем агенту; изоляция через microVM и сетевую политику |
| Сеть модели | `http://` или `https://<endpoint>/v1` | Настроенному endpoint; для https CA проверяется, если явно не задан `insecure_skip_verify = true` |

### Что специально не попадает в runtime microVM

- каталог проекта и `.git` — только через явные `[[mounts]]` (по умолчанию `readonly = true`);
- `ocjail.toml`, `applied.json`, `.ocjail-state` — не монтируются, если пользователь сам не смонтировал содержащий их каталог;
- хостовая ФС и Docker-сокет хоста — не монтируются;
- хостовый `HOME` — проверяется в `doctor` (`OCJAIL_HOST_HOME`).

### Auth-прокси (непустая секция `[proxy]`)

- `opencodecfg.Prepare` читает `opencode.json(c)`, находит провайдеров с `baseURL == endpoint.url` (v2 `providers.*.settings` и legacy `provider.*.options`), резолвит `apiKey` (`{file:...}`, `{env:...}`, литерал) **только на хосте**, генерирует случайный токен на провайдера и имя env-переменной.
- `Materialize` создаёт временный `config_dir` (0700) без `secrets/`, `service.json`, `opencode.json.*`-бэкапов и файлов из `{file:...}`; в копии `baseURL = "{env:OCJAIL_PROXY_URL}"`, `apiKey = "{env:OCJAIL_PROXY_TOKEN_<ID>}"`, у нецелевых провайдеров `apiKey` очищается. Оригинальный `config_dir` не изменяется.
- `authproxy.Start` слушает `127.0.0.1:0`; хранит SHA-256 сессионного токена → `(provider, real key)`. Входящие `Authorization`/`X-Api-Key`/`Proxy-Authorization` всегда удаляются; upstream получает `Authorization: Bearer <real key>` только если ключ непустой. Ключи с CR/LF/NUL отклоняются ещё в `opencodecfg.Prepare`; `Start` дополнительно отклоняет ID/токены с управляющими символами/пробелами и API-ключи с управляющими символами.
- Проверки: путь = `basePath + allow_paths[i]` (точное совпадение после `path.Clean`), метод (`/models` — GET/HEAD, остальные — POST), `Content-Length`/`MaxBytesReader`, sliding-window rate-limit (60с), лимит запросов за сессию (`max_requests_total`, 0 = unlimited) и семафор одновременных запросов (`max_concurrent_requests`), audit-лог метаданных в `sessions_dir/<session-id>/proxy.jsonl` (не монтируется в VM). Путь в audit-логе обрезается до 512 байт без разрыва UTF-8, управляющие символы заменяются на `?`.
- TLS upstream проверяется по `CACertPEM`, `DisableCompression=true`, `FlushInterval=-1` для потокового SSE; таймаут — только на заголовки ответа (`upstream_timeout`), не на всё тело. `Close` после `Shutdown` закрывает idle keep-alive соединения upstream.
- Сеть runtime VM: `default deny`; правила — `AllowDNS()` + TCP на `host:<session-port>` + `extra_allow`; прямого правила на endpoint нет.
- `doctor` в proxy-режиме получает `OCJAIL_MODEL_URL` (URL прокси), `OCJAIL_MODEL_TOKEN` и `OCJAIL_MODEL_PROXY=1`, проверяет `/models` с Bearer-токеном и принимает только 2xx.

### Ограничения текущей модели

- Прокси выключен при отсутствующей/пустой `[proxy]` и включается автоматически при любой настройке в ней (отдельного `enabled` нет); e2e на реальном KVM-хосте (доступ к `host.microsandbox.internal`, SSE, все провайдеры) ещё нужно подтвердить.
- Без прокси API-ключи из `config_dir` копируются в `/root/.config/opencode`, egress — на весь `endpoint IP:port`.
- Прокси санитизирует `settings.apiKey` / `options.apiKey`; секреты в других полях конфига или в нестандартных файлах `config_dir` (не `secrets/`, `service.json`, бэкапы и не `{file:...}` из `apiKey`) не вычищаются.
- Лимиты ресурсов (`[limits]`): `max_duration` (runtime VM), `max_output_bytes` (non-TTY вывод OpenCode), `max_tcp_connections`, `max_network_mbps` (token bucket в обе стороны), `max_audit_logs` (retention `sessions_dir/*/proxy.jsonl`), лимиты прокси (тело/частота/всего/одновременные). Не покрыты: число файлов/суммарные записи вне bind-mount, бюджет токенов LLM, размер одного audit-лога, TTY-вывод, kill-switch и мониторинг файлов/сети.

## Поток `apply`

1. **Проверки до побочных эффектов**: виртуализация (`/dev/kvm` и доступ), `ValidateHostPaths` (`config_dir`, источники `[[mounts]]`), при включённом прокси (непустая `[proxy]`) — `opencodecfg.Prepare` (наличие конфига, провайдеров endpoint и ключей), затем `EnsureRuntime` (msb + libkrunfw).
2. **`EnsureSessionsDir`**: обязательный `[sessions].sessions_dir` из TOML проверяется/создаётся без следования по симлинкам (0700). Туда пишутся только текстовые файлы через `fsutil.WriteTextAtomic` (UTF-8, без NUL): `applied.json`, `<session-id>/session.json`, `<session-id>/proxy.jsonl`, `<session-id>/guest/{model-ca.pem,docker-preload.json}`. Бинарники и tar-образы в `sessions_dir` не попадают. Локальный тег образа фиксирован (`ocjail:local`).
3. **OpenCode**: локальный ELF/`PATH`/`~/.opencode/bin/opencode` или HTTPS-загрузка (ELF, tar.gz, zip) с лимитом 512 МиБ, проверкой ELF под архитектуру гостя (`ELFCLASS64`/LSB/`EM_X86_64` или `EM_AARCH64`, `ET_EXEC`/`ET_DYN`) и опциональным SHA-256. Загрузка и распаковка идут через уникальные временные файлы в `cache/opencode/`; невалидный кандидат не заменяет прежний кэш.
4. **Планирование сборки**: `buildReasons` сравнивает `applied.json` (`opencode_sha256`, `image_spec_sha256`, тег) и наличие образа в microsandbox.
5. **Сборка образа (без Docker на хосте)**:
   - `go-containerregistry` тянет `ubuntu:24.04` (или `@sha256:<64 hex>`) под `linux/<arch>`, проверяет OS/arch образа;
   - сохраняет базовый образ в docker-archive и локально читает его обратно (`LoadDockerArchive`), чтобы не зависеть от сети после старта builder'а;
   - загружает базовый образ в microsandbox под **уникальным** тегом `ocjail-builder-base-<random>:local`;
   - поднимает ephemeral builder microVM: egress только DNS + public TCP 80/443, ingress deny, bind только временного каталога сборки; ресурсы не ниже 2 CPU / 2 ГиБ / 20 ГиБ;
   - внутри выполняет `builder.sh`: `apt-get`; установка актуальных `uv` (официальный installer), `glab` (GitLab Releases API + checksums), Node.js LTS (`nodejs.org/dist/index.json` + SHASUMS256), `pnpm` (`npm install -g pnpm@latest`, затем npm/npx удаляются); установка `uv_packages` через `uv pip install --system --break-system-packages` и `pnpm_packages` через `pnpm add -g` (бины в `/usr/local/share/pnpm/bin`, `PNPM_HOME` прописан в env); установка `opencode`/`ocjail-guest` и симлинков; экспорт rootfs в `rootfs.tar.gz` (GNU tar: `--one-file-system`, xattrs, transform путей, исключение runtime-каталогов);
   - собирает итоговый образ: `rootfs.tar.gz` слоем **поверх фиксированного `ubuntu:24.04`** (базовые слои сохраняют `/etc/hosts`, `/etc/resolv.conf`, `/tmp` и т.п.), обновляет `Env`/`WorkingDir`, пишет самодостаточный docker-archive tar, удаляет builder-базовый образ из кэша и импортирует итог через `Image.Load(..., "ocjail:local")`.
6. **Preload**: для каждого `[docker].preload` — `go-containerregistry` pull во временный build-dir (`preloads/*.tar` + `docker-preload.json`), builder копирует их в `/opt/ocjail/preloads` внутри образа; на хосте в `sessions_dir` ничего бинарного не остаётся. `apply --refresh-images` пересобирает образ с повторным pull.
7. **`applied.json`**: атомарно фиксирует `config_sha256`, `runtime_fingerprint`, `opencode_sha256`, `image_spec_sha256`, тег и путь конфига.

При ошибке на любом шаге `applied.json` не обновляется; старый валидный кэш preload-образов не затирается частичной записью.

## Поток запуска

- `EnsureApplied` проверяет: `applied.json`, совпадение SHA конфига/тега, `runtime_fingerprint` (config_path, пути, mounts, CA, binary), валидность synced CA, существование `config_dir` и источников mounts, а при непустом `[docker].preload` — манифест preload и каждый tar (обычный непустой файл, digest↔tag).
- `prepareSession`:
  - direct (нет/пустая `[proxy]`): env гостя как раньше, `guestConfigDir = config_dir`, сеть `BuildNetwork(cfg)`;
  - proxy: `opencodecfg.Prepare` → `authproxy.Start(127.0.0.1:0)` → `Materialize(proxyURL)` → env с `OCJAIL_PROXY_URL`, токенами провайдеров (`OCJAIL_MODEL_TOKEN`/`OCJAIL_MODEL_PROXY` для doctor) → сеть `BuildProxyNetwork(cfg, port)`.
- Создаётся ephemeral microVM: `WithRootDisk(RootDisk.Managed(root_disk))`, `WithCPUs`, `WithMemory`, `WithPullPolicy(Never)`, `WithEphemeral(true)`, `Workdir=/workspace`, `WithMaxDuration` (если `[limits].max_duration > 0`).
- Монтирования: `sessions_dir/<id>/guest` (ro, только текстовые CA+manifest) → `/opt/ocjail/state`, `guestConfigDir` (ro) → `/opt/ocjail/opencode-config`, явные `[[mounts]]` (`source`, `target`, `readonly`; без quota); для целей mounts создаются каталоги патчем. Сеть получает `MaxTCPConnections`/`RateLimiter` из `[limits]`.
- `ocjail-prepare` копирует CA/манифест/конфиг в `/root`, стартует `dockerd` (ранний выход детектируется по PID, `docker info` с таймаутом), загружает preload-тары (для digest-записей проверяет синтетический `tag`).
- TTY → `AttachWith(opencode)`, не-TTY → streaming `Exec` с пробросом stdout/stderr без буферизации всего вывода и `outputBudget` (`[limits].max_output_bytes`): при превышении процесс убивается, возвращается `ErrOutputLimit`. `doctor` и builder используют тот же streaming-exec (без лимита вывода).
- При выходе/ошибке/сигнале: VM `Stop` → при неудаче `Kill` → `Close`; затем `prepareSession.cleanup` закрывает auth-прокси, audit-файл и удаляет сессионный `config_dir`; root disk, `/root`, `/var/lib/docker` и контейнеры исчезают.

## Сеть

- Runtime VM (direct): `default_egress=deny`, `default_ingress=deny`; разрешены TCP на endpoint и `extra_allow`; DNS добавляется только если в `extra_allow` есть домен/`*.domain`.
- Runtime VM (proxy): `default_egress=deny`, `default_ingress=deny`; `Rule.AllowDNS()` + TCP на `host:<session-port>` + `extra_allow`; прямого правила на endpoint нет.
- Runtime VM limits: `[limits].max_tcp_connections` → `MaxTCPConnections`; `max_network_mbps` → `RateLimiter` (token bucket `Size = Mbps*125000` байт/с, `RefillTime=1s`, egress+ingress); `max_duration` → `WithMaxDuration`.
- Builder VM: `default_egress=deny`, `default_ingress=deny`; `Rule.AllowDNS()` + public TCP 80/443; лимиты `[limits]` к builder'у не применяются.
- `[network].strict` пробрасывается как `DisableStrict = !strict`.
- Сеть хоста используется для registry (pull base/preload), загрузки OpenCode/runtime, а при включённом прокси — для HTTPS-запросов прокси к endpoint.

## Состояние и безопасность ФС

```text
sessions_dir/                  0700, только UTF-8 текст (WriteTextAtomic), симлинки запрещены
├── applied.json                метаданные apply (0600)
└── <session-id>/               0700, одна сессия
    ├── session.json            id/kind/config_path/image/started_at/ended_at/exit_code/error/proxy/providers
    ├── proxy.jsonl             audit-лог auth-прокси (если прокси включён; в VM не монтируется)
    └── guest/                  ro-монтируется в VM как /opt/ocjail/state
        ├── model-ca.pem        текст PEM из явного [endpoint].ca_cert
        └── docker-preload.json текст JSON со ссылками на /opt/ocjail/preloads/*.tar в образе
~/.microsandbox/                FFI/runtime и кэш образов microsandbox
```

Инварианты `config`:

- `[sessions].sessions_dir` обязателен в TOML, не должен быть внутри каталога конфига/проекта, корнем, домашним каталогом или его родителем;
- `sessions_dir` и `[opencode].config_dir` не вложены друг в друга;
- `sessions_dir` и источники `[[mounts]]` не вложены друг в друга (сессии нельзя изменить из VM и они не попадают в копию конфига);
- в `sessions_dir` разрешены только текстовые файлы (`WriteTextAtomic`: valid UTF-8, без NUL); бинарники/образы/исполняемые файлы туда не пишутся;
- цели `[[mounts]]`: абсолютные, нормализованные, уникальные, не вложенные, не зарезервированные (`/`, `/root`, `/root/.config`, `/proc`, `/sys`, `/dev`, `/opt/ocjail`, `/root/.config/ocjail`, `/root/.config/opencode`); у mount только `source`, `target`, `readonly` (default true);
- `endpoint.url`: `http://` или `https://host:port/...`, где host — IPv4 или валидное DNS-имя, без логина/query/fragment; путь нормализован (без `..`, `//`, `.` и percent-кодирования); для `https://` обязателен `[endpoint].ca_cert` (встроенного CA нет), если явно не задан `insecure_skip_verify = true`; для `http://` CA не нужен, TLS не используется; доменный `https://` в direct-режиме требует `[network].strict = false`, с прокси работает при `strict = true`;
- `[image]`: фиксированный base `ubuntu:24.04` (ключа `base` нет), обязательные apt-пакеты, опциональные `uv_packages` и `pnpm_packages`; `pip_packages` и `python3-pip` не используются;
- локальный тег образа фиксирован (`ocjail:local`), ключей `[sandbox].image` и `[sandbox].state_dir` нет;
- инструменты `uv`, `glab`, Node.js LTS и `pnpm` всегда ставятся в builder microVM в актуальных на момент сборки версиях (обновление — `apply --rebuild`);
- `ocjail.toml` ≤ 4 МиБ; управляющие символы в путях/URL запрещены;
- `[proxy].allow_paths`: непустой список нормализованных абсолютных путей (не `/`, без `..`, `*`, `?`, `#`); лимиты `max_body_bytes` 1 KiB..1 GiB, `max_requests_per_minute` 1..100000, `max_requests_total` 0..10M (0 = unlimited), `max_concurrent_requests` 1..1000, `upstream_timeout` 1..86400с; изменения `[proxy]` входят в `runtime_fingerprint`;
- `[limits]`: `max_duration` — строка (`30m`, `4h`, `1h30m`, `45s`, `"0"`) или целые секунды 0..7 суток; `max_output_bytes` 0..4 GiB; `max_tcp_connections` 0..65535; `max_network_mbps` 0..100000; `max_audit_logs` 0..100000 (0 = хранить все); дефолты: 4ч, 64 МиБ, 64, 0, 50;
- `EnsureApplied` валидирует не только наличие synced CA, но и `ValidatePreloadManifest`: JSON-список, число/порядок записей = `[docker].preload`, плоские уникальные имена строго в `/opt/ocjail/state/docker-images/` без `..`, корректный `tag`, digest-ссылка обязана иметь синтетический `tag`, обычная — не иметь его, а каждый tar на хосте должен существовать как непустой обычный файл (симлинк/каталог отклоняются);
- digest-pinned preload-образы (`repo@sha256:...`) получают в docker-archive детерминированный тег `<repo>:ocjail-<digest12>` (Docker не грузит архив без RepoTag); манифест хранит `tag`, а prepare/doctor проверяют именно его;
- `sessions_dir` и `<session-id>/guest/` проверяются через `fsutil.EnsureSubdirectory`: существующий симлинк или файл на месте каталога останавливает apply/сессию; `uninstall` не удаляет `sessions_dir`;
- скачанный/локальный OpenCode обязан быть Linux ELF под архитектуру гостя; в кэше сохраняется только полностью скачанный, распакованный и проверенный файл (уникальные `.opencode-download-*`/`.opencode-stage-*` + atomic rename);
- `opencode.json(c)` читается максимум 4 МиБ, файл `{file:}`-ключа — максимум 64 КиБ; `decodeDocument` требует ровно один JSON-объект;
- запись docker-archive закрывает все layer-reader'ы (на EOF и после завершения/ошибки), чтобы временные tar-файлы можно было удалить на Windows.

## Тестируемость

- `cmd/ocjail`: DI-runner, без KVM/сети проверяются диспетчер, флаги, коды выхода, ошибки.
- `internal/config`: парсинг/валидация/безопасность путей + fuzz-seeds.
- `internal/registry`: тестовый OCI-registry (`httptest` + `pkg/registry`), multi-arch, проверка платформы, прогресс, round-trip docker-archive, закрытие layer-reader'ов при записи архива (защита от lock-файлов на Windows).
- `internal/jsonc`: комментарии, trailing commas, строки/экранирование, BOM, ошибки.
- `internal/opencodecfg`: v2/legacy провайдеры, `{file:}`/`{env:}`/литералы, коллизии env-имён, отсутствие секретов/`secrets/`/`service.json`/бэкапов в гостевой копии, ошибки.
- `internal/authproxy`: TLS upstream с CA, подстановка ключа/удаление гостевого токена, SSE, allowlist путей/методов, 401/403/405/413/429, chunked-лимит тела, passthrough ошибок upstream, audit без секретов, ограничение/санитизация пути в audit, конкурентные запросы, sliding-window лимитер, валидация опций/ID/токенов/ключей, `Close` (nil/идемпотентность, idle connections).
- `internal/app`: состояние (включая симлинковый `guest/`), preload с fake puller (симлинковый кэш, симлинковый tar), OpenCode downloader (httptest TLS, ELF под arch гостя, wrong-arch/архивы, сохранение кэша при ошибке, временные файлы), локальный OpenCode (ELF/SHA-256/PATH/fallback), планирование сборки, прогресс, summary.
- `internal/sandbox` дополнительно: `BuildProxyNetwork`, `prepareSession` direct/proxy (реальный loopback-прокси, санитизированный конфиг, env, cleanup, симлинковый `logs/`).
- `internal/fsutil`: атомарность, симлинки, ошибки, `EnsureSubdirectory` (создание вложенных каталогов, отказ для симлинков/файлов/некорректных компонентов).
- `internal/opencodecfg`: лимиты чтения конфига/ключа, trailing JSON, v2/legacy провайдеры, секреты.
- `internal/guest`: `probeHTTP`, валидация manifest (пути, tag, digest↔tag), copyTree, таймауты, PID-проверка.
- `scripts/check.sh` + `OCJAIL_RACE=1`.
