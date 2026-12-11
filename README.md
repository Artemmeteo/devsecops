# AgenticSec

Асинхронный API для DevSecOps-системы. Сейчас сервис отдаёт свою версию и проверяет
доступность PostgreSQL.

## Запуск

Нужны Python 3.12, [uv](https://docs.astral.sh/uv/), [Task](https://taskfile.dev/)
и Docker Compose.

Локально:

```bash
cp .env.example .env
task install
task run
```

В Docker вместе с PostgreSQL:

```bash
cp .env.example .env
task up
```

API: `http://127.0.0.1:8000`. Документация: `http://127.0.0.1:8000/docs`.

Если порт 5433 занят, задайте другой `POSTGRES_HOST_PORT` в `.env`.
`AGENTICSEC_DATABASE_DSN` соберёт адрес из переменных `POSTGRES_*` сам.

## Настройки

Настройки задаются переменными окружения с префиксом `AGENTICSEC_` или в файле `.env`.
Список настроек есть в `.env.example`.

`AGENTICSEC_DATABASE_DSN` обязателен. Без него приложение не запускается.

### Профили Project Scan

`AGENTICSEC_ENABLED_PROJECT_PROFILES` задаёт JSON-список точных пар ID и версии.
По умолчанию список пуст (`[]`). Неизвестная пара или повтор в списке вызывает
ошибку конфигурации. В development можно выбрать smoke через `.env`.

```dotenv
AGENTICSEC_ENABLED_PROJECT_PROFILES='[{"profile_id":"foundation-smoke","profile_version":1}]'
```

`foundation-smoke` доступен только в development. Здесь его также включает
`AGENTICSEC_FOUNDATION_SMOKE_ENABLED=true`. При выборе обоими способами профиль
включается один раз. В других окружениях флаг игнорируется, а явный выбор smoke
отклоняется.

При развёртывании задайте одинаковый выбор профилей для API и всех процессов
воркеров. До открытия БД API сверяет маршруты, положительную ёмкость пулов,
регистрации анализаторов и наборы правил. Воркер проверяет наличие адаптеров
для всех выбранных шагов своего пула до подключения к БД и RabbitMQ.
При пустом списке профилей воркеры foundation могут запускаться как обычно.

Для запуска анализа исходников включите `code-pilot` v1.

```dotenv
AGENTICSEC_ENABLED_PROJECT_PROFILES='[{"profile_id":"code-pilot","profile_version":1}]'
```

Для проверки профиля API использует метаданные Semgrep и закреплённый набор правил.
Code-воркер требует extra `code-scan`, Semgrep CE 1.187.0 и абсолютные пути
к CLI и существующему рабочему каталогу. Порядок установки описан в [Code Analyzer](services/code-analyzer/README.md).

Для анализа конфигураций включите `config-pilot` v1 в
`AGENTICSEC_ENABLED_PROJECT_PROFILES`. Config-воркер требует extra `config-scan`,
проверенный Linux-бинарник Trivy 0.77.0 и sandbox launcher.
Настройки описаны в [Config Analyzer](services/config-analyzer/README.md).

Для анализа зависимостей включите `supply-chain-pilot` v1 и задайте положительные
ёмкости пулов `dependencies` и `image`. Оба воркера требуют extra `supply-chain-scan`.
Пул `dependencies` проверяет lockfile через Trivy FS и переданные SBOM через Grype.
Пул `image` получает разрешённый образ через Skopeo и проверяет его через Trivy Image.
Настройки выпуска БД и изоляции описаны в [Supply Chain Analyzer](services/supply-chain-analyzer/README.md#офлайн-воркер).

Для единого запуска перед ревью включите `project-analysis` v1 в API и во всех
четырёх воркерах.

```dotenv
AGENTICSEC_ENABLED_PROJECT_PROFILES='[{"profile_id":"project-analysis","profile_version":1}]'
```

В профиле пять обязательных шагов. Для их выполнения подготовьте входы одного
снимка проекта.

| Шаг | Вход |
| --- | --- |
| Semgrep | Исходники на поддерживаемых языках. Используется закреплённый набор правил `code-pilot` v1. |
| Trivy Config | Поддерживаемые файлы конфигурации в дереве исходников, например `Dockerfile`, манифесты Kubernetes или Terraform. |
| Trivy FS | Поддерживаемые lockfiles в том же дереве, например `uv.lock` или `package-lock.json`. |
| Grype | Один или несколько переданных SBOM в формате SPDX 2.3 JSON или CycloneDX 1.5/1.6 JSON. Для каждого различного SBOM планируется отдельное исполнение. |
| Trivy Image | Ссылка на доступный OCI-образ по digest и выбранная платформа, например `linux/amd64`. В манифесте v2 платформа указывается в `origin.image_platform`. |

`project-pilot` v1 добавляет к `project-analysis` v1 поиск секретов Betterleaks
по исходникам снимка. API проверяет метаданные профиля при старте. Secret-воркер
проверяет готовность Scanner API, версии движка и правил, а в каждом ответе
с результатом требует `X-Secret-Scanner-Coverage: betterleaks-file-v1`.
Review для этого профиля работает в режиме `metadata_only` даже при excerpt grant.

### Проверочный запуск в Compose

Начните с нового Compose-проекта или закройте приём пилотов в уже работающем API.
Выберите строку для нужного пилота. Последняя колонка перечисляет сервисы,
которые нужно запустить перед API.

| Профиль v1 | Оверлей | Потребители |
| --- | --- | --- |
| `code-pilot` | `compose.project-scan-code.yml` | `project-worker-code` |
| `config-pilot` | `compose.project-scan-config.yml` | `project-worker-config` |
| `supply-chain-pilot` | `compose.project-scan-supply-chain.yml` | `project-worker-dependencies`, `project-worker-image` |
| `project-analysis` | `compose.project-scan-code.yml`, `compose.project-scan-config.yml`, `compose.project-scan-supply-chain.yml` | `project-worker-code`, `project-worker-config`, `project-worker-dependencies`, `project-worker-image` |
| `project-pilot` | оверлеи `project-analysis` и `compose.project-scan-secret.yml` | потребители `project-analysis` и `project-worker-secret` |

Пример для Code из корня checkout:

```sh
export COMPOSE_FILE=docker-compose.yml:compose.project-scan.yml:compose.project-scan-code.yml
export AGENTICSEC_ENABLED_PROJECT_PROFILES='[{"profile_id":"code-pilot","profile_version":1}]'
docker compose config --quiet
docker compose build app project-worker-code
docker compose up -d project-worker-code project-sender project-dlq
docker compose exec -T rabbitmq rabbitmqctl list_queues -p project-scan name consumers
```

Для Config замените профиль, оверлей и потребителя по таблице. Для Supply Chain
сначала подготовьте закреплённые выпуски БД, SHA-256 launcher, TLS и authfile
по [инструкции пакета](services/supply-chain-analyzer/README.md#docker-воркеры-пилота).
Задайте `AGENTICSEC_PROJECT_PIPELINE__DEPENDENCIES_CAPACITY=8` и
`AGENTICSEC_PROJECT_PIPELINE__IMAGE_CAPACITY=1`. Соберите оба образа воркеров,
добавьте оба сервиса к команде запуска и поднимите `supply-chain-registry`.

В выводе RabbitMQ у каждой выбранной очереди должно быть не менее одного
потребителя: `project.scan.code`, `project.scan.config` или обе
`project.scan.dependencies` и `project.scan.image`. После проверки запустите
API в том же окружении:

```sh
docker compose up -d --no-deps app
```

Для `project-analysis` добавьте все три оверлея после `docker-compose.yml` и
`compose.project-scan.yml` в `COMPOSE_FILE`. Подготовьте зависимости воркеров
Supply Chain, как описано выше. Для пулов `dependencies` и `image` задайте
положительные `AGENTICSEC_PROJECT_PIPELINE__DEPENDENCIES_CAPACITY` и
`AGENTICSEC_PROJECT_PIPELINE__IMAGE_CAPACITY`, например `8` и `1`. Соберите
образы API и четырёх воркеров из таблицы. Запустите воркеры вместе с
`supply-chain-registry`, `project-sender` и `project-dlq` и проверьте потребителей
всех четырёх очередей перед запуском API.

Чтобы проверить один запуск `project-analysis` v1 через четыре пула, экспортируйте
`SUPPLY_TEST_API`, `SUPPLY_TEST_CODE`, `SUPPLY_TEST_CONFIG`,
`SUPPLY_TEST_DEPENDENCIES` и `SUPPLY_TEST_IMAGE` в формате `repository@sha256:…`.
Это должны быть локальные образы соответствующих целей Dockerfile из проверяемой
рабочей копии. Тест сверяет исходники и корневой `uv.lock` в каждом контейнере.
Задайте также `SUPPLY_TEST_RELEASE`, `PROJECT_SUPPLY_CHAIN_TLS_DIR` и
`SUPPLY_TEST_LAUNCHER_SHA256` по [инструкции подготовки стенда Supply Chain](services/supply-chain-analyzer/README.md#сквозной-docker-тест-профиля-supply-chain-pilot-в-исходной-ветке-516ac86).
Из корня репозитория запустите только комбинированный тест.

```sh
PROJECT_SCAN_TEST_SUPPLY_CHAIN_DOCKER=1 \
  uv run --frozen --extra secret-scan --extra code-scan --extra config-scan --extra supply-chain-scan \
  pytest --no-cov -q tests/test_project_pipeline_supply_chain_live.py -k project_analysis
```

Чтобы проверить сохранённый Review для того же `project-analysis` v1, подготовьте
те же образы воркеров и фикстуры. Для `SUPPLY_TEST_API` используйте локальный
образ цели `project-review-runtime`, закреплённый по digest и собранный из этой
рабочей копии. Из него запускаются API, `review-topology`, `review-sender` и
`review-dlq`. Тест сверяет исходники пакета Review в контейнере API. Review-воркер
работает внутри теста с локальными fake-ролями.

```sh
PROJECT_SCAN_TEST_SUPPLY_CHAIN_DOCKER=1 PROJECT_REVIEW_TEST_DOCKER=1 \
  uv run --frozen --extra secret-scan --extra code-scan --extra config-scan \
  --extra supply-chain-scan --extra project-review \
  pytest --no-cov -q tests/test_project_pipeline_supply_chain_live.py \
  -k test_project_analysis_to_review
```

#### Технические трассы Project Review в Langfuse

Экспорт выключен по умолчанию. Для отправки трасс задайте в окружении
`review-sender`, `review-worker` и `review-dlq` следующие переменные.

| Переменная | Значение |
| --- | --- |
| `AGENTICSEC_REVIEW_TELEMETRY_ENABLED` | `true` включает экспорт в процессе |
| `AGENTICSEC_REVIEW_OTLP_ENDPOINT` | Полный HTTPS URL, например `https://cloud.langfuse.com/api/public/otel/v1/traces`. Для локального приёмника доступен HTTP на loopback |
| `LANGFUSE_PROJECT_ID` | Идентификатор проекта Langfuse |
| `LANGFUSE_SECRET_KEY` | Секретный ключ проекта, передаваемый через окружение процесса |

Экспортёр отправляет protobuf по OTLP/HTTP с Bearer-аутентификацией и
заголовками `langfuse-project-id` и `x-langfuse-ingestion-version: 4`.
При запуске вне Compose установите extra `project-review-telemetry` в дополнение
к `project-review` для sender/DLQ или `project-review-llm` для воркера.
[Интеграция OpenTelemetry с Langfuse](https://langfuse.com/integrations/native/opentelemetry).

Для локальной приёмки выполните `task project-review:telemetry-check`.
Тесты декодируют protobuf, принятый на loopback HTTP-порту, и проверяют
поведение воркера при HTTP 503 и зависшем экспортёре. Ключи моделей для
этой команды не требуются.

Один UUID Review связывает публикации, доставки и попытки в одну трассу.
Запрос модели отображается как generation с доступными счётчиками токенов,
исполнение зарегистрированного инструмента — как tool. Экспортёр проверяет поля
каждого span и отправляет их из ограниченной очереди в фоне. При ошибке настройки
процесс продолжает обработку с пустым наблюдателем. При недоступности приёмника
часть трасс может быть потеряна.

#### Проверочный запуск project-pilot v1

В отдельном Compose-проекте к четырём пулам `project-analysis` добавьте
`compose.project-scan-secret.yml`. Явно задайте профиль и ёмкости трёх
пулов, у которых по умолчанию нулевая ёмкость.

```sh
export COMPOSE_PROJECT_NAME=agenticsec-pilot-test
export COMPOSE_FILE=docker-compose.yml:compose.project-scan.yml:compose.project-scan-code.yml:compose.project-scan-config.yml:compose.project-scan-supply-chain.yml:compose.project-scan-secret.yml
export AGENTICSEC_ENABLED_PROJECT_PROFILES='[{"profile_id":"project-pilot","profile_version":1}]'
export AGENTICSEC_PROJECT_PIPELINE__SECRET_CAPACITY=8
export AGENTICSEC_PROJECT_PIPELINE__DEPENDENCIES_CAPACITY=8
export AGENTICSEC_PROJECT_PIPELINE__IMAGE_CAPACITY=1
```

Для стенда настройте отдельные временные учётные данные, Bearer grant тестового
проекта и Supply Chain фикстуры, как описано выше. Передайте отдельный HMAC-ключ
в `PROJECT_SCAN_BETTERLEAKS_HMAC_KEY`. Его получает только `project-betterleaks`.
Scanner API и Betterleaks слушают только во внутренних сетях. Secret-воркер
читает снимки из тома с доступом read-only. Параметры `AGENTICSEC_BETTERLEAKS__*`
в [.env.example](.env.example) описывают origin, клиентский тайм-аут и ожидаемые
версии. Origin допускает HTTP(S), хост и необязательный порт.

```sh
docker compose --env-file /dev/null config --quiet
docker compose --env-file /dev/null build app project-worker-code project-worker-config \
  project-worker-dependencies project-worker-image project-worker-secret \
  project-secret-scanner project-betterleaks
docker compose --env-file /dev/null up -d project-worker-code project-worker-config \
  project-worker-dependencies project-worker-image project-worker-secret project-sender project-dlq
docker compose --env-file /dev/null exec -T rabbitmq rabbitmqctl list_queues -p project-scan name consumers
docker compose --env-file /dev/null up -d --no-deps app
```

Для сквозной приёмки Scan → Review подготовьте локальные образы
`SUPPLY_TEST_API` (target `project-review-runtime`), `SUPPLY_TEST_CODE`,
`SUPPLY_TEST_CONFIG`, `SUPPLY_TEST_DEPENDENCIES`, `SUPPLY_TEST_IMAGE` и
`SUPPLY_TEST_SECRET` (target `secret-worker`). Для `SUPPLY_TEST_SCANNER`
используйте `services/secret-scanner/Dockerfile` с
`BACKEND_EXTRAS="--extra client"`, для `SUPPLY_TEST_BETTERLEAKS` —
`services/secret-scanner/scanners/Dockerfile.betterleaks` с контекстом
`services/secret-scanner`. Все восемь переменных принимают локальные ссылки
`repository@sha256:…` на образы из проверяемого checkout. Образы PostgreSQL,
RabbitMQ и OCI registry закреплены в `tests/fixtures/supply_chain_live/compose.yml`.

Также нужны `SUPPLY_TEST_RELEASE` с `bundle.json` и актуальными DB Trivy,
Trivy Java и Grype, `PROJECT_SUPPLY_CHAIN_TLS_DIR` с `ca.crt`, `server.crt`
и `server.key` для `registry.supply-chain.test`, и
`SUPPLY_TEST_LAUNCHER_SHA256` от launcher из образов воркеров. При другом
проверенном выпуске БД укажите его digest в `SUPPLY_TEST_DB_SHA256`. Архив
исходников, SBOM, OCI и временные credentials создаёт тестовый стенд из
фикстур. Review-воркер запускается в тесте с fake-ролями.

```sh
PROJECT_SCAN_TEST_SUPPLY_CHAIN_DOCKER=1 PROJECT_SCAN_TEST_SECRET_DOCKER=1 \
  uv run --frozen --extra secret-scan --extra code-scan --extra config-scan \
  --extra supply-chain-scan --extra project-review \
  pytest --no-cov -q tests/test_project_pipeline_supply_chain_live.py \
  -k test_project_pilot_to_review
```

Для совместного запуска трёх отдельных пилотов добавьте все три оверлея в
`COMPOSE_FILE` и передайте API и всем воркерам один JSON:

```dotenv
AGENTICSEC_ENABLED_PROJECT_PROFILES='[{"profile_id":"code-pilot","profile_version":1},{"profile_id":"config-pilot","profile_version":1},{"profile_id":"supply-chain-pilot","profile_version":1}]'
```

В базовом dev-стенде smoke включается через `AGENTICSEC_FOUNDATION_SMOKE_ENABLED=true`.

### Покрытие и отчёты Project Scan

Адаптер проверяет свидетельства анализа, а контракт результата проверяет
согласованность счётчиков. Пустой список находок сам по себе не подтверждает
покрытие. Значение `checked` зависит от входа.

- Для исходников Semgrep учитывает файл из `paths.scanned`, если для него
  не зафиксирован пропуск или ошибка. Отдельное подтверждение успешного разбора
  не требуется. Исключения политики лежат вне `expected`.
- Для Config учитываются проверенные файлы конфигурации. Если встроенные
  подавления невозможно наблюдать, ограничение `inline_suppressions_unobservable`
  даёт `partial` даже при 1/1. В этом случае счётчики сохраняются, а код
  ограничения служит причиной неполного результата.
- Для каждого lockfile нужна проверка именно этого файла (единица `file`).
  Для SBOM число проверенных компонентов сверяется с инвентарём (`component`).
  Образ OCI считается проверенным после анализа системных пакетов и библиотек
  выбранной платформы (`image`).

`GET /api/v1/runs/{run_id}/report` возвращает общий исход, пропуски планирования
и полные результаты v1 итоговых попыток в порядке плана.
`GET /api/v1/runs/{run_id}/report/coverage` возвращает в том же порядке пары
`execution_id` и `result_id` с файловой детализацией или `null`.
Оба маршрута проверяют доступ к проекту и возвращают 409 до готовности отчёта.

## История запусков проекта

Перед первым использованием хранилища запусков и после обновления его схемы примените
миграции к основной БД, указанной в `AGENTICSEC_DATABASE_DSN`.

```bash
uv run --frozen python -m agenticsec.project_runs.migrate
```

Для интеграционных тестов хранилища нужны `initdb` и `pg_ctl` в `PATH`. Тесты
создают временный кластер PostgreSQL с отдельным Unix-сокетом и удаляют его после прогона.
Этот набор входит в `task check`, проверку pre-push и CI.

```bash
PROJECT_RUNS_TEST_POSTGRES=1 uv run --frozen --extra secret-scan pytest tests/test_project_runs*.py --no-cov
```

## Ручное ревью отчёта Project Scan

Ручки ревью включаются явно. Для локального API задайте в `.env` блок
настроек и разрешите bearer-токену доступ к проекту через
`AGENTICSEC_SNAPSHOT_UPLOAD_GRANTS`.

```dotenv
AGENTICSEC_PROJECT_REVIEW='{"workflow_version":1,"max_pending_reviews":32}'
```

До старта API примените миграции к `AGENTICSEC_DATABASE_DSN`.

```bash
uv run --frozen --extra project-review python -m agenticsec.project_runs.migrate
uv run --frozen --extra project-review uvicorn --factory agenticsec.app:get_app
```

`POST /api/v1/runs/{run_id}/reviews` принимает пустое тело и один
`Idempotency-Key` длиной 1–128 печатных ASCII-символов без пробела.
Ответ `202` содержит ID ревью, текущий статус и заголовок `Location`
с адресом `GET /api/v1/reviews/{review_id}`. Повтор с тем же ключом и запуском
возвращает тот же ID с сохранённым режимом ревью даже после изменения разрешений.
Приём создаёт `pending_dispatch`, подтверждение публикации
переводит ревью в `queued`, захват воркером — в `running`. Воркер может получить
доставку до подтверждения и перейти сразу из `pending_dispatch` в `running`.
GET возвращает итоговый `ReviewResult` при `finished` или код ошибки при `failed`.
`max_pending_reviews` ограничивает число
незавершённых ревью во всех проектах.

При создании ревью API записывает в outbox срок доставки (`dispatch_timeout_seconds`,
по умолчанию 60 секунд). Для отправителя предусмотрена аренда `outbox_lease_seconds`
(20 секунд). Для выполнения ревью заданы `execution_lease_seconds` (30 секунд),
`renew_interval_seconds` (5 секунд), `execution_timeout_seconds` (120 секунд)
и `max_attempts` (3). Интервал продления должен быть короче аренды выполнения.

Для запуска API, миграций, топологии, sender и обработчика DLQ в общем
стенде Project Scan включите `AGENTICSEC_PROJECT_REVIEW` и выполните

```bash
docker compose -f docker-compose.yml -f compose.project-scan.yml -f compose.project-review.yml up --build -d
```

Локально задайте `AGENTICSEC_PROJECT_RABBITMQ_URL` с тем же vhost, что у Scan.
Для установки политики также нужен `AGENTICSEC_PROJECT_RABBITMQ_MANAGEMENT_URL`.
После миграции выполните `topology`, затем запустите `sender` и `dlq` в отдельных
процессах. Аренда отправителя должна превышать сумму тайм-аутов подтверждения
брокера и команды PostgreSQL.

```bash
uv run --frozen --extra project-review python -m agenticsec.bootstrap.project_review topology
uv run --frozen --extra project-review python -m agenticsec.bootstrap.project_review sender
uv run --frozen --extra project-review python -m agenticsec.bootstrap.project_review dlq
```

Ревью сохраняет исходы сканеров, включая `partial`. Пока воркер отсутствует,
доставка по истечении TTL попадает в DLQ.
Доставка допускает повторы. При временном сбое воркер атомарно создаёт
новое поколение в `pending_dispatch`. Для каждого `review_id` сохраняется
один терминальный итог, а вызов роли при сбое может повториться.

### Воркер с моделями OpenRouter

Задайте JSON `AGENTICSEC_PROJECT_REVIEW_WORKER`. Для смены модели
верификатора измените `models.evidence.model_id`, для автора рекомендаций —
`models.recommendations.model_id`. В каждом блоке задайте `allowed_endpoints`
для выбранной модели. Ниже пример со значениями, которые нужно заменить.

```dotenv
AGENTICSEC_PROJECT_REVIEW_WORKER='{"allowed_projects":["demo"],"max_groups":4,"models":{"evidence":{"provider":"openrouter","model_id":"vendor/evidence-model","prompt_version":1,"allowed_endpoints":["evidence-endpoint"]},"recommendations":{"provider":"openrouter","model_id":"vendor/recommendation-model","prompt_version":1,"allowed_endpoints":["recommendation-endpoint"]}}}'
```

Проектный grant разрешает клиенту создать и прочитать ревью через API.
`allowed_projects` отдельно разрешает воркеру передавать метаданные проекта
настроенным моделям и маршрутам обеих ролей. По умолчанию список пуст.
Воркер берёт проект из сохранённой заявки и при отказе сохраняет
`review_metadata_denied`. `max_groups` допускает от 0 до 16, по умолчанию 4.

#### Разрешение на фрагменты исходников

По умолчанию `excerpt_grants` пуст, и API сохраняет новые ревью в режиме
`metadata_only`. Для проекта с разрешением API сохраняет `approved_excerpts`
после проверки доступа к проекту и готовности отчёта. Укажите по одной записи
на проект с конкретной моделью верификатора вида `vendor/model` и списком
разрешённых фильтров OpenRouter. Пример с условными значениями, согласованный
с настройками воркера выше.

```dotenv
AGENTICSEC_PROJECT_REVIEW__EXCERPT_GRANTS='[{"project_id":"demo","provider":"openrouter","model_id":"vendor/evidence-model","allowed_endpoints":["evidence-endpoint"]}]'
```

Для запроса фрагментов каждый фактический фильтр `only` должен совпадать с
разрешённым фильтром или быть его потомком по сегментам через `/`. Разрешение
`host/fp8` покрывает `host/fp8/us`, а запрос с `only: ["host"]` требует
разрешения на весь `host`. Используйте самый узкий фильтр, который соответствует
согласованному набору маршрутов. [Правила маршрутизации OpenRouter](https://openrouter.ai/docs/guides/routing/provider-selection#targeting-specific-provider-endpoints)

Для ключа и группы моделей этого маршрута задайте в настройках приватности
или guardrail OpenRouter **ZDR only**. Отключите **Allow Safety Retention**.
Воркер передаёт `zdr: true`, `data_collection: "deny"`, `require_parameters: true`,
согласованный `only` и `allow_fallbacks: false` в запросах верификатора с
фрагментами. Выбор ZDR only применяется на стороне OpenRouter.
[Настройки ZDR в OpenRouter](https://openrouter.ai/docs/guides/features/zdr#allowing-or-excluding-safety-retention)

Воркер читает конфигурацию при старте. Для отзыва разрешения обновите настройки
API и перезапустите воркеры с новой конфигурацией. В Compose после изменения
переменных окружения пересоздайте контейнеры, чтобы они получили новые значения.
При захвате сохранённого `approved_excerpts` воркер сверяет действующее
разрешение с настроенной моделью и маршрутом. Отзыв или несовпадение приводит к
`review_excerpts_denied` до чтения снимка и вызова роли. Сохранённые ревью
`metadata_only` продолжают выполняться в этом режиме.

Compose монтирует `snapshot-data` в `review-worker` только для чтения.
Для локального воркера задайте `AGENTICSEC_SNAPSHOT_ROOT` на то же хранилище
снимков, которое использует Project Scan.

#### Запуск

Передайте `OPENROUTER_API_KEY` через окружение воркера. Для Compose включите
профиль `review-llm`. API, sender и DLQ используют образ без Pydantic AI.

```bash
docker compose -f docker-compose.yml -f compose.project-scan.yml -f compose.project-review.yml --profile review-llm up --build -d
```

Для локального процесса после настройки БД, RabbitMQ и топологии выполните

```bash
uv run --frozen --extra project-review-llm python -m agenticsec.bootstrap.project_review worker
```

Учебный шлюз доступен в отдельном smoke-тесте со встроенным синтетическим
отчётом. Задайте `EDUCATION_GATEWAY_API_KEY` в окружении и включите обычный
режим или отдельный opt-in для medium. Стандартный воркер принимает OpenRouter
для обеих ролей. [Настройки и лимиты моделей](services/project-review/README.md#клиенты-моделей)

```bash
PROJECT_REVIEW_TEST_EDUCATION_GATEWAY=1 uv run --project services/project-review --locked --extra llm pytest -q services/project-review/tests/test_education_gateway_live.py
PROJECT_REVIEW_TEST_EDUCATION_MEDIUM=1 uv run --project services/project-review --locked --extra llm pytest -q services/project-review/tests/test_education_gateway_live.py
```

Для отдельной проверки OpenRouter на синтетическом отчёте задайте
`OPENROUTER_API_KEY` и включите smoke-тест командой ниже. Тест использует
`deepseek/deepseek-v4.1-flash` в режиме метаданных. Переменная
`PROJECT_REVIEW_TEST_OPENROUTER_ENDPOINT` задаёт разрешённый маршрут
(по умолчанию `deepinfra`).

```bash
PROJECT_REVIEW_TEST_OPENROUTER=1 uv run --env-file .env --project services/project-review --locked --extra llm pytest -q services/project-review/tests/test_education_gateway_live.py -k real_openrouter
```

Сквозной тест создаёт отдельный Compose-проект и запускает воркер с тестовыми ролями.

```bash
PROJECT_REVIEW_TEST_DOCKER=1 uv run --frozen --extra secret-scan --extra code-scan --extra config-scan --extra supply-chain-scan --extra project-review-llm --extra project-review-telemetry pytest --no-cov tests/test_project_review_pipeline_live.py
```

## API

| Запрос | Ответ |
| --- | --- |
| `GET /healthz` | Процесс работает: `200` |
| `GET /api/v1/version` | Версия приложения: `200` |
| `GET /api/v1/health` | Состояние PostgreSQL: `200` или `503` |

Каждый ответ содержит заголовок `X-Request-ID`. Этот же идентификатор есть в логах
запроса.

## Проверки

Установите git-хуки:

```bash
uv run pre-commit install
```

Запустите линтер и тесты:

```bash
task check
```

Покрытие тестами должно быть не ниже 90%.

## Релиз

1. Слейте изменения в `main`.
2. Поднимите версию: `uv version --bump patch`. Для новых возможностей используйте
   `minor`, для несовместимых изменений — `major`.
3. Закоммитьте изменение и отправьте его в `main`.
4. Создайте тег с новой версией и отправьте его:

   ```bash
   git tag v0.1.1
   git push origin v0.1.1
   ```

CD дождётся успешного CI для этого коммита и опубликует образ в GHCR. Ставьте тег
на последний коммит в `main`: для него есть прогон CI.
