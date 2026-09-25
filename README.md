# AgenticSec

Production-заготовка асинхронного API для будущей мультиагентной DevSecOps-системы.
Система будет параллельно анализировать исходный код, зависимости, Dockerfile,
конфигурацию, утечки секретов и prompt injection, а затем агрегировать находки в
единый отчёт с приоритизацией рисков.

На текущем этапе реализовано ДЗ2: окружение проекта, три служебных эндпоинта,
PostgreSQL, тесты, контейнеризация, pre-commit, CI и CD в GHCR.

## Быстрый старт

Требуются Python 3.12, [uv](https://docs.astral.sh/uv/),
[Task](https://taskfile.dev/) и Docker Compose.

```bash
cp .env.example .env
task install
uv run pre-commit install
task run
```

Полный локальный стек:

```bash
cp .env.example .env
task up
```

PostgreSQL публикуется на хосте на порту 5433. Если он занят, задайте в `.env`
другой `POSTGRES_HOST_PORT` и тот же порт в `AGENTICSEC_DATABASE_DSN`.

API доступен на `http://127.0.0.1:8000`, OpenAPI — на
`http://127.0.0.1:8000/docs`.

## API

| Метод и путь | Назначение | Успешный код |
|---|---|---:|
| `GET /healthz` | Liveness процесса без внешнего I/O | 200 |
| `GET /api/v1/version` | Версия установленного пакета | 200 |
| `GET /api/v1/health` | Версия и latency PostgreSQL | 200 / 503 |

`/healthz` намеренно не имеет префикса `/api/v1`: это инфраструктурный контракт
оркестратора, а не версия бизнес-API. Падение БД не должно провоцировать перезапуск
живого процесса. `/api/v1/health`, напротив, является end-to-end/readiness-проверкой
и возвращает `503`, если PostgreSQL недоступен.

Версия объявлена один раз — в `pyproject.toml`. Эндпоинт читает метаданные
установленного пакета через `importlib.metadata`; отдельной переменной `VERSION`,
которая могла бы разойтись с образом и тегом, нет.

Пример расширенного ответа:

```json
{
  "status": "healthy",
  "components": {
    "postgresql": {
      "status": "available",
      "version": "17.6",
      "response_time_ms": 1.247,
      "message": "PostgreSQL доступен"
    }
  }
}
```

Наружу уходят только стабильные сообщения. Исключение драйвера с адресами или
другими техническими деталями остаётся в структурированном JSON-логе. Каждый
HTTP-запрос получает `X-Request-ID`, тот же идентификатор присутствует во всех его
логах.

## Проверки качества

```bash
task check
task format
uv run pre-commit run --all-files
```

`pytest` измеряет branch coverage и падает ниже 90%. Pre-commit запускает Ruff,
форматтер и проверки YAML/TOML/JSON, конфликтов, приватных ключей, размера,
переводов строк, пробелов и EOF. Полный набор тестов выполняется на `pre-push`,
чтобы обычный commit оставался быстрым.

CI выполняет те же проверки из lock-файла, сохраняет `coverage.xml` и отдельно
проверяет сборку production-образа.

## Версионирование и CD

CD запускается только для SemVer-тегов вида `vX.Y.Z`. Это отделяет обычные push и
pull request от явного релиза. Перед публикацией workflow проверяет, что тег точно
совпадает с `project.version` в `pyproject.toml`.

Для релиза `v1.4.2` в GHCR публикуются multi-platform-образы с тегами `1.4.2`,
`1.4`, `sha-<commit>` и `latest`. Полный SemVer и SHA дают неизменяемую ссылку для
деплоя, `1.4` удобен для контролируемых patch-обновлений, а `latest` — только для
ручного ознакомления. Вместе с образом публикуются SBOM и provenance.

## Production-решения

- Runtime-зависимости находятся в `project.dependencies`, dev-инструменты — в
  отдельной группе `dev`. Так зависимости веб-приложения входят в метаданные wheel,
  а не существуют только как настройка локального менеджера.
- DSN PostgreSQL не имеет значения по умолчанию и приходит только из окружения:
  без `AGENTICSEC_DATABASE_DSN` приложение не стартует.
- Пул PostgreSQL создаётся с `min_size=0`: старт приложения не делает сетевой I/O,
  а readiness честно сообщает о деградации.
- Контейнер запускается от UID 10001 без права записи в код приложения, имеет
  read-only filesystem, сброшенные Linux capabilities, лимиты ресурсов и ротацию логов.
- Dockerfile фиксирует версию uv и устанавливает только runtime-зависимости из
  `uv.lock`; слои зависимостей отделены от исходного кода для эффективного cache.
- В Compose не задан `container_name`, поэтому сервис можно масштабировать и не
  создавать глобальные конфликты имён.

Compose предназначен для локальной разработки и демонстрации ДЗ. Значения по
умолчанию в нём не являются production-секретами; на реальном окружении DSN и пароль
должны поступать из secret manager, TLS завершается на ingress/reverse proxy, а БД
обычно предоставляется управляемым сервисом.

## Структура

```text
src/agenticsec/
├── api/             # тонкие FastAPI-роуты
├── services/        # health-check и агрегация результата
├── app.py           # composition root, lifespan и точка входа uvicorn
├── config.py        # валидируемые настройки
├── db.py            # контракт и реализация пула PostgreSQL
├── dependencies.py  # FastAPI dependency injection
├── logging_config.py
├── middleware.py
└── schemas.py       # Pydantic-контракты
```
