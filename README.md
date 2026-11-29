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

## История запусков проекта

Перед первым использованием хранилища запусков и после обновления его схемы примените
миграции к основной БД, указанной в `AGENTICSEC_DATABASE_DSN`.

```bash
uv run --frozen python -m agenticsec.project_runs.migrate
```

Для интеграционных тестов хранилища нужны `initdb` и `pg_ctl` в `PATH`. Тесты
создают временный кластер PostgreSQL с отдельным Unix-сокетом и удаляют его после прогона.

```bash
PROJECT_RUNS_TEST_POSTGRES=1 uv run --frozen --extra secret-scan pytest tests/test_project_runs*.py --no-cov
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
