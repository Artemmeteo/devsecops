# Этап 1 — результат и воспроизводимые команды

Все команды запускаются из `/Users/artemmeteorolog/PycharmProjects/AgenticSec`,
если не указано иное. Текущее состояние и ограничения: [PROGRESS.md](PROGRESS.md).

## Quality

```bash
uv sync --frozen
uv run --frozen ruff check .
uv run --frozen ruff format --check .
uv run --frozen pytest -q
uv sync --project services/secret-scanner --frozen --extra http --extra registry
cd services/secret-scanner
uv run --frozen --extra http --extra registry mypy
uv run --frozen --extra http --extra registry pytest -q
cd ../..
```

Эквивалент scanner quality: `task scanner:install`, затем `task scanner:check`.
Основной `task check` сохраняет прежнее поведение; новый пакет проверяется отдельно.
CI запускает оба набора и собирает scanner image. Git/pre-commit backend hooks сохранены.

Обновление схем при изменении контрактов:

```bash
uv run --project services/secret-scanner --no-sync python -m secret_scanner.presentation.http.contract > services/secret-scanner/docs/implementation/process.openapi.json
```

Manifest JSON Schema генерируется `BundleManifest.model_json_schema()`; тест snapshot
HTTP контракта защищает от рассогласования сохранённой схемы и DTO.

## Первое создание инфраструктуры

```bash
# Только если infra/mlflow/.env ещё нет. Не перезаписывает файл.
python infra/mlflow/init_env.py
docker compose --env-file infra/mlflow/.env -f infra/mlflow/compose.yml config --quiet
docker compose --env-file infra/mlflow/.env -f infra/mlflow/compose.yml up --build --detach --wait
docker compose --env-file infra/mlflow/.env -f infra/mlflow/compose.yml ps
```

Фиксированные images/digests находятся в Compose/Dockerfile, Python deps — в infra lock.
Сборку общего image выполняет только сервис mlflow; bucket-init и smoke-client используют
его. PostgreSQL хранит metadata, отдельный RustFS volume — artifact objects. Init
проверяет bucket и создаёт только при его отсутствии. Не устанавливайте локальный
filesystem artifact root и не передавайте S3 credentials клиентам.

## Smoke с хоста и из Docker

```bash
uv run --project services/secret-scanner --no-sync python infra/mlflow/smoke.py --state-file infra/mlflow/.smoke-state.json
docker compose --env-file infra/mlflow/.env -f infra/mlflow/compose.yml run --rm smoke-client
```

Каждая команда выводит безопасный run_id. Создаются run, param `stage=01`, metric
`smoke=1`, `safe.txt`, затем скачивается и сравнивается содержимое. Скрипт требует
artifact_uri с `mlflow-artifacts:/`; plain filesystem/S3 paths не засчитываются.
Container client не имеет AWS/RustFS credentials или host filesystem mount.

Проверка Registry, только inert text fixture:

```bash
SECRET_SCANNER_TEST_MLFLOW_URI=http://127.0.0.1:5001 uv run --project services/secret-scanner --frozen --extra http --extra registry pytest -q -c services/secret-scanner/pyproject.toml services/secret-scanner/tests/test_registry_live.py
```

Test регистрирует явно помеченный fixture, разрешает alias и concrete version,
скачивает manifest/components через proxy и проверяет их. Fixtures остаются в
Registry для воспроизводимой инспекции; это не trained bundles и не готовые модели.

## Проверка сохранности

Сохраните оба run_id, затем:

```bash
docker compose --env-file infra/mlflow/.env -f infra/mlflow/compose.yml up --detach --force-recreate --wait
uv run --project services/secret-scanner --no-sync python infra/mlflow/smoke.py --run-id <run_id>
docker compose --env-file infra/mlflow/.env -f infra/mlflow/compose.yml run --rm --no-deps smoke-client python smoke.py --tracking-uri http://mlflow:5000 --run-id <run_id>
```

Повторите чтение для обоих ID. Выполнено реально 2026-10-16 для
`9b854e2f187746afb571c49dcdb03ad6` и `4b74a3bb3ba2427b8900cfcdc014e98b`;
оба доступны после пересоздания с обоих клиентов.

Остановка с сохранением данных:

```bash
docker compose --env-file infra/mlflow/.env -f infra/mlflow/compose.yml down
```

Не используйте `down -v`. Persisted data — не backup; для recovery необходим отдельный
backup PostgreSQL и RustFS плюс сохранение credentials.

## Scanner container

```bash
docker build -t agenticsec-secret-scanner:stage01 services/secret-scanner
docker run --rm -p 127.0.0.1:8001:8001 agenticsec-secret-scanner:stage01
```

`GET /healthz` → 200 alive; `/readyz` → 503 inference_not_implemented;
`POST /process` → 404. Только runtime + HTTP extra, ML frameworks отсутствуют.
Временный контейнер фактически проверен и остановлен. Дальше этап 1 не продолжается:
датасеты, scanners, обучение и production API — отдельные последующие запросы.
