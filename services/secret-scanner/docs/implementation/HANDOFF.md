# Передача контекста — вход в этап 2

**Выполнен только этап 1.** Данные, обучение и scanners не запускались. Следующая
работа разрешается отдельным запросом пользователя. Подробные команды: [stage-01.md](stage-01.md).

Корень: `/Users/artemmeteorolog/PycharmProjects/AgenticSec`.
Новый пакет: `services/secret-scanner`, отдельный `pyproject.toml` + `uv.lock`.
Root backend/lock не изменены. Новые quality tasks и CI job добавлены.

## Что читать и где продолжать

- `services/secret-scanner/src/secret_scanner/domain/models.py` — сущности/таксономия/coverage.
- `services/secret-scanner/src/secret_scanner/domain/coordinates.py` — координаты исходного текста.
- `services/secret-scanner/src/secret_scanner/domain/bundle.py` — schema 1.0 полного bundle.
- `services/secret-scanner/src/secret_scanner/application/ports/scanning.py` и `registry.py` — ports.
- `services/secret-scanner/src/secret_scanner/application/use_cases/scan.py` — общий application layer,
  LocalSecretScanClient, сериализация блокирующего backend вне event loop.
- `services/secret-scanner/src/secret_scanner/application/policies/redaction.py` — HMAC policy.
- `services/secret-scanner/src/secret_scanner/bootstrap/settings.py` и `.env.example` пакета — settings/devices.
- `services/secret-scanner/src/secret_scanner/presentation/http/dto.py`, `contract.py` и
  `docs/implementation/process.openapi.json` — будущий HTTP контракт; маршрута пока нет.
- `services/secret-scanner/src/secret_scanner/infrastructure/registry/mlflow.py` — работающие
  resolve/download adapters с pinning и checksum validation; executable loader отсутствует.
- `infra/mlflow/compose.yml`, `Dockerfile`, `uv.lock`, `server.py`, `init_bucket.py`,
  `init_env.py`, `smoke.py`, `.env.example` — отдельный infrastructure stack.

## Инфраструктура без credentials

| Компонент | Версия | Хост | Docker network |
|---|---|---|---|
| MLflow | 3.14.0 | http://127.0.0.1:5001 | http://mlflow:5000 |
| PostgreSQL | 17.6-alpine | Не опубликован | postgres:5432, DB/user mlflow |
| RustFS S3 | 1.0.0 | http://127.0.0.1:9002 | http://rustfs:9000 |
| RustFS Console | 1.0.0 | http://127.0.0.1:9003 | http://rustfs:9001 |

Python 3.12.13, uv 0.11.23. Bucket `mlflow-artifacts`. Клиенты получают artifact URI
`mlflow-artifacts:/...`, не filesystem пути контейнера и не прямой S3 URL.
Compose project `agenticsec-mlflow`; volumes `agenticsec-mlflow_postgres-data` и
`agenticsec-mlflow_rustfs-data`. Стек оставлен запущенным. Временный scanner smoke
container остановлен; образ `agenticsec-secret-scanner:stage01` остаётся.
Локальный `.env` с отдельными случайными credentials уже создан, игнорируется Git,
не перезаписывать и не публиковать. Секреты в документах отсутствуют.

## Проверено и не проверено

Основной backend: 26 tests, 99.17% coverage. Scanner: 38 tests + отдельный live Registry
round trip, lint и strict mypy. Реальный ARM64 Docker, host/container artifact proxy,
пересоздание контейнеров без удаления volumes и повторное чтение обоих runs прошли.
Liveness scanner 200, readiness 503; `/process` отсутствует.

Не проверены training extras, реальные GPU/MPS computations, datasets, detector quality,
конкретный pipeline loader, production HTTP, публичный deployment, remote CI.
Ограничения MLflow single-user/RustFS IAM и cancellation описаны в DECISIONS/CONTRACTS.

## Перед этапом 2

1. Проверить `docker compose ... ps` и доступ к MLflow UI; если стек остановлен — поднять
   через `task mlflow:up`. Не удалять volumes и не менять credentials без миграции.
2. Выполнить `task scanner:install` и `task scanner:check`; Python должен быть 3.12.13.
3. Согласовать источники/лицензии данных и безопасное хранение raw samples. Не отправлять
   секреты/контексты в логи, tags или открытые MLflow artifacts.
4. На данных проверить достижимость multiclass; binary non_secret/other_secret допустим
   до надёжной разметки. needs_review не отрицательный класс.
5. Реализовать extractor и B0 через существующие ports, сохраняя Unicode spans,
   coverage/error semantics и redaction. Выбрать минимальные training dependencies
   осознанно: extras пока не устанавливались на машине 8 ГБ.
