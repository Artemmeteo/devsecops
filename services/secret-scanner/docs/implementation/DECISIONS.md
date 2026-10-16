# Решения

Дата: 2026-10-16 (Europe/Moscow).

1. **Отдельный uv.lock сервиса**, без uv workspace: основной backend уже имеет свой
   небольшой runtime и CI. Отдельный lock исключает влияние torch/transformers/
   CatBoost/внешних scanners на его разрешение зависимостей. Исходный root lock не изменён.
   Runtime — Pydantic/settings; extras http, registry, training, credsweeper; dev —
   pytest/httpx/Ruff/mypy. Betterleaks — будущий внешний executable, Python dependency
   не выдумывается. Training/scanner extras разрешены в lock, но не устанавливались.
2. Infra имеет собственный lock (`infra/mlflow/uv.lock`): полный MLflow server,
   boto3 и PostgreSQL driver нужны образу, но не scanner runtime. Клиентский registry
   extra использует mlflow-skinny 3.14.0. Python 3.12.13 закреплён в обоих подпроектах.
3. Settings читаются только из явно переданных переменных окружения: автоматического
   чтения root `.env` нет, чтобы не смешивать конфигурацию сервисов. Scanner `.env.example`
   служит шаблоном для export/environment deployment.
4. Domain frozen Pydantic v2; коллекции tuple, без mutable defaults. DTO отделены;
   повторная domain validation защищает семантику wire response. Safety error boundary
   экспортирует фиксированные коды, поскольку даже loc/ctx могут раскрывать input.
5. Backend selection в settings; реализации и composition inference появятся позже.
   Local client уже вызывает application boundary через worker thread. Нет fake scan,
   fake успешной модели или автозагрузки encoder. Readiness остаётся 503.
6. Отдельный Compose project `agenticsec-mlflow`, volumes `postgres-data` и `rustfs-data`.
   Исходные Compose и volumes AgenticSec не меняются. PostgreSQL не публикуется на хосте;
   MLflow 5001, RustFS 9002/9003 привязаны к 127.0.0.1. Scanner проверен на 8001.
7. MLflow artifact proxy с единственным destination `s3://mlflow-artifacts`;
   experiments получают `mlflow-artifacts:/...`. Нет дополнительного filesystem root.
   Bootstrap bucket выполняется повторяемым S3 head/create. Только сервер/bootstrap
   имеют S3 credentials, клиентам они не нужны. Хост и Docker используют разные URL.
8. Случайные локальные credentials: PostgreSQL и RustFS имеют разные значения, отдельно
   от AgenticSec. `init_env.py` создаёт `.env` в режиме 0600 и отказывается перезаписывать.
   DSN собирается в окружении процесса, не попадает в argv и не печатается нашим кодом.
   Локальная RustFS identity используется сервером MLflow и bootstrap; bucket-scoped
   IAM и отдельная admin identity не реализованы. Это локальный single-user стенд,
   не готовый публичный deployment. MLflow UI без auth доступен только через localhost.
9. На машине 8 ГБ ограничены MLflow worker=1 и память контейнеров; RustFS SNSD, без
   erasure redundancy/HA. Отдельные monitoring services и Airflow не добавляются.
10. Версии: MLflow 3.14.0; PostgreSQL 17.6-alpine; RustFS 1.0.0; Python 3.12.13-slim-bookworm;
   uv 0.11.23. PostgreSQL, RustFS и Python дополнительно закреплены multiarch index digest.
   Не заявляется, что это самые новые версии: это выбранный и проверенный локально набор.

## Проверенные первичные источники

- [MLflow 3.14.0 release](https://github.com/mlflow/mlflow/releases/tag/v3.14.0).
  Версия дополнительно проверена установкой locked wheel и реальным запуском.
- [MLflow tracking architecture](https://mlflow.org/docs/latest/self-hosting/architecture/tracking-server/)
  и [CLI](https://mlflow.org/docs/latest/api_reference/cli.html): artifact proxy и
  `--serve-artifacts`/`--artifacts-destination`, PostgreSQL backend, host allowlist.
  Versioned HTML docs 3.14.0 недоступны через инструмент чтения; выбранный CLI проверен
  работающим образом 3.14.0, adapters — реальным Registry round trip.
- [MLflow client API](https://mlflow.org/docs/latest/api_reference/python_api/mlflow.client.html):
  get_model_version/by_alias и download_artifacts.
- [RustFS 1.0.0 Dockerfile](https://github.com/rustfs/rustfs/blob/1.0.0/Dockerfile)
  и [Compose того же тега](https://github.com/rustfs/rustfs/blob/1.0.0/docker-compose-simple.yml):
  runtime UID 10001, curl, volumes, listeners, `/health`.
- [RustFS container setup](https://docs.rustfs.com/en/installation/container)
  и [health endpoints](https://docs.rustfs.com/en/operations/status-check).
- [PostgreSQL official image](https://hub.docker.com/_/postgres): arm64v8 и persistent data path.

Docker buildx manifests фактически подтвердили linux/arm64 для выбранных RustFS,
PostgreSQL и Python. Собранные MLflow и scanner образы исполнялись на ARM64 без эмуляции.
RustFS endpoint `/health` реально отвечал, S3 head/create/put/get были проверены.
