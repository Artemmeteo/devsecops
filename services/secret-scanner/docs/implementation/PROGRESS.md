# Прогресс

Обновлено 2026-10-16, Europe/Moscow.

| Этап | Статус |
|---|---|
| 1 — основа, контракты, MLflow infra | Реализован и проверен локально |
| 2 — данные/EDA/extractor/B0 | Не начат |
| 3 — гибриды/benchmark/Registry workflow | Не начат |
| 4 — production HTTP и интеграция | Не начат |

## Фактические проверки

- Ruff check + format всего репозитория: passed.
- Main backend: 26 passed, branch coverage 99.17% (порог 90%).
- Scanner: 38 passed, 1 opt-in live test skipped в обычном запуске.
- Финальный общий запуск с включённой live-интеграцией: 39 passed.
- Live Registry test: 1 passed отдельно на `http://127.0.0.1:5001`.
- Mypy strict scanner src: passed, 15 source files.
- Архитектурные AST/import tests, безопасные DTO/ошибки, path/byte limits,
  probability/coverage invariants, HMAC, Unicode spans, hybrid/B0 manifest,
  checksum corruption/symlink/pinning tests: passed.
- MLflow/PostgreSQL/RustFS Docker deployment на ARM64: запущен, healthy.
- Host smoke run `9b854e2f187746afb571c49dcdb03ad6`: param `stage=01`, metric
  `smoke=1.0`, текстовый `safe.txt` загружен/скачан через artifact proxy.
- Container smoke run `4b74a3bb3ba2427b8900cfcdc014e98b`: тот же round trip без S3 credentials.
- `up --force-recreate --wait` без удаления volumes: passed. Оба исходных run и
  артефакты затем прочитаны и с хоста, и из контейнера: 4 успешных повторных проверки.
- Отдельный scanner image собран и запущен: healthz 200, readyz 503, process 404;
  torch/mlflow/transformers/catboost/credsweeper отсутствуют в runtime image.
- В проверенном startup log MLflow отсутствуют сгенерированные credential values.
- Наблюдавшаяся память после старта: MLflow ~439 MiB, PostgreSQL ~26 MiB,
  RustFS ~78 MiB. Это единичное наблюдение, не нагрузочный benchmark.

## Ограничения

Нет данных, EDA, extractor/scanners, обучения, trained bundles, pipeline loader,
production inference, HTTP scan client или агента. Registry integration test использует
только явно помеченные inert text fixtures, не обученную модель. Конкретные dependencies
training extras и CUDA/MPS execution не проверены: torch не устанавливался. В реальном
лёгком окружении auto выбирает CPU; доступность accelerator ветвей проверена fakes.

Нет load/security benchmark, проверки x86 deployment, HA/backup restore, публичного
TLS/auth или RustFS bucket-scoped IAM. MLflow local UI single-user. Docker volumes
переживают контейнеры, но это не backup. Внешний CI workflow добавлен, удалённый CI
не запускался. Starlette выдаёт deprecation warning о httpx в TestClient; тесты проходят.

При первом запуске выявлены и устранены конфликт двух сборок одного image и выбор
старого Conda Python 3.12.2; зафиксирован Python 3.12.13. В обоих случаях итоговые
проверки выполнены повторно успешно. Root pyproject/lock и исходные volumes не менялись.
