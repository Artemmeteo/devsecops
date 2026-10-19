# Secret Scanner

Сервис ищет секреты в исходном коде: ключи, пароли и токены.

## Варианты запуска

Бэкенд выбирается при запуске. `compose.yml` содержит только общие настройки,
поэтому запускайте один из вариантов:

| Вариант | Команда | Бэкенд | Зависимости образа |
| --- | --- | --- | --- |
| custom | `task scanner:up:custom` | своя модель из MLflow по alias `champion` | `registry`, `b0` |
| native | `task scanner:up:native` | CredSweeper, или Betterleaks с `SCANNER=betterleaks` | `client` |

- Для custom нужны MLflow, модель с alias `champion` и
  `SECRET_SCANNER_FINGERPRINT_KEY` длиной от 32 случайных байт.
- Для native MLflow не нужен. Контейнерам сканеров нужен
  `SECRET_SCANNER_FINGERPRINT_KEY`.
- `task scanner:down` останавливает API и сканеры.

## API

| Запрос | Назначение |
| --- | --- |
| `POST /process` | Проверить файлы на секреты |
| `GET /model-info` | Показать загруженную модель: имя, версию и `run_id` |
| `GET /healthz` | Процесс работает |
| `GET /readyz` | Бэкенд загружен и готов: `200` или `503` |

## Модель и MLflow

Команды выполняйте из корня репозитория. Команду `secret-scanner` запускайте
так: `uv run --project services/secret-scanner secret-scanner <команда>`.
Пайплайн работает на Linux и macOS. На Windows запускайте его в Linux-контейнере.

Модели: B0 — CatBoost на признаках кандидата; E0 и E1 — B0 плюс контекст кода
через CodeBERT или CodeT5+. Скрипты лежат в `services/secret-scanner/scripts/`.

1. Создайте ключи MLflow: `python infra/mlflow/init_env.py`.
2. Запустите MLflow: `task mlflow:up`. Интерфейс: `http://127.0.0.1:5001`.
3. Установите окружение сервиса:
   `uv sync --project services/secret-scanner --frozen --extra http --extra registry --extra b0 --extra data --extra evaluation --extra training --extra hybrid`.
4. Скачайте CredData ревизии `218aa1708441b2edbd006b98f143c267a16850f0` в `.local/creddata`
   и загрузите репозитории: `fetch_creddata.py .local/creddata`.
5. Подготовьте снимок датасета:
   `secret-scanner prepare --creddata .local/creddata --output .local/experiments`.
   Команда выводит `snapshot_uri` и `digest` и назначает версию датасета `vN`.
6. Сохраните EDA: `secret-scanner eda --snapshot-uri <uri> --digest <digest> --output .local/experiments/eda`.
7. Обучите B0: `secret-scanner train --snapshot-uri <uri> --digest <digest> --output .local/experiments/B0`.
   Гиперпараметры: `--depth`, `--iterations`, `--learning-rate`, `--class-weights`.
8. Подготовьте гибриды: `acquire_encoders.py --output .local/experiments/encoders`, затем
   `prepare_embeddings.py --root .local/experiments`. Эмбеддинги сохраняются в MLflow.
9. Обучите гибриды: `secret-scanner train-hybrid --variant E0`, затем `--variant E1`.
10. Оцените модели на validation: `secret-scanner benchmark --bundle .local/experiments/<B0|E0|E1>/bundle`.
11. Зафиксируйте выбор: `secret-scanner freeze`. После этого оцените модели на test:
    `secret-scanner benchmark --bundle <бандл> --split test`, затем `secret-scanner comparison`.
12. Зарегистрируйте модели:
    `secret-scanner register --bundle <бандл> --validation-run <run_id оценки на validation>`.
13. Назначьте alias `champion`: `secret-scanner promote --version <версия>`.
14. Запустите сервис: `task scanner:up:custom`. Перед запуском задайте
    `SECRET_SCANNER_FINGERPRINT_KEY`. Для гибридного `champion` соберите образ с
    `SECRET_SCANNER_BUILD_EXTRAS="--extra registry --extra b0 --extra hybrid"`.

Сервис загружает модель с alias `champion` один раз при старте. Чтобы
переключить версию, назначьте `champion` другой версии и перезапустите сервис.
`verify_runtime.py` показывает это: после смены alias сервис отвечает прежней
версией до перезапуска.

## Что смотреть в MLflow

| Раздел | Содержимое |
| --- | --- |
| Эксперимент `AgenticSec / Secret Detection` | run'ы `data-*`, `train-*`, `evaluate-<модель>-<сплит>`, `select-validation`, `compare-test`, `promote-v<N>` с тегами `run_kind`, `variant`, `stage` |
| Датасеты run'а | `creddata-vN-<split>`: digest снапшота и ссылка на снапшот в хранилище артефактов |
| Models эксперимента | модели `secret-detector-<вариант>` с метриками по датасетам |
| Model Registry | версии `agenticsec-secret-detector` и alias `champion` |

Теги версии описывают, из чего получена модель:
`code_commit` — код, `dataset_version` и `snapshot_sha256` — данные,
`training_run_id` — параметры, `dependency_lock_sha256` — окружение,
`embeddings_uri` — эмбеддинги гибрида.

Native-сканеры проверяет `scanner_smoke.py --containers`.

## Проверки

`task scanner:check` запускает ruff, ty и тесты сервиса.

## Данные

Датасеты, кэши и модели храните в `.local/`. Эта папка не попадает в git.
Локальный MLflow работает без авторизации: не открывайте его в сеть.
