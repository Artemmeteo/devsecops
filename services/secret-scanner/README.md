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
   Для подбора через Optuna используйте `tune-b0`, как показано ниже.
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

### B0: подбор гиперпараметров через Optuna

Для B0 достаточно extras `b0`, `tuning`, `data`, `evaluation`; Torch и энкодеры не нужны:

```bash
uv sync --project services/secret-scanner --frozen --extra b0 --extra tuning --extra data --extra evaluation
uv run --project services/secret-scanner --frozen --extra b0 --extra tuning --extra data --extra evaluation secret-scanner \
  --tracking-uri http://127.0.0.1:5001 tune-b0 \
  --snapshot-uri <snapshot_uri> --digest <digest> \
  --output .local/experiments/B0-optuna --n-trials 20 --seed 20261016
```

Укажите новую папку `--output`. `--timeout <секунды>` ограничивает время поиска;
завершение текущего trial и финальное обучение могут выйти за этот лимит.
Первый trial проверяет исходную конфигурацию B0. Затем TPESampler подбирает
`iterations` (100–1000, шаг 50), `depth` (4–10), `learning_rate` (0.01–0.3,
логарифмическая шкала) и `class_weights` (`none`/`balanced`). Поиск идёт последовательно
с фиксированным seed; CatBoost использует CPU и два потока.

Критерий — максимальный candidate recall на validation. В каждом trial порог выбирается
по validation-сетке 0.05–0.95 с шагом 0.05 среди порогов с candidate F2 ≥ 0,65
(`--min-validation-f2`, по умолчанию 0.65). При одинаковом recall выбирается
более высокий precision, затем более высокий порог; при равенстве trial — более ранний.
Конфигурации без допустимого порога пропускаются. Обычный `train` сохраняет выбор по F2.
Перед назначением champion отдельно проверяется end-to-end F2 ≥ 0,65.
Модель обучается только на train; test не участвует в подборе и оценке.
MLflow сохраняет родительский `tune-B0-optuna`, вложенные `trial-B0-*` с параметрами,
метриками и порогами, затем отдельный вложенный training run лучшей конфигурации.
Только для лучшей конфигурации создаётся бандл, проводится полная validation-оценка
и проверка сохранения/загрузки CatBoost и MLflow pyfunc.

В папке результата находятся `bundle/`, `results.json`, `optimization.json`
и `optuna.db`. В MLflow — `optimization/search-space.json`, `trials.json`,
`results.json` и копия `optuna.db`. Бандл можно передать в обычные `benchmark`
и `register`; эти команды используют `training.run_id` из `optimization.json`.

### Эвристики и открытые правила

Встроенные regex, AST-извлечение Python, признаки и PEM-проверка определены
в `infrastructure/extraction/{candidates,features,rules}.py`. Дополнительно
custom-пайплайн загружает 29 правил из упакованного `public_rules.json`:
GitHub fine-grained PAT, GitLab PAT, Hugging Face, npm, PyPI, SendGrid и три
формата Slack, OpenAI, Anthropic, DigitalOcean, Grafana, Docker Hub, HashiCorp,
Databricks, Stripe, Shopify, Linear, Postman, age и 1Password. Источник — Betterleaks (MIT), commit
`81aff7a638638aae3a659845d089043e1d8fe9ac`; исходная ревизия, SHA256, лицензия,
regex и адаптации к Python записаны в каталоге. Сеть при извлечении не используется.

Префиксы из upstream служат быстрым фильтром применимых правил. Порог энтропии из
upstream добавляет признак `rule_public_entropy`, но не отбрасывает кандидата:
низкая энтропия сама по себе не доказывает отсутствие секрета. Для правил без
upstream-фильтра энтропии каталог использует 0.0 как информационный порог признака. `rule_public`
отмечает совпадение с открытым правилом. Итоговую оценку выдаёт CatBoost;
PEM structural bypass сохраняется. Валидаторы провайдеров, CEL-фильтры и сетевые
проверки Betterleaks не исполняются.

Training run B0 и родительский Optuna run сохраняют `rules/catalog.json`, исходники
в `rules/source/`, `public_rules.json` и MIT-лицензию. Бандл содержит копию каталога
и проверяет её SHA256 при загрузке. Правила native-сканеров по-прежнему находятся
отдельно в `scanners/`.

Версии экстрактора и правил — `2.3`, признаков — `2.2`; схема содержит
30 признаков. Старые бандлы с `2.1` несовместимы с новым runtime — обучите и
зарегистрируйте новую модель перед её назначением `champion`. Для E0/E1 также
нужно заново подготовить эмбеддинги и обучить модели. Alias автоматически не меняется.

## Что смотреть в MLflow

| Раздел | Содержимое |
| --- | --- |
| Эксперимент `AgenticSec / Secret Detection` | run'ы `data-*`, `train-*`, `evaluate-<модель>-<сплит>`, `select-validation`, `compare-test`, `promote-v<N>` с тегами `run_kind`, `variant`, `stage` |
| Подбор B0 | `tune-B0-optuna` → `trial-B0-*` и финальный training run; правила и история Optuna в артефактах |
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
Тест подбора использует небольшую синтетическую выборку, настоящий CatBoost,
Optuna и временное хранилище MLflow; запущенный tracking server не нужен.

## Данные

Датасеты, кэши и модели храните в `.local/`. Эта папка не попадает в git.
Локальный MLflow работает без авторизации: не открывайте его в сеть.

### Docker-сеть и coverage native-сканеров

`task mlflow:up` и `task scanner:up:native` создают общую сеть
`agenticsec-service-access`. При запуске Compose напрямую сначала создайте её:
`docker network create agenticsec-service-access` (один раз).
API использует `http://mlflow:5000` либо адрес native-сервиса в этой сети;
опубликованные порты остаются доступны только на loopback хоста.
Настройки подключения контейнеров задаются через `SECRET_SCANNER_DOCKER_*`,
поэтому значения для локального запуска из `.env` их не переопределяют.
`MLFLOW_HOST_PORT` учитывается и в публикации порта, и в настройке MLflow CORS.

Native-каталоги содержат версионированные условия исключения файлов из закреплённых
конфигураций сканеров. Исключённые пути, расширения, бинарное содержимое и слишком
короткие файлы получают `skipped`, а не `scanned`. Результат такого запроса имеет
неполное покрытие. Отсутствие находок в действительно проверенном файле остаётся
обычным успешным результатом.

Один экземпляр backend выполняет одно сканирование одновременно. Лимит
`MAX_HTTP_REQUESTS` ограничивает приём HTTP-тел и не задаёт число параллельных
моделей. Блокировки сохранены для синхронных вызовов и readiness-проверок.
