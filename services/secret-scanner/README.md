# Secret Scanner

Сервис ищет секреты в исходном коде: ключи, пароли и токены.

## Варианты запуска

Бэкенд выбирается при запуске. `compose.yml` содержит только общие настройки,
поэтому запускайте один из вариантов:

| Вариант | Команда | Бэкенд | Зависимости образа |
| --- | --- | --- | --- |
| custom | `task scanner:up:custom` | своя модель из MLflow по alias `champion` | `registry`, `b0` |
| native | `task scanner:up:native` | Betterleaks | `client` |

- Для custom нужны MLflow, модель с alias `champion` и
  `SECRET_SCANNER_FINGERPRINT_KEY` длиной от 32 случайных байт.
- Для native MLflow не нужен. Контейнеру сканера нужен
  `SECRET_SCANNER_FINGERPRINT_KEY`.
- `task scanner:down` останавливает API и сканер.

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

Модель B0 — CatBoost на признаках кандидата. Скрипты лежат в `services/secret-scanner/scripts/`.

1. Создайте ключи MLflow: `python infra/mlflow/init_env.py`.
2. Запустите MLflow: `task mlflow:up`. Интерфейс: `http://127.0.0.1:5001`.
3. Установите окружение сервиса:
   `uv sync --project services/secret-scanner --frozen --extra http --extra registry --extra b0 --extra data --extra evaluation`.
4. Скачайте CredData ревизии `218aa1708441b2edbd006b98f143c267a16850f0` в `.local/creddata`
   и загрузите репозитории: `fetch_creddata.py .local/creddata`.
5. Подготовьте снимок датасета:
   `secret-scanner prepare --creddata .local/creddata --output .local/experiments`.
   Команда выводит `snapshot_uri` и `digest` и назначает версию датасета `vN`.
6. Сохраните EDA: `secret-scanner eda --snapshot-uri <uri> --digest <digest> --output .local/experiments/eda`.
7. Обучите B0: `secret-scanner train --snapshot-uri <uri> --digest <digest> --output .local/experiments/B0`.
   Гиперпараметры: `--depth`, `--iterations`, `--learning-rate`, `--class-weights`.
   Для подбора через Optuna используйте `tune-b0`, как показано ниже.
8. Оцените модель на validation: `secret-scanner benchmark --bundle .local/experiments/B0/bundle`.
9. Зафиксируйте конфигурацию: `secret-scanner freeze`. После этого оцените модель на test:
   `secret-scanner benchmark --bundle .local/experiments/B0/bundle --split test`, затем `secret-scanner comparison`.
10. Зарегистрируйте модель:
    `secret-scanner register --bundle <бандл> --validation-run <run_id оценки на validation>`.
11. Назначьте alias `champion`: `secret-scanner promote --version <версия>`.
12. Запустите сервис: `task scanner:up:custom`. Перед запуском задайте
    `SECRET_SCANNER_FINGERPRINT_KEY`.

Сервис загружает модель с alias `champion` один раз при старте. Чтобы
переключить версию, назначьте `champion` другой версии и перезапустите сервис.
`verify_runtime.py` показывает это: после смены alias сервис отвечает прежней
версией до перезапуска.

### B0: подбор гиперпараметров через Optuna

Для подбора нужны extras `b0`, `tuning`, `data`, `evaluation`:

```bash
uv sync --project services/secret-scanner --frozen --extra b0 --extra tuning --extra data --extra evaluation
uv run --project services/secret-scanner --frozen --extra b0 --extra tuning --extra data --extra evaluation secret-scanner \
  --tracking-uri http://127.0.0.1:5001 tune-b0 \
  --snapshot-uri <snapshot_uri> --digest <digest> \
  --output .local/experiments/B0 --n-trials 20 --seed 20261016
```

Укажите новую папку `--output`: бандл ляжет в `<output>/bundle`, а `freeze` и
`benchmark --split test` ищут его в `.local/experiments/B0/bundle`. `--timeout <секунды>` ограничивает время поиска;
завершение текущего trial и финальное обучение могут выйти за этот лимит.
Первый trial проверяет исходную конфигурацию B0. Затем TPESampler подбирает
`iterations` (100–1000, шаг 50), `depth` (4–10), `learning_rate` (0.01–0.3,
логарифмическая шкала) и `class_weights` (`none`/`balanced`). Поиск идёт последовательно
с фиксированным seed; CatBoost использует CPU и два потока.

Критерий — максимальный candidate recall на групповой кросс-валидации train: 5 фолдов
по репозиториям, фолды одни для всех trial. Validation в подборе не участвует. В каждом
trial порог выбирается по сетке 0.05–0.95 с шагом 0.05 на out-of-fold предсказаниях среди
порогов с candidate F2 ≥ 0,65 (`--min-f2`, по умолчанию 0.65). Тот же минимум F2 действует
при выборе порога финальной модели на validation. При одинаковом recall выбирается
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
и проверяет её SHA256 при загрузке. Правила native-сканера по-прежнему находятся
отдельно в `scanners/`.

Версии экстрактора и правил — `2.4`, признаков — `2.2`; схема содержит
30 признаков. Старые бандлы с `2.1` несовместимы с новым runtime — обучите и
зарегистрируйте новую модель перед её назначением `champion`. Alias автоматически не меняется.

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
`training_run_id` — параметры, `dependency_lock_sha256` — окружение.

Native-сканер проверяет `scanner_smoke.py --containers`.

## Эксперименты

Данные: снапшот CredData v1 (sha256 `9de6275e…`) с разбиением по репозиториям,
число аннотаций в train/validation/test — 26 358 / 4 403 / 23 451. Метрики
end-to-end посчитаны на целых файлах, порог кандидата выбран по F2 на validation.

| Run | Модель | val F2 | val recall | val precision | test F2 | test recall | test precision | Время на файл (val / test) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `train-B0` | B0, базовый: depth 6, 250 деревьев, lr 0.06 | 0.730 | 0.733 | 0.719 | — | — | — | 77 мс / — |
| `train-B0-d6-i250-lr0.06-balanced` | B0 с весами классов Balanced | 0.736 | 0.751 | 0.684 | — | — | — | 98 мс / — |
| `train-B0-d8-i600-lr0.05` | B0, глубокий | 0.739 | 0.761 | 0.661 | — | — | — | 93 мс / — |
| `train-B0-d4-i400-lr0.06` | B0, неглубокий; выбран, был champion v2 | 0.753 | 0.777 | 0.668 | 0.688 | 0.747 | 0.522 | 68 мс / 91 мс |
| `E0` | CodeBERT + MLP + CatBoost + мета-CatBoost | 0.754 | 0.777 | 0.671 | 0.724 | 0.777 | 0.569 | 20.3 с / 21.6 с |
| `E1` | CodeT5+ + MLP + CatBoost + мета-CatBoost | 0.675 | 0.644 | 0.839 | 0.638 | 0.620 | 0.725 | 22.3 с / 25.0 с |

Выбор зафиксировали на validation до запуска test по правилу «при разнице F2
не больше 0.01 берём модель с меньшим временем работы»: E0 (0.754) и неглубокий
B0 (0.753) попали в этот интервал, поэтому выбран B0. На test E0 лучше на 0.036 F2,
но решение после просмотра test не пересматривают: иначе test повлиял бы на выбор.
Гибриды обрабатывают файл примерно в 300 раз медленнее, им нужны ресурсы уровня GPU
и часы на пересчёт эмбеддингов, поэтому их код удалён из рабочей ветки. Позже
изменились экстрактор и признаки (`rules-2.3`, `features-2.2`), так что гибридный
код из новых коммитов не воспроизвёл бы эти числа. Код обучения E0/E1 сохранён в теге
`exp/hybrids-e0-e1` (коммит `598d4e9`): выполните `git checkout exp/hybrids-e0-e1`,
общие шаги возьмите из README этой ревизии (окружение — с `--extra hybrid`), затем
запустите `acquire_encoders.py --output .local/experiments/encoders`,
`prepare_embeddings.py --root .local/experiments`, `secret-scanner train-hybrid --variant E0`
(и `--variant E1`) и `secret-scanner benchmark --bundle .local/experiments/E0/bundle`.
Run'ы оценки не записали коммит кода; training run'ы E0, E1 и трёх вариантов B0
ссылаются на `598d4e9`, базовый `train-B0` — на `ff16865`.

## Конвейер задач на RabbitMQ (ДЗ3)

`POST /api/v1/tasks` заменяет синхронный `/process`: API ставит задачу в очередь RabbitMQ,
воркер FastStream проверяет файлы моделью `champion` из MLflow и пишет результат в PostgreSQL.
Код — в `src/secret_scanner/tasks/`, запуск — `compose.tasks.yml`.

```
источник (source.py) ─┐
                      ├─► scan.tasks (quorum, x-max-length, reject-publish) ─► воркер ─► PostgreSQL
POST /api/v1/tasks ───┘            └─ после 3 доставок ─► scan.tasks.dlq
```

Запуск: экспортируйте `SECRET_SCANNER_TASKS_RABBIT_PASSWORD`, `SECRET_SCANNER_TASKS_DB_PASSWORD`
и `SECRET_SCANNER_FINGERPRINT_KEY`, затем `task mlflow:up` и `task tasks:up` (`WORKERS=2` —
два воркера). Фронт: `http://127.0.0.1:8002/`, RabbitMQ UI: `http://127.0.0.1:15672`.
Статус задачи: `GET /api/v1/tasks/{task_id}`.

| Требование | Как сделано |
| --- | --- |
| Модель по alias один раз | `on_startup` воркера загружает `champion` через `load_runtime`, версия и путь не зашиты |
| Время inference | `SECRET_SCANNER_TASKS_INFERENCE_DELAY` (по умолчанию 0.2 с) |
| Брокер → воркер | `prefetch_count = SECRET_SCANNER_TASKS_CONCURRENCY` = размер пула потоков: воркер берёт ровно столько сообщений, сколько обрабатывает одновременно; больше — сообщения лежали бы у воркера без дела и не достались бы второму воркеру |
| Event loop свободен | inference идёт в `ThreadPoolExecutor`, `/healthz` воркера отвечает во время обработки |
| Воркер → источник | очередь ограничена `x-max-length` с `x-overflow: reject-publish`; источник публикует с publisher confirms и при отказе брокера ждёт 50 мс → 2 с (экспоненциально) и повторяет то же сообщение. Файл читается построчно, в памяти одна задача |
| Почему не Management API | опрос глубины даёт устаревшие данные (статистика обновляется раз в 5 с) и гонку между проверкой и публикацией; confirm приходит на каждое сообщение. Rate limiting не подходит: фиксированная частота не следует за числом воркеров |
| Граница системы | API публикует с confirm; при отказе сразу 503 и `Retry-After` = время разгрузки очереди: лимит очереди (отказ брокера означает, что она полна) × среднее время задачи / (потребители × concurrency), от 1 до 60 с. Строка в БД пишется только после подтверждения, поэтому после 503 `queued` не остаётся. Это сброс нагрузки: внешнего клиента нельзя замедлить, ему отказывают |
| ack_policy | `NACK_ON_ERROR`: ack после записи результата в БД; при ошибке сообщение возвращается. `ACK_FIRST` терял бы задачу при падении воркера, `REJECT_ON_ERROR` отправлял бы в DLQ без повторов |
| Повторы и DLQ | quorum-очередь с `x-delivery-limit: 3`, после третьей доставки сообщение уходит в `scan.tasks.dlq` |
| Идемпотентность | `task_id` — первичный ключ; запись результата `ON CONFLICT ... WHERE finished_at IS NULL`, повторная доставка не меняет результат |
| Graceful shutdown | FastStream по SIGTERM перестаёт брать сообщения и ждёт обработки взятых (`graceful_timeout` 60 с, `stop_grace_period` 90 с) |

Эксперимент: `scripts/backpressure_experiment.py`, 300 задач, inference 0.2 с, concurrency 2
(пропускная способность одного воркера ≈ 10 задач/с).

| Режим | Скорость источника | Отказов брокера | Макс. глубина | Память RabbitMQ | Память источника | Время задачи |
| --- | --- | --- | --- | --- | --- | --- |
| ограниченная очередь (100), 1 воркер | 12.7 задач/с, в установившемся режиме 8.4–9.6 | 42 | 102 | 119 МиБ | 62 МиБ | 0.204 с |
| ограниченная очередь (100), 2 воркера | 27.4 задач/с, в установившемся режиме 16–20 | 30 | 85 | 119 МиБ | 61 МиБ | 0.205 с |
| без ограничений, 1 воркер | 199 задач/с | 0 | вся пачка | 120 МиБ | 61 МиБ | 0.204 с |

Выводы:
- **Ограниченная очередь.** Глубина держится у лимита (100 плюс одно сообщение запаса quorum-очереди), а скорость источника сама сходится к пропускной способности воркеров: около 9 задач/с при одном воркере и около 18 при двух. Второй воркер удвоил скорость без изменения кода.
- **Без ограничений.** Источник выкладывает всю пачку со скоростью около 200 задач/с, очередь растёт без предела. На 300 задачах рост памяти RabbitMQ незаметен, при больших пачках он ограничен только диском и памятью брокера.
- **Время задачи** во всех режимах около 0.2 с: противодавление не замедляет саму обработку.
- **Точность глубины.** Глубина снята через Management API раз в секунду, а статистика там обновляется раз в 5 с, поэтому значения ступенчатые.

Тесты: `tests/test_tasks.py`:
- юнит-тесты на `TestRabbitBroker`: один результат на `task_id` при повторной доставке, без ack для битого сообщения, топология очереди, формула `Retry-After`;
- интеграционный тест на Testcontainers (`SECRET_SCANNER_TEST_DOCKER=1`): переполнение настоящей очереди и доставка всех задач источником с backoff.

## Проверки

`task scanner:check` запускает ruff, ty и тесты сервиса.
Тест подбора использует небольшую синтетическую выборку, настоящий CatBoost,
Optuna и временное хранилище MLflow; запущенный tracking server не нужен.

## Данные

Датасеты, кэши и модели храните в `.local/`. Эта папка не попадает в git.
Локальный MLflow работает без авторизации: не открывайте его в сеть.

### Docker-сеть и coverage native-сканера

`task mlflow:up` и `task scanner:up:custom` создают сеть `agenticsec-service-access`
для API и MLflow, `task scanner:up:native` — сеть `agenticsec-scanner-access` для API
и Betterleaks. Сканер не видит MLflow. При запуске Compose напрямую сначала создайте
нужную сеть: `docker network create <имя>` (один раз). API обращается к
`http://mlflow:5000` или `http://betterleaks:8012`; опубликованные порты доступны
только на loopback хоста.
Настройки подключения контейнеров задаются через `SECRET_SCANNER_DOCKER_*`,
поэтому значения для локального запуска из `.env` их не переопределяют.
`MLFLOW_HOST_PORT` учитывается и в публикации порта, и в настройке MLflow CORS.

Native-каталог содержит версионированные условия исключения файлов из закреплённой
конфигурации сканера. Исключённые пути, расширения, бинарное содержимое и слишком
короткие файлы получают `skipped`, а не `scanned`. Результат такого запроса имеет
неполное покрытие. Отсутствие находок в действительно проверенном файле остаётся
обычным успешным результатом.

Один экземпляр backend выполняет одно сканирование одновременно. Лимит
`MAX_HTTP_REQUESTS` ограничивает приём HTTP-тел и не задаёт число параллельных
моделей. Блокировки сохранены для синхронных вызовов и readiness-проверок.
