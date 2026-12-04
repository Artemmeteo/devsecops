# Локальные правила AgenticSec для Semgrep CE

Пакет `agenticsec-code` версии `0.1.0` закреплён для Semgrep CE `1.187.0`.
Для сканирования передавайте локальный каталог `checks/` и параметр
`--no-rewrite-rule-ids`, чтобы находки сохраняли исходные ID. Манифест
[`bundle.json`](bundle.json) содержит одну запись на YAML. Пути к правилам
и лицензиям отсчитываются от каталога манифеста. Digest пакета — SHA-256
точных байтов `bundle.json`, включая завершающий перевод строки.

## Запуск code-воркера в dev-стенде

Opt-in файл `compose.project-scan-code.yml` подменяет образ сервиса
`project-worker-code` на target `code-worker` из Dockerfile. Команды
`task up` и `task project-scan:up` запускают обычный стенд. Для override
нужен Docker Compose 2.24.4 или новее. [Правила слияния Compose](https://docs.docker.com/reference/compose-file/merge/).

В образе `code-worker` окружение приложения устанавливает extra `code-scan`
из корневого lock-файла. Wheel `code_analyzer` содержит правила и лицензии.
CLI `/opt/semgrep/.venv/bin/semgrep` устанавливается в отдельное окружение
из extra `semgrep` по [lock-файлу сервиса](../../uv.lock). Сборка проверяет
версию CLI под UID/GID 10001. Linux wheels содержат бинарник движка,
совместимы с Python 3.14 и поставляются для двух архитектур.
[Метаданные релиза PyPI](https://pypi.org/pypi/semgrep/1.187.0/json).

| Платформа | Суффикс wheel | SHA-256 |
|---|---|---|
| `linux/amd64` | `manylinux_2_34_x86_64.whl` | `ad160ed527bd153b96616814366a6d17f451d37babf75df6705327aede0cc8bd` |
| `linux/arm64` | `manylinux_2_34_aarch64.whl` | `79f0a3dc63607fada4ae2225599ab5eef8005124a8484814184df72805afcfc0` |

Code-воркер работает с rootfs и томом снимков в режиме read-only. Его tmpfs
`/var/lib/agenticsec/semgrep` принадлежит UID/GID 10001, имеет размер 768 МиБ
и служит для staging и временных файлов CLI. Максимум на дерево исходников
составляет 512 МиБ. На копии правил, служебные файлы и работу CLI остаётся
256 МиБ. Лимиты на контейнер составляют 2 CPU, 2 ГиБ RAM и 128 процессов.
Воркер подключён только к внутренней сети `code-internal`, общей с RabbitMQ
и PostgreSQL. [Внутренние сети Compose](https://docs.docker.com/compose/how-tos/networking/#internal-networks).

Настройте разрешённые проекты через `AGENTICSEC_SNAPSHOT_UPLOAD_GRANTS`
в `.env`. Перед запуском проверьте хеши по разделу [«Воспроизведение»](#воспроизведение).
Все 10 поставляемых YAML соответствуют манифесту. Из корня репозитория
запустите стенд с приёмом пилота, выключенным на время запуска воркеров.

```sh
code_compose() {
  docker compose -f docker-compose.yml -f compose.project-scan.yml \
    -f compose.project-scan-code.yml "$@"
}
AGENTICSEC_CODE_PILOT_ENABLED=false code_compose up --build --wait
code_compose exec -T project-worker-code id
code_compose exec -T rabbitmq rabbitmqctl list_queues -p project-scan \
  name consumers messages_ready messages_unacknowledged
```

Когда все реплики code-воркера начали потреблять `project.scan.code`, включите
приём на API и передавайте `profile_id=code-pilot`, `profile_version=1` в запросе
создания запуска. Override включает Semgrep на воркере независимо от флага API.

```sh
AGENTICSEC_CODE_PILOT_ENABLED=true code_compose up -d --no-deps app
```

Для процессов вне Compose укажите абсолютный `AGENTICSEC_SEMGREP__CLI_PATH`
и доступный для записи `AGENTICSEC_SEMGREP__STAGING_ROOT`. Пустой
`AGENTICSEC_SEMGREP__BUNDLE_ROOT` выбирает пакет из wheel. Явный путь к локальному
набору проходит ту же проверку закреплённых хешей.
[Локальная установка и запуск](../../README.md#локальный-запуск-code-воркера),
[`.env.example`](../../../../.env.example).

### Обновление профиля и дренирование

1. Подготовьте следующую версию профиля с закреплёнными версией CE,
   ключом регистрации и `RuleBundleRef`. При изменении движка или пакета
   используйте новый ключ регистрации. Сохраните привязку старой версии
   профиля, пока есть задания с этой версией.
2. Выключите приём пилота через `AGENTICSEC_CODE_PILOT_ENABLED=false`
   и пересоздайте API командой `code_compose up -d --no-deps app` с этим
   флагом. На время дренирования приостановите другие источники новых
   заданий в пул `code`. Оставьте старые code-воркеры, sender и DLQ в работе.
3. Дождитесь завершения всех принятых заданий пула `code`. Проверьте отсутствие
   `pending_dispatch`, `queued` и `running` в `analyzer_executions` и записей
   с `closed_at IS NULL` в `project_scan_outbox` для `worker_pool='code'`.
   В `project.scan.code` и `project.scan.code.dlq` должны быть нулевые
   `messages_ready` и `messages_unacknowledged`. Так учитываются отложенные
   публикации, повторы и задания, уже взятые воркерами.
4. Замените все code-воркеры общего маршрута и проверьте, что каждая реплика
   прошла проверку CLI и пакета при запуске и подключилась как потребитель.
   Затем включите приём на API и переключите клиентов на новую версию профиля.

## Правила и происхождение

| Файлы в `checks/` | Что ищут | Авторство и лицензия |
|---|---|---|
| `rule-pickle.yml`, `rule-dangerouslysetinnerhtml.yml` | Загрузку через pickle и обход экранирования React в JS/TS | MIT в каждом YAML, © GitLab Inc. |
| `rule-tlsversion.yml` | Устаревший минимум TLS или явный максимум без минимума в конфигурации Go | MIT в YAML, © GitLab Inc. |
| `rule-weakkeystrength.yml` | Генерацию RSA-ключа короче 2048 бит в Go | Порт GitLab из gosec, Apache-2.0 в YAML. В исходном `rules/rsa.go` указан © 2016 Hewlett Packard Enterprise Development LP. |
| `rule-CertificateValidationDisabled.yml`, `rule-WeakCipherAlgorithm.yml` | C#-обработчик, принимающий любой сертификат, и создание DES, TripleDES или RC2 | MIT в обоих YAML, © GitLab Inc. |
| `gcm-static-iv.yml`, `php-filter-chain-read-from-oracle.yml` | Использование одних байтов для ключа и IV в Java GCM, передачу ввода запроса в файловые операции PHP | Ben Cambourne, elttam. MIT репозитория, в тексте лицензии указан © 2020 Semgrep. |
| `insecure-api-gets.yaml` | Вызов функции `gets` в C/C++ | Marco Ivaldi (raptor) указан в YAML. MIT, © 2022 raptor. |
| `unsafe-deserialization.yaml` | Вызовы загрузки через Ruby Marshal, YAML и Psych | Перенос Andrew Nesbitt из GitHub CodeQL. Оба проекта под MIT, © 2025 Andrew Nesbitt и © 2006–2025 GitHub, Inc. |

При подготовке набора девять YAML совпадали с upstream побайтно. В `rule-CertificateValidationDisabled.yml`
из шаблона выражения `(...) => true;` удалён завершающий `;`. Исходное
правило в CE 1.187.0 пропускало лямбду даже в положительном примере GitLab.
В манифесте `source_sha256` идентифицирует оригинал, `sha256` — поставляемый файл.
У каждой записи есть репозиторий, commit и путь к исходному YAML. У портов из
gosec и CodeQL поле `original_source` ведёт к проверенной ревизии исходной
проверки. Тексты лицензий поставляются в [licenses/](licenses/).

Для elttam авторство Java- и PHP-файлов прослеживается до их добавления.
PHP-правило первоначально находилось в `rules-audit/`. Все примеры в нашем
снимке написаны для этого пакета. [История Java](https://github.com/elttam/semgrep-rules/commit/aa810a379af22c93c7822e44095b9b2e43f45938),
[история PHP](https://github.com/elttam/semgrep-rules/commit/049796df7ce1b6402161882184d373d1eb10b23a).

## Историческая матрица покрытия CE 1.187.0

Матрица относится к исходному контрольному прогону `code-pilot` v1 в Compose
до переноса Code Analyzer в отдельный пакет. Сценарий зафиксирован в коммите
`37fc72809c58`. Live-тест загружал архив в API и получал отчёт после обработки
задания через RabbitMQ. В архив входят 14 файлов смешанного
снимка, `large.py` размером свыше тестового лимита 4096 байт, `notes.txt` и
`vendor/excluded.py`. Число правил по языкам взято из закреплённого манифеста.
На каждом из десяти проверенных файлов есть хотя бы одна эталонная находка.
Эти пути совпали с `paths.scanned` отдельного прогона пакета на смешанном
снимке. [Смешанный снимок и эталонные результаты](../../../../tests/fixtures/semgrep/).

| Язык | Файлы в области пилота | Распознавание CE | Правил пакета | Проверено файлов | Контрольных находок пакета | Причина пробела |
|---|---|---|---:|---:|---:|---|
| Python | `decode.py`, `large.py` | `.py` | 1 | 1 из 2 | 1 | `large.py` превышает лимит (`file_too_large`) |
| JavaScript | `View.jsx` | `.jsx` | 1, общее с TypeScript | 1 из 1 | 1 | — |
| TypeScript | `View.tsx` | `.tsx` | 1, общее с JavaScript | 1 из 1 | 1 | — |
| Java | `Parameters.java` | `.java` | 1 | 1 из 1 | 1 | — |
| Go | `settings.go` | `.go` | 2 | 1 из 1 | 2 | — |
| C# | `Settings.cs` | `.cs` | 2 | 1 из 1 | 2 | — |
| C | `input.c` | `.c` | 1, общее с C++ | 1 из 1 | 1 | — |
| C++ | `input.cpp` | `.cpp` | 1, общее с C | 1 из 1 | 1 | — |
| PHP | `preview.php` | `.php` | 1 | 1 из 1 | 1 | — |
| Ruby | `decode.rb` | `.rb` | 1 | 1 из 1 | 1 | — |
| Kotlin | `Probe.kt` | `.kt`, 1 совпадение в пробе | 0 | 0 из 1 | 0 | В пакете нет правил (`no_rules`) |
| Swift | `Probe.swift` | `.swift`, 1 совпадение в пробе | 0 | 0 из 1 | 0 | В пакете нет правил (`no_rules`) |
| Rust | `probe.rs` | `.rs`, 1 совпадение в пробе | 0 | 0 из 1 | 0 | В пакете нет правил (`no_rules`) |
| Scala | `Probe.scala` | `.scala`, 1 совпадение в пробе | 0 | 0 из 1 | 0 | В пакете нет правил (`no_rules`) |

Четыре пробы распознавания используют временный локальный набор проверок
в том же образе CE. Каждый парсер нашёл вызов `marker()` в своём файле.
Сканирование безопасности применило 10 уникальных правил и вернуло
12 эталонных находок с ожидаемыми путями, строками и ID.

Отчёт смешанного запуска имеет статус `partial` и покрытие `expected=15`,
`checked=10`, `skipped=5`, `failed=0`. У `notes.txt` неподдерживаемый тип
(`unsupported_file_type`), а `vendor/excluded.py` лежит в исключённом
каталоге (`service_directory`), поэтому в `expected` входят 15 из 17 файлов.
Публичный отчёт передаёт общие счётчики и причины `file_too_large` и
`no_rules`. Маршрут `GET /api/v1/runs/{run_id}/report/coverage` возвращает
языковую разбивку для каждой итоговой пары `execution_id` и `result_id`.
У маршрута те же права доступа и условие готовности, что у `/report`.

В `coverage_detail.languages` язык определяется по инвентарю. Заголовок
`.h` учитывается один раз в группе `c_or_cpp`. Для каждого языка сумма
`checked`, `skipped` и `failed` равна `expected`. Причина учитывает файл
один раз и содержит до пяти первых путей по алфавиту от корня снимка.
Один файл может иметь несколько причин. Для пропуска без объяснения CE
используется `unknown_skip`. В `policy_exclusions` отдельно собраны пути вне
цели, служебные каталоги и неподдерживаемые типы. В `expected` они не входят.
При отсутствии детальных данных у итоговой попытки поле `coverage_detail`
равно `null`, в том числе для старых записей и непригодного ответа движка.

Детализация хранится в JSONB итоговой попытки. Сначала обновите все экземпляры
API и остальные процессы, читающие сохранённые результаты, затем code-воркеры.
Старый строгий читатель отвергает запись с полем `coverage_detail`. После
появления таких записей при откате воркеров сохраните обновлённые читатели.
Миграция таблиц и пересчёт старых результатов не требуются.

Чистый архив из Python и Go дал `completed`, два проверенных файла и ноль
находок. Отдельный Python-контроль дал `completed` и находку на строке 3 файла
`src/control.py`. Повтор CI-запроса сохранил `run_id` и весь итоговый отчёт.

Запуск live-тестов из корня репозитория выполняется в отдельном Compose-проекте
с временными томами и автоматически выбранными loopback-портами.

```sh
PROJECT_SCAN_TEST_SEMGREP_DOCKER=1 uv run --frozen --extra secret-scan pytest --no-cov -q \
  tests/test_project_pipeline_semgrep_live.py
```

## Сверка после переноса, 4 декабря 2026 года

Проверки выполнены на Docker Desktop `linux/arm64` (`aarch64`), Compose 5.6.1.
В стенде работали только сервисы Project Scan из Compose-файлов этой ветки.

| Набор | Результат |
|---|---|
| `PROJECT_SCAN_TEST_DOCKER=1` | 6 тестов прошли, включая изоляцию доступа по проектам и повторную доставку. |
| `PROJECT_RUNS_TEST_POSTGRES=1` | 39 тестов прошли, включая запись и чтение JSONB с детальным покрытием. |
| Первый `PROJECT_SCAN_TEST_SEMGREP_DOCKER=1` на рабочем дереве до восстановления правил | 4 ошибки подготовки стенда. Code-воркер остановился с `semgrep_rule_digest_mismatch` до обработки заданий. |
| Semgrep live во временных копиях HEAD и рабочего дерева с одинаковым валидным bundle | По 4 теста прошли для реализации до и после переноса. |
| Тесты API, моделей результатов, адаптера, воркера, CLI и материализации | 158 прошли, 1 пропущен из-за отсутствия `SEMGREP_TEST_CLI` на хосте. Проверены старые записи, отмена и скрытие необработанных данных. |

В HEAD `37fc72809c58` у `rule-tlsversion.yml` и `insecure-api-gets.yaml` были
удалены пробелы в конце строк. Во время сверки оригинальные байты из закреплённых
upstream-ревизий проверили по SHA-256 и использовали во временных копиях.
Из проверенной копии после переноса те же байты восстановили в поставляемом
наборе. SHA-256 манифеста —
`193d1776962a3668ebcdc78017dcd3634322dc1135b6dbdb8bbb6681d17d5855`.
[GitLab TLS](https://gitlab.com/gitlab-org/security-products/sast-rules/-/blob/c2968c5442acb50587b79c1c510f8fc3d5929a5f/go/crypto/rule-tlsversion.yml),
[raptor C](https://github.com/0xdea/semgrep-rules/blob/0c6df4b12563b7834ccaf0bf1bbb91809f376429/rules/c/insecure-api-gets.yaml).

Пять ответов `/report` и один `/report/coverage` совпали между прогонами после
исключения сгенерированных идентификаторов. В смешанном снимке подтверждены
`partial`, 12 находок с эталонными путями, строками и `rule_id`, покрытие
`expected=15`, `checked=10`, `skipped=5`, `failed=0`, причины `file_too_large`
и `no_rules`, языковая детализация и provenance с Semgrep CE 1.187.0.
Чистый снимок дал `completed` с нулём находок. Python-контроль дал одну находку
в `src/control.py` на строке 3. Внутри каждого прогона повтор CI-запроса сохранил
исходный `run_id` и полный отчёт.

Отдельный API-образ проверен без `code-scan` и Semgrep. В отдельном образе
`code-worker` Semgrep 1.187.0 запускался из `/opt/semgrep/.venv/bin/semgrep`
под UID/GID `10001:10001` с read-only rootfs и отключённой сетью.

### Приёмка исправленного рабочего дерева

Регрессионный тест `tests/test_runtime_files.py` пакета до восстановления
правил завершился с `semgrep_rule_digest_mismatch`. После восстановления он
загрузил все 10 правил, хеш каждого YAML совпал с манифестом. Проверку
выполнили командой `uv run --locked pytest -q tests/test_runtime_files.py`
из каталога сервиса.

| Команда | Результат |
|---|---|
| `task code-analyzer:check` | 84 теста, Ruff, форматирование, ty и проверка lock-файла прошли. |
| `task check` | 655 тестов прошли, покрытие 92,99%. Пропущены 39 тестов PostgreSQL и 10 Compose-тестов с отдельными opt-in флагами, а также тест, требующий `SEMGREP_TEST_CLI`. |
| `uv build --project services/code-analyzer --wheel`, затем `uv pip install` в чистое окружение вне checkout | `SemgrepRuleBundle.load()` загрузил 10 правил с закреплённым `BundlePin`. Все шесть лицензий сохранили SHA-256. |
| `git diff --check` | Прошёл. |

Штатный Semgrep live-набор прошёл все четыре теста за 51,14 с. Compose 5.6.1
собрал образы из исправленного рабочего дерева `feature/code-analyzer` на Docker
Desktop `linux/arm64` (`aarch64`). Команда из корня репозитория:

```sh
PROJECT_SCAN_TEST_SEMGREP_DOCKER=1 uv run --frozen --extra secret-scan pytest --no-cov -q \
  tests/test_project_pipeline_semgrep_live.py
```

Смешанный снимок подтвердил `partial`, 12 эталонных находок и покрытие
`expected=15`, `checked=10`, `skipped=5`, `failed=0`. `/report/coverage`
вернул прежнюю разбивку по языкам, `file_too_large`, `no_rules` и исключения
политики. Чистый снимок дал `completed` с нулём находок, Python-контроль дал
находку в `src/control.py` на строке 3, а повтор CI-запроса сохранил `run_id`
и полный отчёт.

## Воспроизведение

Из корня репозитория можно проверить целостность YAML и вычислить digest:

```sh
(
  cd services/code-analyzer/rules/semgrep
  jq -r '.rules[] | "\(.sha256)  \(.path)"' bundle.json | shasum -a 256 -c
  shasum -a 256 bundle.json
)
```

Для прогона нужны Python 3.14, jq и отдельно установленный CLI из extra
`semgrep`. После успешной проверки хешей выполните команды из корня
репозитория в том же shell, где задан `AGENTICSEC_SEMGREP__CLI_PATH`.
[Локальная установка CLI](../../README.md#локальный-запуск-code-воркера).

```sh
repo_root=$(pwd -P)
cd "$repo_root/tests/fixtures/semgrep/snapshot"
report_dir=$(mktemp -d)
scan() {
  "$AGENTICSEC_SEMGREP__CLI_PATH" scan \
    --oss-only --metrics=off --disable-version-check --strict \
    --no-git-ignore --project-root . --no-rewrite-rule-ids "$@"
}
scan --config "$repo_root/services/code-analyzer/rules/semgrep/checks" \
  --json --output "$report_dir/bundle.json" .
jq -e --slurpfile expected ../expected.json '
  .skipped_rules == [] and
  ({version, errors, scanned: (.paths.scanned | sort),
    findings: ([.results[] | [.path, .start.line, .end.line, .check_id, .extra.engine_kind]] | sort)}
   == $expected[0])
' "$report_dir/bundle.json"
```

Из того же каталога отдельные пробы парсеров воспроизводятся так:

```sh
for lang in kotlin swift rust scala; do
  scan --lang "$lang" -e 'marker()' --json --output "$report_dir/$lang.json" .
  jq '{errors, scanned: .paths.scanned, hits: [.results[] | [.path, .start.line]]}' "$report_dir/$lang.json"
done
```
