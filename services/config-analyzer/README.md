# AgenticSec Config Analyzer

Самостоятельный пакет Python 3.14 без импортов `agenticsec`. Содержит
планировщик области анализа, статические проверки входов, разбор отчётов,
адаптер Trivy и эталоны.
Для тестов Trivy и Terraform не требуются.

```sh
cd services/config-analyzer
uv sync --locked --python 3.14
uv run --locked pytest -q
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked ty check
```

## Этап 2. Область анализа

`build_scan_plan(inventory, root, limits)` в `config_analyzer.scope` принимает
инвентарь обычных файлов `ConfigSourceFile(path, size)`. Все пути относительно
проекта. `root=None` означает весь проект. Вложенный корень задаётся без
завершающего слеша. Например, `apps/api` включает `apps/api/main.tf` и
исключает `apps/api2/main.tf`. Префикс корня сохраняется при материализации.

- `targets` содержит файлы с точным именем `Dockerfile` (единственное
  проверенное на этапе 1), кандидатов `.yaml` и `.yml`, файлы `.tf` и
  `.tf.json` во всех подкаталогах. Регистр учитывается.
- В `context` при наличии Terraform-целей включаются `.tfvars`, `.tfvars.json`,
  `.tftpl`, `.tpl`, `.tmpl` и `.template`. Планировщик не вычисляет пути из
  `file()` и `templatefile()`. Файлы с произвольными именами могут отсутствовать.
- `materialization_paths` объединяет обе группы. `ConfigScanLimits` по умолчанию
  допускает 10 000 файлов, 2 МиБ на файл и 64 МиБ суммарно. Слишком большой
  файл попадает в `skips` с причиной `file_too_large`. Превышение общего
  размера или количества выбранных файлов вызывает `ScanBudgetExceededError`.
  Частичный план при этом не возвращается.

После материализации вызовите `refine_scan_plan(plan, contents)`, передав
байты выбранных файлов по исходным путям. Набор путей и размеры должны точно
совпадать с планом. Проверка целостности байтов и безопасное создание обычных
файлов без симлинков остаются обязанностью материализатора.

Новый план сохраняет набор материализованных путей. YAML без распознанных
манифестов переходит в контекст. `not_kubernetes` означает обычный YAML.
Остальные причины в `skips` указывают на неполноту. **Файл может одновременно
оставаться целью и иметь причину пропуска части анализа.** Причины привязаны
к файлам, без текста исходников, адресов модулей и сообщений парсеров.

Для Kubernetes ищем непустые строки `apiVersion` и `kind` в корне каждого
документа. Это распознавание структуры без проверки схемы ресурса. Пустые
документы игнорируются. Смешанный поток или неполная пара полей дают
`yaml_uncertain`, ошибка разбора — `yaml_invalid`. PyYAML SafeLoader строит
только узлы синтаксиса. Алиасы, явные теги, слияния и повторные ключи считаются
неопределёнными. Ограничения на файл — 2 МиБ, 256 документов, 50 000 узлов,
64 уровня вложенности. При превышении возвращается `yaml_limit`.

`check_terraform_modules(plan, contents)` в `config_analyzer.terraform_scope`
читает верхнеуровневые блоки HCL через Tree-sitter и объявления в Terraform
JSON. Проверяется каждый выбранный файл, включая вложенные модули.
Локальный путь разрешается относительно каталога объявления. В каталоге
модуля должен быть хотя бы один материализованный Terraform-файл.
Возможные причины — `module_missing`, `module_outside_target`,
`module_external`, `module_unknown`, `terraform_invalid` и `terraform_limit`
(более 2 МиБ). Проверка не обращается к файловой системе или сети,
не запускает Terraform, не вычисляет выражения и не проверяет циклы
или семантику модулей. Отсутствие замечаний не доказывает полноту анализа.

## Этап 3. Нормализация отчёта

Функции в `config_analyzer.trivy_output` рассчитаны на запуск `trivy config .`
из корня материализованного проекта со стандартным кодом выхода для находок.
Даже при вложенной цели пути остаются относительными к проекту. Передайте
уточнённый план из `refine_scan_plan`. Для каждой цели он сохраняет
`line_count` по байтам файла (LF или CRLF, включая последнюю строку без LF).

```python
from config_analyzer.trivy_output import (
    InvalidTrivyReportError,
    normalize_trivy_report,
    parse_trivy_report,
)

try:
    report = parse_trivy_report(stdout)
except InvalidTrivyReportError:
    report = None
result = normalize_trivy_report(exit_code, report, plan, diagnostic_paths=affected_paths)
```

Парсер принимает JSON версии схемы 2 от Trivy 0.77.0. Повторные ключи,
обрезанный JSON, неверные типы обязательных данных и неизвестные статусы
проверок отклоняются.
Исключение содержит только `invalid_report`. Неиспользуемые поля отбрасываются.
Ограничить объём stdout и выделить пути из диагностик должен вызывающий код.
Сырой stderr нормализатор не принимает. `diagnostic_paths` по умолчанию пуст.
Передавайте только пути с признаками неполного анализа. Сообщение о переходе
на встроенные проверки само по себе к таким признакам не относится.

### Что считается проверенным

Единица покрытия — уникальный путь. В `expected` входят цели и кандидаты,
пропущенные из-за размера, неопределённости или ошибки разбора. Обычный YAML
и вспомогательные файлы Terraform исключаются. Превышение размера цели
учитывается в `skipped`. Если пропущен вспомогательный файл, полнота прохода
Terraform не подтверждается. Всегда выполняется
`expected = checked + skipped + failed`. Причины собраны в `reason_codes`.

Для `checked` нужны точное совпадение `Target` и типа сканера с целью,
положительная сумма счётчиков и согласованный список проверок. Число FAIL
должно совпадать с `Failures`. Записи PASS могут отсутствовать или совпадать
по количеству с `Successes`. Диагностика, ошибка плана или противоречие
в одной из строк отчёта исключает соответствующий файл из `checked`.
Диагностика без совпадения с ожидаемым путём блокирует подтверждение всех целей.

| Outcome | Условие |
| --- | --- |
| completed | Подтверждены все ожидаемые файлы, включая файлы с находками |
| partial | Есть пробелы и хотя бы один проверенный файл или достоверная находка |
| skipped | При пригодном отчёте нет применимых целей и неразобранных кандидатов |
| failed | Ненулевой exit code, непригодный отчёт либо ни одного подтверждённого файла или находки при непустой области |

Отсутствующий `Results` и пустой массив равнозначны. Они не подтверждают
проверку ни одного файла. `null` отклоняется. Нестандартный `--exit-code 7`
не поддерживается. `completed` означает покрытие файлов в рамках видимых
проверок. JSON не доказывает отсутствие подавлений или проверку каждого
объекта в многообъектном YAML.

### Локации и ограничения Terraform

Находка включает ID правила, серьёзность в нижнем регистре, путь из плана
и подтверждённые номера строк. Из `CauseMetadata` используются только
координаты. Диапазон должен удовлетворять
`1 ≤ StartLine ≤ EndLine ≤ line_count`. При неверном диапазоне сохраняется
находка с точностью до файла, добавляется `invalid_lines`. Отсутствие обеих
координат допустимо. Совпадение правила и пути не объединяет разные находки.

Для FAIL у Dockerfile, Kubernetes и Terraform парсер дополнительно берёт
`Title`, `Description` и `Resolution` встроенного правила. После удаления
внешних пробелов и приведения CRLF к LF пределы составляют 160, 1200 и 400
символов соответственно. Пустые, нестроковые, слишком длинные поля и поля
с управляющими символами, кроме LF, пропускаются независимо. Проектный
адаптер передаёт оставшиеся поля в `Finding.context` с `origin="scanner_rule"`.

Неизвестный путь, имя ресурса и каталог не подменяются именем файла, даже
если в плане только одна цель. `Occurrences` может указывать на место вызова
модуля. Оно не заменяет локацию проверки. При FAIL без сопоставимого пути
находка отбрасывается, а полнота для файлов того же сканера не подтверждается.
В нормализованный результат не входят неизвестные пути, сообщения и исходники.

В эталоне `local` результат — `partial`, проверен один файл из двух.
Восемь находок привязаны к `modules/store/main.tf`. Сводка для `.` не
подтверждает проверку `main.tf`. По той же причине даже корректный
`valid-tf` даёт `failed`. В `remote` и `broken-tf` дополнительно сохраняется
причина из статической проверки. `--include-non-failures` не устраняет
неопределённость.

## Этап 4. Адаптер Trivy

`TrivyConfigScanner(runner, settings)` принимает `ConfigCliRunner` и настройки
сервиса `TrivyConfigSettings` с абсолютным путём к проверенному бинарнику и
лимитами запуска. В `await scanner.scan(tree, plan)` передаются абсолютный
путь к подготовленному дереву и уточнённый план. Дерево должно содержать
выбранные обычные файлы с путями относительно проекта.

Адаптер передаёт фиксированный список аргументов `trivy config .` для
Dockerfile, Kubernetes и Terraform. На каждый вызов создаются пустой
доверенный YAML конфигурации, пустой ignore-файл и отдельные каталоги
HOME, cache и tmp. Дочернее окружение содержит только `HOME` и `TMPDIR`.
Пустой кэш в сочетании с `--skip-check-update` оставляет встроенные проверки.
Проверка обновлений и телеметрия отключены. `--exit-code 0` сохраняет нулевой
код при находках, а ненулевой код обрабатывается как `trivy_exit`.

Контракт runner требует запрет сети, доступ на чтение к дереву и изоляцию
системы файлов за пределами рабочего окружения процесса. В том числе это
нужно для Terraform, который может попытаться загрузить внешний модуль.
Runner ограничивает время и оба потока вывода и завершает процесс вместе
с потомками до возврата или передачи отмены. Адаптер удаляет временные
каталоги после завершения runner и передаёт отмену вызывающей стороне.

Тайм-аут, временная недоступность, превышение лимита вывода и непригодный
отчёт дают `failed` с кодами `cli_timeout`, `cli_unavailable`,
`cli_output_limit` и `invalid_report` соответственно. Ограничение объёма
повторно проверяется после возврата runner. Адаптер распознаёт пути в
наблюдавшихся ошибках разбора Dockerfile и Terraform и загрузки модуля.
Ошибка без надёжной привязки ограничивает покрытие всего прохода, за исключением
штатного сообщения о переходе на встроенные проверки. Текст диагностик
в результат не включается.

Inline-подавления работают даже с доверенным пустым ignore-файлом.
В v0.77.0 у `trivy config` нет подтверждённого способа отключить их или
узнать из JSON, какие сработали. Поэтому при наличии проверенных файлов
или находок адаптер возвращает `partial` и добавляет
`inline_suppressions_unobservable` в `coverage.limitations`.
При этом `checked` сохраняет подтверждённое число файлов и может совпадать
с `expected`. Прямой вызов нормализатора по-прежнему описывает покрытие
файлов по видимым данным отчёта.

## Этап 5. Проектный адаптер

В основном приложении `TrivyConfigAnalyzer` принимает задание
`trivy.config.v0.77.0.embedded.v1`
из пула `config` для `misconfiguration` и цели `source_tree`. Он сверяет
проект и digest снимка с манифестом, проверяет лимиты и материализует выбранные
цели и контекст. Снимок и дерево остаются под управлением основного приложения.
Когда уточнённый план не содержит целей, CLI не запускается. Обычный YAML
даёт `skipped`, а неразобранные или слишком большие кандидаты дают `failed`
с причинами из плана.

`TrivyCliRunner` запускает проверенный статический Linux-бинарник через
доверенный `trivy-offline` и существующий `run_cli()`. Launcher получает
каталог для временных файлов и абсолютный путь к бинарнику. Рабочий каталог
содержит дерево проекта.

При сборке передайте одну и ту же `TrivyRelease` runner и проектному
адаптеру. Хеш для архитектуры берётся из проверенного манифеста релиза.
Runner сверяет его с бинарником перед запуском. Каталог бинарника должен
быть защищён от записи воркером. В provenance движка идут версия и SHA-256,
для встроенных проверок указывается версия этого релиза.

Тайм-аут и временная недоступность передаются политике повторов
`ProjectWorker`. Превышение лимита вывода сохраняется как ошибка результата.
Ограничение inline-подавлений переносится в `Coverage.limitations`, поэтому
результат может быть `partial` при `checked == expected`. Коды конкретных
пробелов анализа сохраняются в `Coverage.reason_codes`.

## Этап 6. Профиль и запуск воркера

`config-pilot` версии 1 содержит optional-шаг `trivy-config` для
`source_tree`. Снимок без применимых конфигураций может завершить этот шаг
со статусом `skipped`. Ключ реализации включает версию Trivy и версию
политики встроенных проверок.

- Установите extra командой `uv sync --locked --extra config-scan` из корня
  репозитория в окружении config-воркера.
- Задайте на воркере `AGENTICSEC_TRIVY_CONFIG__EXECUTABLE` и
  `AGENTICSEC_TRIVY_CONFIG__STAGING_ROOT` абсолютными путями к бинарнику и
  существующему каталогу для рабочих деревьев. При другом расположении
  launcher задайте `AGENTICSEC_TRIVY_CONFIG__SANDBOX_EXECUTABLE`.
  До подписки на очередь воркер берёт SHA-256 для Linux amd64 или arm64
  из установленного манифеста, сверяет бинарник, проверяет staging и
  версию Trivy через sandbox.
- После подготовки всех потребителей общего пула `config` добавьте
  `{"profile_id":"config-pilot","profile_version":1}` в JSON-список
  `AGENTICSEC_ENABLED_PROJECT_PROFILES` для API и воркеров. API проверяет
  метаданные профиля без extra. При удалении профиля из списка оставьте
  настройки config-воркеров на время обработки уже принятых заданий.

Для проверки из корня выполните команду.

```sh
task config-analyzer:check
uv run --frozen --extra secret-scan --extra code-scan --extra config-scan pytest --no-cov -q \
  tests/test_trivy_config_analyzer.py tests/test_analyzer_workspace.py tests/test_analyzer_catalog.py \
  tests/test_project_pipeline.py
```

## Этап 7. Образ и изоляция

Цель Dockerfile `config-worker` устанавливает extra `config-scan`. Сборка
скачивает официальный архив для TARGETARCH и сверяет SHA-256 архива и
бинарника по манифесту. Лицензии находятся в `/opt/agenticsec`.
По умолчанию Docker собирает приложение (`app`).

Нужны Linux amd64 или arm64, seccomp и Landlock ABI 3 или новее.
До exec launcher включает no-new-privileges, закрывает дополнительные
дескрипторы, через libseccomp запрещает создание сокетов, соединения
и io_uring. Landlock разрешает чтение дерева, запуск проверенного бинарника
и запись файлов в приватном каталоге сканера. Ограничения наследуются
потомками. При ошибке установки защиты launcher возвращает код 125.
Проверка версии на старте проходит через ту же изоляцию.
Воркер сохраняет соединения с PostgreSQL и RabbitMQ.

Override задаёт UID/GID 10001 и выделяет общий tmpfs `/work` для staging,
HOME, cache и tmp. Параметры `PROJECT_CONFIG_CPUS`, `PROJECT_CONFIG_MEMORY`,
`PROJECT_CONFIG_PIDS` и `PROJECT_CONFIG_TMPFS` по умолчанию равны
2 CPU, 1 ГиБ, 128 процессов/потоков и 256 МиБ соответственно.
Память tmpfs входит в лимит памяти контейнера.

Из корня репозитория, с настроенными правами доступа к снимкам, запустите
стенд. После проверки подписки воркера включите приём на API.

```sh
export COMPOSE_FILE=docker-compose.yml:compose.project-scan.yml:compose.project-scan-config.yml
docker compose config -q
docker compose build app project-worker-config
export AGENTICSEC_ENABLED_PROJECT_PROFILES='[{"profile_id":"config-pilot","profile_version":1}]'
docker compose up -d project-worker-config project-sender project-dlq
docker compose exec rabbitmq rabbitmqctl list_queues -p project-scan name consumers
# После появления потребителя у project.scan.config
docker compose up -d --no-deps app
```

Изолированный тест расширяет образ воркера тестовой программой. Она создаёт
дочерний процесс через fork и exec. Контрольный запуск подключается к TCP
на loopback. Через runner тот же процесс получает EPERM. Тест также проверяет
отказ при отсутствии рабочего каталога для записи и находку DS-0002
на синтетическом Dockerfile через проектный адаптер.

```sh
docker build --target config-worker-test -t agenticsec-trivy-test .
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --cpus 2 --memory 1g --pids-limit 128 \
  --tmpfs /work:size=256m,mode=0700,uid=10001,gid=10001,noexec,nosuid,nodev \
  agenticsec-trivy-test
```

## Этап 8. Покрытие через публичный API

Матрица для исходной ветки `bc9f39c` получена на Linux arm64 с Trivy 0.77.0. В каждом случае тест
загрузил архив через API, создал запуск `config-pilot` v1 и дождался
терминального `/report` после обработки задания воркером через RabbitMQ.
Числа относятся к одному архиву.

| Архив | expected | checked | skipped | failed | Находок | Контроль в отчёте |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Чистый Dockerfile | 1 | 1 | 0 | 0 | 0 | Сводка подтверждает проход по файлу |
| Dockerfile с USER root | 1 | 1 | 0 | 0 | 1 | DS-0002 в `containers/Dockerfile`, строка 2 |
| YAML с двумя Pod | 1 | 1 | 0 | 0 | 34 | KSV-0017 в `deploy/pods.yaml`, строки 7–10 и 18–21 |
| Terraform с локальным модулем | 2 | 1 | 0 | 1 | 8 | Включая AWS-0086 в `modules/store/main.tf`, строки 1–3 |
| Dockerfile и Terraform с внешним модулем | 2 | 1 | 0 | 1 | 1 | DS-0002 в Dockerfile и причина `module_external` для неполного прохода |

Все пять запусков и шагов получили `partial`. Для первых трёх архивов
проход подтверждён по каждому ожидаемому файлу. Причина ограничения —
`inline_suppressions_unobservable`: из отчёта движка невозможно установить,
какие проверки скрыты inline-комментариями. В Terraform сводка для каталога
`.` не подтверждает проверку корневого `main.tf`. В смешанном архиве
недоступный модуль оставляет пробел, а находка Dockerfile сохраняется.

В отчётах проверены версия и SHA-256 бинарника для архитектуры воркера и
привязка встроенных правил к релизу. Повтор каждого CI-запроса с тем же
ключом вернул исходный `run_id`. В ответах и логах сервисов тест искал
уникальную метку архива, характерные строки исходников, поля сырого JSON
Trivy и сообщения диагностики.

Отдельный прогон из корня поднимает временный Compose-проект со случайными
loopback-портами. После прогона тест удаляет его контейнеры, тома и теги
образов.

```sh
PROJECT_SCAN_TEST_TRIVY_DOCKER=1 uv run --locked --extra config-scan pytest \
  -o addopts= -q tests/test_project_pipeline_trivy_live.py
```

## Происхождение Trivy

[Официальный релиз v0.77.0](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0).
В [trivy-release.json](trivy-release.json) указаны источник, SHA-256 списка сумм,
архивов Linux и извлечённых файлов `trivy`. Проверены подписи Sigstore списка
и каждого архива. SHA-256 архивов совпали с подписанным списком. Для бинарников
хеши вычислены после извлечения. `file` подтвердил ELF x86-64 и AArch64.
Движок распространяется под [Apache-2.0](https://github.com/aquasecurity/trivy/blob/v0.77.0/LICENSE),
встроенные проверки — под [MIT](https://github.com/aquasecurity/trivy-checks/blob/671ed08f30d4300f972f136df7b2679f5952af85/LICENSE).
Ревизия проверок по `go version -m` одинакова во всех трёх сборках.

Пример повторной проверки в отдельном временном каталоге. Сначала скачайте
из `source` перечисленные файлы и одноимённые `.sigstore.json`. Сравните
напечатанные хеши с манифестом.

```bash
set -euo pipefail
sums=trivy_0.77.0_checksums.txt
archives=(trivy_0.77.0_{Linux-64bit,Linux-ARM64,macOS-ARM64}.tar.gz)
for f in "$sums" "${archives[@]}"; do
  uvx --python 3.14 sigstore@4.6.0 verify identity --bundle "$f.sigstore.json" \
    --cert-identity https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.77.0 \
    --cert-oidc-issuer https://token.actions.githubusercontent.com "$f"
done
shasum -a 256 "$sums"
for f in "${archives[@]}"; do
  awk -v name="$f" '$2 == name' "$sums" | shasum -a 256 -c -
  tar -xzOf "$f" trivy | shasum -a 256
done
```

## Получение эталонов

Прогоны выполнены на macOS arm64. Linux-бинарники не запускались.
SHA-256 архива macOS — `83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5`,
бинарника — `eb265d494ade6a6a90dbd0af98b3443e4c8787bd3e2b6f2c7863d73b253a84b2`.

Из каталога пакета задайте `TRIVY` как абсолютный путь к проверенному
бинарнику. Пример для macOS запрещает сеть также дочерним процессам.
Не запускайте `remote` без системной изоляции сети. Отключение обновлений
не запрещает загрузку Terraform-модулей. Используйте пустой отдельный кэш,
поскольку `--skip-check-update` допускает чтение ранее скачанных проверок.
При пустом кэше Trivy пишет в stderr сообщение уровня ERROR
`Falling back to embedded checks` и использует встроенные проверки релиза.

```bash
work=$(mktemp -d)
case_name=remote
(
  cd "tests/fixtures/trivy/inputs/$case_name" || exit 1
  env -i PATH=/usr/bin:/bin HOME="$work" \
    sandbox-exec -p '(version 1)(allow default)(deny network*)' \
    "$TRIVY" config --cache-dir "$work/cache" --timeout 40s \
    --misconfig-scanners dockerfile,kubernetes,terraform \
    --skip-check-update --skip-version-check --disable-telemetry \
    --format json --ignorefile '' .
) >"$work/raw.json" 2>"$work/stderr"
echo "$?"
jq 'del(.CreatedAt,.ReportID,(..|objects|.Code))' "$work/raw.json" >"$work/report.json"
diff -u "tests/fixtures/trivy/expected/$case_name.json" "$work/report.json"
```

Эталоны сохраняют структуру JSON и отсутствие необязательных ключей.
Удалены время, идентификатор отчёта и все блоки `Code` с исходниками и
ANSI-подсветкой. Имена и сообщения синтетические. Для реальных проектов
такой очистки недостаточно. В `Message`, путях и stderr бывают данные входа,
включая строки HCL и адрес модуля. Сырые отчёты и stderr в Git не входят.

## Наблюдения для этапов 2 и 3

Все строки таблицы дали **exit code 0** с настройками выше. Числа обозначают
`Successes / Failures`. Имена соответствуют JSON в `tests/fixtures/trivy/expected`.

| Эталон | Target и счётчики | Наблюдение |
| --- | --- | --- |
| clean | Dockerfile 27 / 0 | Есть сводка, ключ Misconfigurations отсутствует |
| bad | Dockerfile 26 / 1 | DS-0002, строка 2 |
| ignored | Dockerfile 26 / 0 | Вход bad без аргумента --ignorefile, из рабочего каталога прочитан .trivyignore |
| inline | Dockerfile 26 / 0 | Комментарий перед USER подавил DS-0002 даже с отключённым ignorefile |
| multi | pods.yaml 81 / 34 | Оба Pod в одном результате. KSV-0017 повторяется на строках 7 и 18 |
| plain | Results отсутствует | Обычный YAML |
| skipped | Results отсутствует | Вход clean с --skip-files Dockerfile |
| broken-yaml | Results отсутствует | Незакрытый список. Отдельной диагностики разбора в stderr не было |
| broken-docker | Results отсутствует | FROM без аргумента. В stderr есть Failed to parse file |
| local | . 53 / 0 и modules/store/main.tf 0 / 8 | Находки в локальном модуле, Occurrences указывает на вызов в main.tf |
| valid-tf | . 51 / 0 | Корректный блок locals без ресурсов |
| broken-tf | . 51 / 0 | Незакрытый блок HCL. В stderr есть Error parsing file |
| remote | . 51 / 0 | Внешний модуль недоступен. В stderr есть Failed to load module |

При `--exit-code 7` вход bad дал код **7** и тот же очищенный отчёт.
С `--timeout 1ns` на clean получен код **1**, пустой stdout и ошибка тайм-аута.
Команда `config` не принимает `--show-suppressed` в этой версии и возвращает **1**.

### Поля и границы интерпретации

- Корень содержит `SchemaVersion=2`, `Trivy.Version`, `ReportID`, `CreatedAt`,
  `ArtifactName="."`, `ArtifactType="filesystem"` и необязательный `Results`.
  При нуле результатов ключ опущен. Явные `[]` и `null` не наблюдались.
  Причина пропуска в JSON отсутствует. Пустой stdout не является JSON-отчётом.
- В результате есть `Target`, `Class="config"`, `Type` (dockerfile, kubernetes,
  terraform), `MisconfSummary` и необязательный массив `Misconfigurations`.
  По умолчанию в нём только `Status="FAIL"`. Флаг `--include-non-failures`
  добавляет `PASS`, сохраняя сводки. Примеры имеют суффикс `-all`.
  Для clean появились 27 записей, для bad — 26 PASS и 1 FAIL.
- У проверки наблюдались `Type`, `ID`, `Title`, `Description`, `Message`,
  `Namespace`, `Query`, `Resolution`, `Severity`, `PrimaryURL`, `References`,
  `Status`, `CauseMetadata`. В метаданных встречаются `Provider`, `Service`,
  `StartLine`, `EndLine`, `Code.Lines`, `Resource` и `Occurrences` с
  `Filename`, `Resource`, `Location`. Координаты могут отсутствовать.
  Для нескольких YAML-документов отдельного индекса документа не было.
  Пара Target и ID не уникальна.
- Оба подавления удалили FAIL без замены на PASS. Даже с флагом оба отчёта
  совпали с `ignored-all`, без DS-0002 и отметки о подавлении. Из счётчиков
  нельзя надёжно восстановить причину отсутствия проверки.
- Очищенные отчёты valid-tf, broken-tf и remote совпали, в том числе
  с флагом (51 PASS, эталон `remote-all`). Код 0, наличие Target и число
  успешных проверок **не подтверждают полноту анализа**. Для вывода о полноте
  нужны независимый учёт входов, проверка разбора и разрешения модулей.
  Отсутствие диагностики в stderr тоже не гарантирует успех.
