# Code Analyzer

Пакет `agenticsec-code-analyzer` для Python 3.14 содержит отбор исходников
и нормализацию результатов Semgrep CE 1.187.0.
`code_analyzer.scope.select_semgrep_sources()` принимает список `SourceFile`
из проверенного снимка, необязательный корень цели внутри проекта, языки
доверенного набора правил и `SourceLimits`.

Инвентарь отсортирован по пути относительно проекта. `selected_paths` содержит
пути для подготовки рабочего каталога. В `expected` также входят подходящие по
типу файлы без правил для их языка и файлы, превышающие лимит одного файла.
Лимиты количества и суммарного размера учитывают только `selected_paths`.
При превышении любого из них `ScopeError` отклоняет весь отбор с кодом
`too_many_files` или `workspace_too_large`.

`code_analyzer.semgrep_output.parse_semgrep_output()` проверяет JSON Semgrep.
`normalize_semgrep_output()` сверяет его с инвентарём и ID локальных правил,
возвращает нормализованные находки, покрытие и причины пропусков и ошибок.
Разбивка покрытия включает языки и исключения политики, до пяти путей на причину.
Диагностические сообщения, текст совпадений, подстановки переменных и
фрагменты исходников отбрасываются при разборе JSON.

`code_analyzer.bundle.SemgrepRuleBundle.load()` сверяет байты `bundle.json`
с `BundlePin`, проверяет версию CE, идентичность пакета и SHA-256 каждого YAML.
Проверенные файлы из `checks/` копируются в приватный каталог в порядке манифеста.
При загрузке из тех же байтов YAML читаются `metadata.shortDescription`
и первый непустой абзац `message`. Запись выбирается по точному совпадению
`id` с манифестом. Текст нормализуется, поля проверяются независимо
с пределами 160 и 1200 символов соответственно. Для подтверждённой находки
сохранившийся текст передаётся в `Finding.context` с `origin="rule_bundle"`.
Поставляемый bundle с лицензиями лежит в `rules/semgrep` и входит в wheel.
`code_analyzer.runtime_files.open_default_bundle_root()` открывает его в обычной
и editable-установке. Extra `semgrep` закрепляет CLI версии 1.187.0.

`code_analyzer.semgrep.SemgrepCliScanner` передаёт `CliRunner` абсолютный путь
Semgrep, локальные правила, рабочий каталог с отобранными файлами и лимиты.
Для `HOME`, `TMPDIR` и настроек используется отдельный каталог. `verify_version()`
сверяет вывод CLI с версией из `BundlePin`. `CliRunner` управляет запуском,
ограничением вывода и завершением процесса при отмене.

## Локальный запуск code-воркера

В корневом окружении приложения extra `code-scan` устанавливает
`agenticsec-code-analyzer` с пакетом правил. Для API достаточно установки
с `--no-dev` без `code-scan`. Semgrep устанавливается в отдельное окружение
из extra `semgrep` и [lock-файла сервиса](uv.lock).

Установите оба окружения из корня репозитория. Для Semgrep нужны wheel под
вашу платформу и Python 3.14. Lock содержит wheels для Linux amd64, Linux arm64
и macOS arm64.

```sh
repo_root=$(pwd -P)
semgrep_env="$repo_root/.local/semgrep/.venv"
uv sync --frozen --extra secret-scan --extra code-scan
UV_PROJECT_ENVIRONMENT="$semgrep_env" uv sync --project "$repo_root/services/code-analyzer" \
  --frozen --no-dev --extra semgrep --no-install-project --no-build-package semgrep
export AGENTICSEC_SEMGREP__CLI_PATH="$semgrep_env/bin/semgrep"
SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off SEMGREP_LOG_FILE=/dev/null \
  SEMGREP_SETTINGS_FILE="$repo_root/.local/semgrep/settings.yml" \
  "$AGENTICSEC_SEMGREP__CLI_PATH" --version
```

После настройки Project Scan, PostgreSQL и RabbitMQ запустите воркер из корня.
Переменные подключения и хранилища снимков описаны в [`.env.example`](../../.env.example).

```sh
export AGENTICSEC_ENABLED_PROJECT_PROFILES='[{"profile_id":"code-pilot","profile_version":1}]'
export AGENTICSEC_SEMGREP__STAGING_ROOT="$repo_root/.local/semgrep/staging"
mkdir -p "$AGENTICSEC_SEMGREP__STAGING_ROOT"
export AGENTICSEC_SEMGREP__BUNDLE_ROOT=
uv run --frozen --extra secret-scan --extra code-scan python -m agenticsec.bootstrap.project_pipeline worker --pool code
```

Пустой `AGENTICSEC_SEMGREP__BUNDLE_ROOT` использует поставляемый пакет. Для
явного выбора каталога перед запуском укажите абсолютный путь, например
`export AGENTICSEC_SEMGREP__BUNDLE_ROOT="$repo_root/services/code-analyzer/rules/semgrep"`.
В обоих случаях воркер сверяет SHA-256 манифеста и каждого правила.

Все 10 поставляемых YAML соответствуют `bundle.json`. Точные байты
`rule-tlsversion.yml` и `insecure-api-gets.yaml` восстановлены из проверенных
копий закреплённых upstream-ревизий. Источники, команды Compose, порядок
дренирования и результаты приёмки описаны в [README набора правил](rules/semgrep/README.md).

## Проверки

Из корня репозитория запустите проверки из собственного окружения и lock-файла
сервиса. Тесты вызова CLI используют fake runner и запускаются без Docker.

```sh
task code-analyzer:check
task check
uv run --frozen --extra secret-scan --extra code-scan pytest --no-cov -q \
  tests/test_semgrep_analyzer.py
```

После восстановления правил `task code-analyzer:check` прошёл 84 теста,
а `task check` — 655 тестов при покрытии 92,99%. Wheel, собранный через
`uv build --project services/code-analyzer --wheel`, загрузил все 10 правил
с закреплённым `BundlePin` после установки вне checkout. На Docker Desktop
`linux/arm64` все четыре live-теста прошли на исправленном рабочем дереве.
[Отчёт о сверке и приёмке](rules/semgrep/README.md#сверка-после-переноса-4-декабря-2026-года).
