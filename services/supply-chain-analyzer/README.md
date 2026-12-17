# Supply Chain Analyzer

`agenticsec-supply-chain-analyzer` 0.1.0 определяет контракты статического
анализа зависимостей для Python 3.14. Пакет собирается отдельно от основного API.

## Контракты

`LockfileScanner`, `SbomScanner` и `ImageScanner` принимают проверенные локальные
входы. Вызывающая сторона проверяет тип артефакта, границы рабочего каталога
и доступ через симлинки перед вызовом. Образ передаётся как `VerifiedLayout`,
полученный после проверки локального OCI layout.

`CliRunner` получает аргументы, проверенный рабочий каталог и явные лимиты
времени, stdout и stderr. SupplyChainCliRunner запускает доверенный сканер без shell
и сети, с отдельным окружением и ограниченным доступом к данным. Анализируемые
сборки, установщики, скрипты и контейнеры не запускаются. Байты `CliResult`
предназначены для нормализации внутри адаптера и исключены из `repr` и сериализации.

`ScanCoverage` учитывает одну единицу измерения на отчёт. Выполняется
`expected = checked + skipped + failed`. Пропущенные и неуспешные единицы требуют
стабильных `reason_codes`. Адаптер подтверждает `checked` по данным инструмента.

| Outcome | Условие |
| --- | --- |
| `completed` | Подтверждена проверка всех ожидаемых единиц и есть хотя бы одна такая единица. Находок может не быть. |
| `partial` | Покрытие неполное. Подтверждена проверенная единица, часть анализа образа или находка. |
| `skipped` | Целей нет (`no_targets`) или все обнаруженные цели пропущены с указанием причин. |
| `failed` | Проверенные единицы и подтверждённые находки отсутствуют, причина указана в покрытии. |

`ScannerFailure` возвращается, когда адаптеру нечего предоставить в виде отчёта.
Модель содержит категорию (`permanent` или `temporary`) и стабильный код. Ошибки
разбора и запуска преобразуются на границе адаптера без включения сырых данных.

`PackageVulnerability` хранит подтверждённые идентификатор, серьёзность, имя
пакета и установленную версию. Неизвестные опциональные поля остаются пустыми.
Путь lockfile передаётся относительно корня проекта в формате POSIX. Digest слоя
принимается в каноническом формате SHA-256, SHA-512 или BLAKE3. Для purl
разрешены координаты пакета и квалификаторы `arch`, `classifier`, `distro`,
`epoch`, `os`, `type`. [OCI Content Descriptors](https://github.com/opencontainers/image-spec/blob/main/descriptor.md#digests),
[PURL qualifiers](https://www.packageurl.org/docs/purl/common-qualifiers.html)

Trivy передаёт заголовок и описание advisory, Grype — описание. Парсеры
нормализуют переносы строк и пробелы, независимо пропуская недопустимые поля.
При объединении дублей каждое поле сохраняется, если у него ровно один
непустой вариант. Проектный адаптер передаёт имеющийся текст в
`Finding.context` с `origin="scanner_advisory"`.

## Сканирование lockfiles

Пилот подтверждён статическими прогонами Trivy v0.77.0 с базой уязвимостей
во временном кэше. В `tests/fixtures/lockfiles` лежат синтетические входы и
выдержки фактических JSON с инвентарём и выбранными advisory.

| Lockfile | Проверенная форма | Соседние метаданные |
| --- | --- | --- |
| `package-lock.json` | npm, `lockfileVersion: 3` | Для поиска уязвимостей достаточно lockfile. |
| `pnpm-lock.yaml` | pnpm, `lockfileVersion: 9.0` | Для проверенной формы достаточно lockfile. |
| `uv.lock` | `version = 1`, `revision = 3` | Для поиска уязвимостей достаточно lockfile. |
| `poetry.lock` | `lock-version = "2.1"` | Соседний `pyproject.toml`, если он есть в инвентаре, нужен Trivy для графа прямых зависимостей. Поиск уязвимостей выполняется и по одному lockfile. |
| `Cargo.lock` | `version = 4` | Для поиска уязвимостей достаточно lockfile. |
| `Gemfile.lock` | Bundler 2.5.6 | Для поиска уязвимостей достаточно lockfile. |

`select_lockfiles(paths, source_root)` принимает инвентарь относительных POSIX-путей.
`source_root` ограничивает выбор подкаталогом. Пути в результате остаются относительно
корня проекта. Для материализации передаются `materialization_paths` выбранных записей.
Записи о распознанных форматах вне пилота, например `yarn.lock`, `bun.lockb`,
`Pipfile.lock` и `go.sum`, сохраняются в списке кандидатов с кодом `unsupported_format`.

`TrivyLockfileScanner.scan(root, lockfiles)` получает точные пути кандидатов и выбранных
метаданных. Для каждого lockfile создаётся отдельный временный каталог с его
относительным путём и разрешёнными соседними метаданными. `.trivyignore`, `trivy.yaml`,
`.npmrc`, `pnpm-workspace.yaml` и прочие настройки проекта исключаются из этой копии.
Настройки адаптера задают абсолютные пути к доверенному Trivy, подготовленному кэшу
и каталогу временных копий, лимиты CLI и суммарный размер lockfile с метаданными.

Сканирование использует `vuln`, `--list-all-pkgs`, `--offline-scan` и
`--include-dev-deps=true`. На фикстурах npm, pnpm, uv и Poetry последний флаг добавил
dev-зависимости в инвентарь. Cargo и Bundler возвращают инвентарь в классификации,
которую Trivy извлекает из lockfile. Обновления, телеметрия и загрузка проектной конфигурации
и игнор-файлов отключены. Сеть и окружение дочернего процесса ограничивает `CliRunner`.

Покрытие подтверждает ровно одна запись `lang-pkgs` с ожидаемыми `Target`, `Type`
и переданным `Packages`. Инвентарь должен подтверждать пакеты из находок.
Пустые и сломанные lockfiles могут дать код выхода `0` и отсутствующий `Results`.
Такие цели учитываются с `unconfirmed_unit`. При неполном покрытии сохраняются
находки с подтверждённой привязкой к ожидаемому файлу. [Описание Poetry и uv в Trivy v0.77.0](https://github.com/aquasecurity/trivy/blob/v0.77.0/docs/guide/coverage/language/python.md)

Trivy может вернуть диапазоны Ruby advisory в `FixedVersion`. Такая находка
сохраняется, а `fixed_versions` содержит только конкретные версии из отчёта.

## Сканирование SBOM

`inspect_sbom(raw, media_type)` принимает SPDX 2.3 JSON (`application/spdx+json`)
и CycloneDX 1.5/1.6 JSON (`application/vnd.cyclonedx+json`). Пределы входа составляют
16 МиБ и 20 000 компонентов. Проверяются заголовок и поля инвентаря, включая вложенные
компоненты. Внешние ссылки не загружаются.

`GrypeSbomScanner` использует Grype v0.122.1, приватную копию документа, транспорт
`sbom:`, отдельную конфигурацию и подготовленную локальную БД с предельным возрастом
120 часов. Runner предоставляет чистое окружение без пользовательских переопределений
Grype и ограничивает запись временных результатов приватным временным каталогом.

Один вызов с `-o json -o cyclonedx-json=inventory.json` возвращает совпадения и
инвентарь CycloneDX 1.7. Адаптер проверяет версию, источник JSON и точное соответствие
импорту. Единица покрытия — идентичность пакета. Для отсутствующих в инвентаре
или неподдерживаемых компонентов отчёт содержит `sbom_coverage_unverified`.
Без инвентаря сохраняются сопоставленные находки, а счётчик проверенных пакетов равен нулю.

## Доступ к registry

`resolve_manifest(request, grants, fetcher)` проверяет разрешение проекта до первого
чтения. Имя имеет форму `registry.example[:port]/team/repository@sha256:<64 hex>`.
Допускается явный префикс `https://`. Разрешение действует для самого
`repository_prefix` и его потомков по сегментам. Адаптер `ImageFetcher`
получает настройки TLS и credentials конкретного registry при сборке воркера.

Для OCI index и Docker manifest list вызывающая сторона задаёт OS и architecture.
Отсутствующий variant допустим при единственном совпадении. Результат сохраняет digest
запроса, digest выбранного манифеста и его дескрипторы. У прямого image manifest поле
`platform` остаётся пустым: сведения об архитектуре содержатся в конфигурационном blob.
В пилоте поддерживаются одноуровневые индексы и обычные слои образа.

`ManifestLimits` по умолчанию ограничивает каждый документ метаданных и объявленный
размер config до 4 МиБ, число дескрипторов в документе до 256, отдельный слой
до 1 ГиБ и сумму объявленных размеров слоёв до 4 ГиБ. Дочерний manifest читается
с верхней границей из его дескриптора. Верификация использует исходные байты JSON.

## Получение локального OCI layout

`SkopeoImageFetcher.fetch(request)` предоставляет `VerifiedLayout` как асинхронный
контекстный менеджер. Внутри контекста `VerifiedLayout` можно передать
`ImageScanner.scan()`. При выходе из контекста, ошибке загрузки или отмене
воркер удаляет приватный каталог задания.

Сетевой runner принимает две операции. Для чтения используется `skopeo inspect --raw`,
для переноса выбранного digest из того же репозитория — `skopeo copy --format=oci`.
В настройках воркер задаёт абсолютные пути к Skopeo, policy, registries.conf,
registries.d, приватному pull-only authfile и каталогу временных файлов.
Проверка TLS включена в обоих вызовах. Воркер предоставляет доверенные системные
CA и настройки containers/image, ограничивает исходящую сеть разрешёнными registry и
их сервисами аутентификации. Реальные полномочия pull задаются на стороне registry.
Время чтения корневого и дочернего манифестов и копирования ограничено одним дедлайном.

Квота по умолчанию составляет 5 ГиБ. Перед копированием учитываются размеры
объявленных blob. Во время работы runner контролирует размер файлов во всём каталоге
задания, включая временные, а перед выдачей пути проверяется размер готового layout.
Для жёсткого ограничения записи между опросами воркеру нужен том с дисковой квотой.
Тайм-аут получает категорию `temporary`. Ненулевой код Skopeo без подтверждённой
причины возвращает `registry_cli_exit` с категорией `permanent`.

Проверка читает config и слои по дескрипторам, хеширует слои порциями и сверяет
OS, architecture и заданный variant с config. Поля `upstream_digest` и `local_digest`
содержат digest выбранного и локального манифестов. Для OCI требуется их совпадение.
При конвертации Docker Schema 2 допускается изменение представления манифеста,
если config и каждый слой сохранили digest, размер и порядок.

## Сканирование OCI-образов

`TrivyImageScanner.scan(layout)` передаёт локальный OCI layout в Trivy v0.77.0
через `image --input .@<local_digest>`. Рабочий каталог CLI — проверенный
layout. Адаптер сверяет `ArtifactName` и `Metadata.ImageID` с локальным
манифестом и его config. Офлайн runner получает аргументы и лимиты CLI.
Для Trivy задаются отдельные настройки и чистое окружение без переменных
Skopeo. Trivy получает подготовленный локальный кэш DB.

Вызов использует только `vuln`, категории `os,library`, JSON и полный
инвентарь. Поиск удалённых SBOM, VEX, secret и misconfiguration отключён.
Покрытие пилота относится к системным пакетам и библиотекам, распознанным
Trivy. Системное покрытие требует согласованных метаданных ОС и инвентаря
`os-pkgs`. Для библиотек инвентари `lang-pkgs` сверяются со счётчиком
Trivy. Счётчик нулевых языковых целей подтверждает чистый результат этой
части даже при отсутствии строк `lang-pkgs`.

EOL, неподдержанная ОС или пробел в инвентаре дают `partial` при наличии
доказательств выполненной части анализа. Отчёт сохраняет подтверждённые
находки и содержит `expected=1, checked=0, failed=1`. При подтверждении
обеих частей возвращается `completed`, в том числе для образа без находок.
Непригодный отчёт или полный сбой дают `ScannerFailure`. В
`tests/fixtures/trivy/image-scan.json` сохранены сокращённые отчёты Trivy
v0.77.0 для синтетических OCI layout.

## Выпуск инструментов

В `runtime/releases.json` закреплены URL, версия, SHA-256 архива и распакованного
исполняемого файла для Linux amd64 и arm64. При подготовке доверенного окружения
проверьте архив до распаковки. Воркер проверяет бинарник до первого запуска и
сверяет вывод `--version`. Другие платформы отклоняются. Trivy 0.77.0 и Grype
0.122.1 взяты из upstream releases. Skopeo 1.25.2 поставляется в Alpine edge
community как `1.25.2-r0` (путь в APK — `usr/bin/skopeo`). Для него нужны musl,
libgpgme, libsqlite3 и их зависимости в доверенном образе. Пакеты edge сменяются,
поэтому сохраняйте проверенные APK в архиве релиза.
[Trivy](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0),
[Grype](https://github.com/anchore/grype/releases/tag/v0.122.1),
[Skopeo](https://github.com/podman-container-tools/skopeo/releases/tag/v1.25.2),
[Alpine aports](https://gitlab.alpinelinux.org/alpine/aports/-/tree/7621868966fadf0ef665c9d79ea6b2c10b2e1af4/community/skopeo).

Все три движка распространяются по Apache-2.0. При распространении включите
лицензии, применимые уведомления NOTICE и сведения об изменениях. У зависимостей
и источников данных свои условия. В частности, Trivy DB объединяет advisory
дистрибутивов и языковых экосистем, Java DB индексирует Maven Central для
идентификации JAR, Grype DB собирает фиды через Vunnel, включая NVD и GHSA.
До публикации копии DB проверьте условия используемых фидов.
[Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0),
[Trivy DB](https://github.com/aquasecurity/trivy-db),
[Trivy Java DB](https://github.com/aquasecurity/trivy-java-db),
[Grype DB](https://github.com/anchore/grype-db),
[Vunnel](https://github.com/anchore/vunnel).

## Офлайн-воркер

В Linux соберите доверенный launcher с заголовками ядра и libseccomp.
Зафиксируйте SHA-256 готового файла в настройках выпуска.

```sh
cc -O2 -Wall -Werror runtime/offline.c -lseccomp -o "$BIN/offline"
sha256sum "$BIN/offline"
```

`prepare_dependencies_worker` требует Trivy vuln и Grype, `prepare_image_worker`
требует Trivy vuln и Java. Перед приёмом заданий обе функции проверяют доступность
workspace, квоту scratch, бинарники, выпуск DB и запуск в sandbox. Перед каждым
запуском повторяется проверка возраста. Один воркер использует один неизменяемый
каталог выпуска. Для обновления подготовьте новый каталог и перезапустите воркер.
Публикуйте только завершённые выпуски. Старый каталог должен оставаться
неизменным на хосте до завершения всех его заданий.

Подключите runtime, бинарники, launcher и DB read-only. Используйте отдельные
приватные каталоги 0700 для заданий и ограниченного tmpfs для scratch. Запускайте
воркер без привилегий и capabilities. Для image нужен отдельный read-only mount
с authfile 0600 и pull-доступом. Только Skopeo получает registry, authfile и
сетевой доступ. Ограничьте egress разрешёнными registry и их сервисами
авторизации. Skopeo использует TLS, policy и настройки из runtime. Политика
docker допускает перенос по digest без проверки подписи издателя. Доступ
определяют grants, целостность проверяется по digest.

Для каждого запуска Trivy и Grype launcher закрывает лишние дескрипторы, задаёт
предел размера файла и включает Landlock ABI ≥ 3 и seccomp. Перед exec проверяет
запрет создания сокета и чтения доступного воркеру контрольного файла
(в image-пуле это authfile). При сбое проверок запуск прекращается. Доступны
чтение входа, конфигурации и кэша своего движка и запись в приватный scratch.
Воркер переносит оттуда ограниченный по размеру инвентарь Grype. Для Linux
используйте файловую систему с устойчивыми inode для правил Landlock. В Docker
Desktop на macOS проверка exec потребовала тома Linux для CLI, DB и runtime.

## Docker-воркеры пилота

Запускайте команды из корня репозитория. Третья конфигурация Compose добавляет
воркеры `dependencies` и `image` и тестовый TLS registry. Обычный API-образ
собирается стадией `app`, образы воркеров — `dependencies-worker` и
`image-worker`. На `linux/amd64` и `linux/arm64` сборка сверяет хэши архива и
бинарника каждого движка с `runtime/releases.json`.

```bash
compose=(docker compose -f docker-compose.yml -f compose.project-scan.yml -f compose.project-scan-supply-chain.yml)
"${compose[@]}" config --quiet
"${compose[@]}" build app project-worker-dependencies project-worker-image
export PROJECT_SUPPLY_CHAIN_LAUNCHER_SHA256="$(docker run --rm --network none \
  "${COMPOSE_PROJECT_NAME:-agenticsec}-image-worker:dev" sha256sum /opt/agenticsec/bin/offline | cut -d ' ' -f 1)"
```

Опубликуйте проверенный выпуск `bundle.json` в Linux-томе и задайте его SHA-256
в `PROJECT_SUPPLY_CHAIN_DEPENDENCIES_DB_SHA256` и `PROJECT_SUPPLY_CHAIN_IMAGE_DB_SHA256`.
Внешние тома по умолчанию называются `agenticsec-supply-chain-dependencies-db`
и `agenticsec-supply-chain-image-db`. Файлы должны быть доступны UID 10001.
Для общего выпуска со всеми тремя DB можно указать одно имя тома в обеих
переменных `PROJECT_SUPPLY_CHAIN_*_DB_VOLUME`. При публикации следующего выпуска
используйте новый том и digest. См. подготовку тестового выпуска ниже.

В `agenticsec-supply-chain-auth` положите `auth.json` с владельцем `10001:10001`
и правами `0600`. Для закрытого стенда с анонимным pull достаточно `{"auths":{}}`.
В `PROJECT_SUPPLY_CHAIN_TLS_DIR` передайте `ca.crt` и подписанные этой CA
`server.crt` и `server.key`. Сертификат сервера должен содержать SAN
`DNS:registry.supply-chain.test`. Сохраните приватный ключ CA вне этого каталога.
Только image-воркер получает CA, authfile и `PROJECT_SUPPLY_CHAIN_REGISTRY_GRANTS`.
Для тестового проекта и репозитория задайте разрешение такого вида.

```bash
export PROJECT_SUPPLY_CHAIN_REGISTRY_GRANTS='[{"project_id":"demo","registry":"registry.supply-chain.test:5000","repository_prefix":"test"}]'
export AGENTICSEC_ENABLED_PROJECT_PROFILES='[{"profile_id":"supply-chain-pilot","profile_version":1}]'
export AGENTICSEC_PROJECT_PIPELINE__DEPENDENCIES_CAPACITY=8
export AGENTICSEC_PROJECT_PIPELINE__IMAGE_CAPACITY=4
"${compose[@]}" up -d project-worker-dependencies project-worker-image supply-chain-registry project-sender project-dlq
"${compose[@]}" exec rabbitmq rabbitmqctl list_queues -p project-scan name consumers
# После появления потребителей у project.scan.dependencies и project.scan.image
"${compose[@]}" up -d --no-deps app
```

Воркеры выполняются с UID 10001 и read-only rootfs. Снимки, выпуск DB и
authfile подключены read-only. Пул dependencies использует tmpfs `/work` 256 МиБ
для входов и `/scratch` 128 МиБ для движков. Пул image использует `/work` 128 МиБ
для Trivy и отдельный `/staging` 768 МиБ. Skopeo получает лимиты 512 МиБ на
рабочий каталог, 480 МиБ на сумму слоёв, 128 МиБ на слой, 127 слоёв плюс config
и 90 с на весь pull. Эти лимиты действуют вместе с жёсткой квотой tmpfs.

Registry слушает только в отдельной внутренней сети, использует локальное
хранилище и отключает blob-редиректы. Image-воркер подключён к этой сети и
к внутренней сети PostgreSQL/RabbitMQ. У обеих bridge-сетей режим `isolated`
и отключён IPv6. Для проверки границы сопоставьте успешный TLS-запрос к
`registry.supply-chain.test:5000/v2/` с принудительным 307 на контрольный адрес
в отдельной сети. Запрос должен получить первый ответ и завершиться ошибкой
соединения с целью редиректа. Разрешение проекта на исходный registry действует
вместе с этой сетевой границей.
[Режим `isolated` в Docker](https://docs.docker.com/engine/network/port-publishing/#gateway-modes)

Успешная регистрация обоих потребителей подтверждает прохождение startup-проб.
В image-воркере та же команда запускает Trivy через sandbox и проверяет, что
создание сокета и чтение доступного воркеру authfile блокируются перед exec.
Для отрицательной проверки запустите воркер с отдельным пустым read-only томом
вместо `/release`. Ожидается код `database_missing` и отсутствие потребителя.

## Подготовка отдельного тестового выпуска

Следующие команды выполняются на доверенной машине с сетью из каталога пакета.
Задайте абсолютный `BIN` с проверенными CLI и укажите проверенные OCI digest в
`VULN_REF` и `JAVA_REF` для репозиториев `ghcr.io/aquasecurity/trivy-db`
(схема 2) и `ghcr.io/aquasecurity/trivy-java-db` (схема 1). Формат ссылки
— `repository@sha256:<64 hex>`. Выпуск Grype v6 берётся из grype.anchore.io.
Импорт выполняйте тем же Grype, который будет работать с read-only DB.

```sh
set -eu
umask 077
export TEST_DB="$(mktemp -d)"
export VULN_REF JAVA_REF
"$BIN/trivy" image --config '' --cache-dir "$TEST_DB/trivy" --download-db-only --db-repository "${VULN_REF:?}"
"$BIN/trivy" image --config '' --cache-dir "$TEST_DB/trivy" --download-java-db-only --java-db-repository "${JAVA_REF:?}"
env -i HOME="$TEST_DB" GRYPE_DB_CACHE_DIR="$TEST_DB/grype" \
  "$BIN/grype" --config "$PWD/runtime/grype.json" db update
rm -f "$TEST_DB/grype/6/last_update_check"
uv run --locked python - <<'PY'
import hashlib, json, os, sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs
from supply_chain_analyzer.databases import (
    FILES, DatabaseEntry, DatabaseManifest, load_database_bundle, sha256_file,
    validate_database_bundle,
)

root = Path(os.environ["TEST_DB"]).resolve(strict=True)
entries = []
for name, (data, meta, schema) in FILES.items():
    metadata = json.loads((root / meta).read_bytes())
    if name == "grype":
        uri = (root / data).as_uri() + "?mode=ro&immutable=1"
        db = sqlite3.connect(uri, uri=True)
        built, = db.execute("SELECT build_timestamp FROM db_metadata").fetchone()
        db.close()
        url, query = metadata["source"].split("?", 1)
        checksum, = parse_qs(query)["checksum"]
        source = url + "#" + checksum.replace(":", "=", 1)
    else:
        built = metadata["UpdatedAt"]
        source = os.environ["JAVA_REF" if name == "trivy-java" else "VULN_REF"]
    entries.append(DatabaseEntry(
        name=name, schema_version=schema, built_at=datetime.fromisoformat(built),
        source=source, database_sha256=sha256_file(root, Path(data)),
        metadata_sha256=sha256_file(root, Path(meta)),
    ))
raw = DatabaseManifest(format_version=1, databases=tuple(entries)).model_dump_json().encode()
with (root / "bundle.json").open("xb") as f:
    f.write(raw)
digest = hashlib.sha256(raw).hexdigest()
validate_database_bundle(load_database_bundle(root, digest), tuple(FILES), timedelta(days=5))
print(digest)
PY
```

`bundle.json` формата 1 содержит список DB со схемой, временем сборки UTC,
источником с digest и SHA-256 каждого файла данных и метаданных. Сверяются
оба файла каждой пары, версия и исходное время сборки. Имена файлов фиксированы
в `databases.FILES`. Пропущенные обязательные DB, неизвестные файлы, симлинки,
будущее время и превышение заданного возраста блокируют обработку. В боевой среде
SHA-256 манифеста передаёт доверенный издатель через настройки воркера.

Для live-теста подключите тестовый выпуск read-only. В отдельном JSON задайте
настройки ниже, заменив оба заполнителя на 64 hex-символа. Используйте тестовый
authfile с содержимым `{"auths":{}}`. Тест выполняет только локальные операции.

```json
{
  "workspace": "/jobs",
  "scratch_root": "/scratch",
  "max_scratch_bytes": 268435456,
  "binary_dir": "/engines",
  "launcher": "/engines/offline",
  "launcher_sha256": "<SHA-256 launcher>",
  "database_root": "/test-release",
  "database_manifest_sha256": "<SHA-256 bundle.json>",
  "max_age": "P5D",
  "limits": {"timeout_seconds": 120, "max_stdout_bytes": 16777216, "max_stderr_bytes": 65536}
}
```

Из корня репозитория выполните проверку с явно заданными тестовыми путями.

```sh
SUPPLY_CHAIN_TEST_SETTINGS=/test/settings.json SUPPLY_CHAIN_TEST_AUTHFILE=/auth/auth.json \
  uv run --locked --extra supply-chain-scan pytest --no-cov tests/test_supply_chain_runtime.py
```

## Проверки

Из корня репозитория выполните `task supply-chain:check`. Команда
`task supply-chain:config` проверяет сводную конфигурацию Compose.

Команды выполняются из каталога `services/supply-chain-analyzer`.

```sh
uv lock --check
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked ty check
uv run --locked pytest tests
uv build
```

### Сквозной Docker-тест профиля supply-chain-pilot в исходной ветке 516ac86

Из корня репозитория запустите отдельный набор. Укажите каталог выпуска с
`bundle.json` и тремя DB, а также каталог тестовых TLS-сертификатов, описанный
выше. Fixture копирует выпуск в отдельный Linux-том, монтирует его read-only
и ждёт появления потребителя в каждой из двух очередей. Для выпуска от
4 декабря требуется около 7 ГиБ свободного места в Docker.

```bash
PROJECT_SCAN_TEST_SUPPLY_CHAIN_DOCKER=1 \
SUPPLY_TEST_RELEASE=/path/to/test-release \
PROJECT_SUPPLY_CHAIN_TLS_DIR=/path/to/test-tls \
uv run --locked --extra secret-scan --extra supply-chain-scan pytest --no-cov -q tests/test_project_pipeline_supply_chain_live.py -k 'not project_analysis'
```

Digest выпуска в контрольном прогоне —
`e34ca61332e01c5672bb21c40efbd6881ecd30b7598e319db296e17a381bc01e`.
Он фиксирует Trivy vulnerability и Java DB от 4 декабря 2026 года и Grype DB
от 3 декабря. Для повторного прогона после истечения пяти суток подготовьте
свежий проверенный выпуск и передайте SHA-256 издателя в `SUPPLY_TEST_DB_SHA256`.
Тест сверяет версии и SHA-256 баз и бинарников с provenance в API.

Ссылки на образы контрольного прогона и digest синтетических манифестов заданы
в `tests/test_project_pipeline_supply_chain_live.py`. Для другой сборки укажите
локально доступные `SUPPLY_TEST_API`, `SUPPLY_TEST_DEPENDENCIES` и
`SUPPLY_TEST_IMAGE` в формате `repository@sha256:…`, а также соответствующий
`SUPPLY_TEST_LAUNCHER_SHA256`. PostgreSQL, RabbitMQ и registry закреплены в
`tests/fixtures/supply_chain_live/compose.yml`. Тест получает случайное имя
Compose-проекта и выделенные loopback-порты. После прогона он удаляет свои
контейнеры, сети и тома. Синтетические образы состоят из метаданных пакетов
и публикуются по digest без запуска контейнеров из этих образов.

Стенд 4 декабря 2026 года работал на Docker Engine 29.9.2, Compose 5.6.1,
`linux/arm64`, Python 3.14.10, PostgreSQL 17.11, RabbitMQ 4.1.8 и registry
3.0.0. Движки — Trivy 0.77.0, Grype 0.122.1 и Skopeo 1.25.2.

| Вход или событие | Проверка в API и отчёте |
|---|---|
| npm + Cargo + неподдерживаемый Yarn | `partial`, подтверждены 2 из 3 файлов, для Yarn указан `unsupported_format`. Находка lodash связана с вложенным `package-lock.json`. Отсутствующие SBOM и образ отражены двумя optional omissions. |
| Чистый npm lockfile | `completed`, проверен 1 из 1 файла, находок 0. Повтор CI-запроса возвращает исходный `run_id`. Повторная публикация в RabbitMQ и последующее задание в той же очереди оставляют исходный отчёт и одну попытку в PostgreSQL. |
| SPDX 2.3 и CycloneDX 1.6 в одном снимке | Два результата Grype с разными SHA-256 входов и идентификаторами целей. Для каждого документа проверены 2/2 компонента и находка для `pkg:npm/lodash@4.17.20` по advisory GHSA-35jh-r3h4-6jhm или CVE-2021-23337. |
| Индекс OCI с amd64 и arm64 | Запрошен `linux/arm64`. Цель отчёта содержит digest индекса, а upstream и local manifest digest совпадают с закреплённым дочерним arm64 manifest. Покрытие образа 1/1, подтверждены находки для Debian libssl3 и Java log4j-core. |
| Docker Schema 2 | Проверены исходный Docker digest и отдельный ожидаемый digest после преобразования в OCI. Находки обоих типов пакетов сохранены. |
| Запрещённый репозиторий и отсутствующая платформа | Тот же доступный manifest в репозитории вне grant и запрос `linux/s390x` для двухплатформенного индекса дают `image_fetch_failed`. Чистая проверка lockfile завершена, итог запуска — `partial`. |

Во всех сценариях идентификаторы целей сверены со статусом запуска, а идентификаторы
итоговой попытки и результата — с записью PostgreSQL. В ответах API и обоих потоках
логов сервисов проверены контрольные маркеры исходника, authfile и сырых отчётов.
TTL очередей на этом стенде составляет 300 секунд, чтобы два SBOM успевали пройти
через один потребитель dependencies.

| Команда | Результат контрольного прогона |
|---|---|
| `task supply-chain:check` | Ruff, форматирование и ty прошли. В каталоге тестов пакета прошёл 231 тест. |
| `task check` | 639 прошли, 55 пропущены, покрытие с учётом ветвлений 92,06 %. |
| Отдельный Docker-прогон supply-chain | 7 прошли за 152,82 с, пропусков 0. |
| Отдельный Docker-прогон foundation-smoke | 6 прошли за 34,75 с, пропусков 0. |

В обычном `task check` отключены три opt-in набора. Это 40 проверок отдельного
кластера PostgreSQL (`PROJECT_RUNS_TEST_POSTGRES`), 6 проверок foundation
(`PROJECT_SCAN_TEST_DOCKER`) и 7 проверок supply-chain
(`PROJECT_SCAN_TEST_SUPPLY_CHAIN_DOCKER`). Ещё две проверки локального runtime
требуют ядро Linux с Landlock и seccomp, тогда как основной pytest работал на macOS.
Совместный прогон с Semgrep и Trivy Config отложен до отдельной команды.
