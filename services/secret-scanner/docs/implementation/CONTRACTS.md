# Контракты этапа 1

Все пути ниже указаны относительно корня репозитория. Исполняемые определения:

- `services/secret-scanner/src/secret_scanner/domain/models.py` — domain models;
- `domain/coordinates.py` — проверяемая семантика координат;
- `domain/bundle.py` — manifest inference bundle;
- `application/ports/scanning.py`, `application/ports/registry.py` — protocols;
- `presentation/http/dto.py` — отдельные HTTP DTO и безопасный parser;
- `docs/implementation/process.openapi.json` — будущий `/process`, OpenAPI 3.1;
- `docs/implementation/bundle.schema.json` — JSON Schema manifest.

## HTTP: будущий POST /process

Маршрут **ещё не установлен** в ASGI-приложение. Документ описывает обязательства этапа 4.
Content-Type: application/json. Request:

```json
{"request_id":"request-001","revision":"optional-commit","files":[{"path":"src/example.py","content":"source text"}]}
```

`request_id`: 1–128 ASCII букв/цифр/`_.-`, первый символ — буква/цифра.
`revision`: необязательная строка до 128 символов. 1–100 уникальных files,
до 262144 UTF-8 bytes на файл и 2097152 суммарно. Raw JSON body ceiling 13000000
bytes учитывает JSON escaping; этап 4 обязан ограничивать поток **до** его накопления.
Parser проверяет уже полученные bytes. `extra=forbid` на каждом уровне.

Path: непустой относительный POSIX path до 1024 символов. Запрещены абсолютные
пути, пустые/`.`/`..` segments, обратная косая черта, двоеточие и Unicode control/
format/surrogate characters. Никакой нормализации или файлового I/O по этим путям.
Регистр и Unicode spelling сохраняются; `a` и `A` различны. URL clone, archives,
server-side filesystem lookup и параметры таких операций отсутствуют.

Ответ ScanResult/ProcessResponseDTO: request_id, status, findings, coverage.files,
warnings, duration_ms, backend. Backend содержит name/version и хотя бы model или
rules_version; это фактически использованные компоненты, а не желаемый alias.
ModelIdentity: name, конкретная числовая version, run_id, optional bundle_sha256.
После скачивания bundle_sha256 заполнен SHA-256 manifest bytes.

Каждый входной path обязан иметь одну запись coverage: scanned, skipped либо failed.
Последние два требуют reason: unsupported_type/binary_content/resource_limit/
backend_error/timeout. `completed` — все scanned, `partial` — хотя бы один scanned
и хотя бы один не scanned, `failed` — ни одного scanned. При partial/failed
обязателен warning `incomplete_scan`. Finding разрешён только для scanned path.
ScanService сверяет request_id, полный набор coverage paths и границы spans с запросом.

- HTTP 200: completed или partial; клиент обязан читать status/coverage.
- HTTP 503: failed ScanResult при известной identity/coverage, иначе ErrorDTO `scan_unavailable`.
- HTTP 413: превышение предела raw body; HTTP 422: остальные ошибки входа/лимитов.
- HTTP 500: ErrorDTO `internal_error`.

ErrorDTO содержит только `code` и фиксированное `message`. Не включать `input`,
`ctx`, loc (ключи тоже могут содержать секрет), exception text, body или traceback.
`parse_process_request()` и `load_settings()` подавляют цепочки исходных исключений.
`hide_input_in_errors=True` защищает текст стандартных Pydantic ошибок, но **не делает
errors()/json() безопасными**: нельзя отправлять или логировать их. ASGI handlers
возвращают только ErrorDTO. Container отключает access logs и traceback error logging;
этап 4 должен внедрить журналирование только разрешённых метаданных, без request body.

## Finding и таксономия

Finding: path, span, secret_type, decision_source, decision, optional score,
reason_codes, redacted_value=`[REDACTED]`, fingerprint, validity_status=`not_checked`.
Полная редакция без префикса, суффикса и длины. Fingerprint:
`hmac-sha256:<key_id>:<hex>`, HMAC-SHA256 от domain separator
`agenticsec-secret-v1\0` + точных UTF-8 bytes значения, без normalizing/trimming.
Ключ не менее 32 bytes, отдельный от storage credentials. Rotation меняет key_id
и fingerprints. Политика не раскрывает ключ через repr. Это корреляция точного
значения между файлами; доступ к fingerprints всё равно следует ограничивать.

Классы: non_secret/password/api_token/private_key/other_secret.
`CandidatePrediction.p_secret` — сумма всех положительных probabilities;
распределение уникально по классам, сумма равна 1 с допуском 1e-6, NaN/Inf запрещены.
B0 может иметь binary mapping non_secret/other_secret; полноценный multiclass
подтверждается на данных этапа 2. Unknown представлен decision=`needs_review`,
а не отрицательным или шестым классом. Finding не имеет non_secret типа.
Placeholder/external_reference/public_identifier/hash_or_checksum — reason_codes,
не дополнительные классы и не автоматическое доказательство отрицательного решения.
Scorer обязан применять thresholds из manifest; это не проверка credential validity.

## Координаты

Строка и колонка начинаются с **1**, начало включено, конец исключён: `[start,end)`.
Колонки считают Unicode code points, не UTF-8 bytes, UTF-16 units или graphemes.
Разделитель строк — LF. CR в CRLF остаётся code point предыдущей строки.
Нормализации исходного текста нет; tab — один code point. Последняя пустая строка
после LF существует. Колонка `len(line)+1` допустима как граница. Пустые и обратные
spans запрещены; многострочные разрешены.

Например, в `я🙂\r\nλé\n` span (1,2)–(2,3) выбирает `🙂\r\nλe`.
Combining acute accent — отдельный code point. Adapters byte/UTF-16/regex offsets
обязаны переводить их в эти координаты исходного текста. `span_offsets()` проверяет
bounds и даёт Python slice offsets. Mapping после preprocessing — задача extractor.

## Ports и execution

| Protocol | Метод | Режим |
|---|---|---|
| SecretScanClient | scan(ScanRequest) → ScanResult | async |
| ScannerBackend | scan(ScanRequest) → ScanResult | blocking |
| CandidateExtractor | extract(SourceFile) → tuple[Candidate,...] | blocking |
| FeatureExtractor | feature_order; extract(candidates) → rows | blocking |
| ContextEncoder | encode(candidates) → rows | blocking |
| CandidateScorer | score(candidates, features, optional embeddings) → predictions | blocking |
| ModelRegistry | resolve(name, exactly one version/alias) → ResolvedModel | blocking I/O |
| ModelLoader | download(ResolvedModel, destination) → DownloadedBundle | blocking I/O |

Rows сохраняют порядок candidates; длины и размерности должны проверяться pipeline
этапа 2/3. Feature rows следуют feature_order; embedding coordinates следуют encoder.
При объединении гибрида handcrafted features идут перед embedding coordinates.
Каждый prediction связан candidate_id. Protocols не подменяют runtime shape checks.

Клиентский контракт пока живёт в `application/ports/scanning.py` отдельного пакета.
Domain + application импортируются без extra dependencies. HTTP client и перенос
контракта в отдельный shared package (если потребуется backend) — этап 4.
LocalSecretScanClient использует asyncio.to_thread(ScanService.execute), сервис
сериализует backend calls lock-ом. Cancellation await не убивает уже работающий
поток; deadline, bounded admission queue и process isolation — этап 4.

## Bundle manifest schema 1.0

Один внешний контракт для b0/hybrid. Все компоненты перечислены по относительным
paths с SHA-256 и format, роли extractor/rules/features/scorer/encoder/tokenizer/
calibration. Несколько файлов одной роли допустимы (например shards); paths уникальны.
Минимально нужны extractor и scorer; feature_order требует features component;
hybrid требует непустые features и encoder identity. Encoder требует encoder и
tokenizer components, model/tokenizer IDs и immutable 40-hex revisions, pooling и dimension.

Manifest содержит feature_schema_version и ordered feature names/dtypes, ordered
label→taxonomy mapping, thresholds.non_secret_max < thresholds.secret_min,
extractor/rules versions, preprocessing policy/version, pinned dependency versions,
timezone-aware created_at, git commit, source training/construction run ID,
dataset fingerprints и dependency lock checksum. Значения между thresholds требуют
review. B0 construction run может не содержать обучаемой модели. Manifest — метаданные,
не разрешение на исполнение pickle/code или trust_remote_code.

MLflow adapter разрешает alias один раз, затем повторно проверяет конкретную version
и run/artifact path перед download. Принимаются только run artifacts данного proxy,
без внешнего host override и произвольных HTTP/S3/file sources. Загрузчик проверяет manifest и все component
checksums, bounds относительных paths и symlinks; неописанные файлы запрещены; возвращает файлы, **не inference**.
При ошибке — RegistryError с фиксированным текстом. Частичные staging directories
не считаются bundle и могут быть удалены вызывающим кодом. Квоты больших bundle,
проверка совместимости установленных зависимостей, доверие/подпись артефактов и
конкретная загрузка pipeline добавляются на следующих этапах.
