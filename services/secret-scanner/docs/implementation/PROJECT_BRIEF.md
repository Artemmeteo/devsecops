# AgenticSec Secret Scanner — project brief

Цель: отдельный сервис обнаружения потенциальных утечек секретов с безопасными
структурированными результатами для AgenticSec. Рабочий репозиторий:
`/Users/artemmeteorolog/PycharmProjects/AgenticSec`.

## Четыре этапа

1. Основа пакета, контракты, settings, MLflow/PostgreSQL/RustFS, инфраструктурные проверки.
2. Данные, EDA, extractor и B0. Датасеты и обучение не входят в этап 1.
3. Гибридные модели, benchmark, полноценные inference bundles и Registry workflow.
4. Production `/process`, HTTP client и интеграция с AgenticSec.

Этап 1 завершает текущую работу. Агент, scanners, production inference и Airflow
не реализованы. Airflow не входит ни в зависимости, ни в Compose.

## Ограничения и архитектура

Разработка: MacBook Air M3, 8 ГБ RAM. Малые batches, один вычислительный вызов
на экземпляр ScanService. Устройства: auto/cpu/mps/cuda с явной проверкой доступности.
Docker Linux на macOS не имеет доступа к MPS. CUDA предназначена для другой машины.

Основной путь: AgenticSec → SecretScanClient → HTTP → application.
Локальный: LocalSecretScanClient → тот же ScanService. Внутри pipeline — Python,
без HTTP между extractor, feature extractor, encoder и scorer.

Зависимости: presentation/infrastructure → application → domain; bootstrap связывает
компоненты. Domain использует frozen Pydantic v2. HTTP DTO — отдельные модели.
MLflow, FastAPI и ML/scanner-библиотеки не импортируются внутренними слоями.
Backend — один из custom/credsweeper/betterleaks; загрузка всех одновременно не требуется.

## Безопасность

Вход — ограниченные файлы с относительными путями и текстом, без URL, архивов,
чтения произвольных серверных путей и сетевой проверки credentials. Координаты
и исходный текст не меняются при preprocessing; необходим обратный mapping.

Raw value/context допустимы только внутри pipeline. Выход — `[REDACTED]`, HMAC,
причины решения, покрытие, реальная версия backend/model/rules и `not_checked`.
Уверенность детектора не доказывает действительность credential. Неполное
покрытие не является доказательством отсутствия секретов. Исключение не превращается
в успешный пустой результат. Логи, ошибки и MLflow artifacts не должны содержать raw secrets.

MLflow: PostgreSQL хранит params/metrics/tags/Registry metadata; RustFS — файлы
артефактов/данных/моделей. Доступ клиентов к артефактам — только через MLflow proxy.
