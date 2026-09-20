class DatabaseInitializationError(RuntimeError):
    """Ошибка создания пула PostgreSQL"""


class DatabaseShutdownError(RuntimeError):
    """Ошибка закрытия пула PostgreSQL"""
