class DatabaseInitializationError(RuntimeError):
    """PostgreSQL pool creation error"""


class DatabaseShutdownError(RuntimeError):
    """PostgreSQL pool shutdown error"""
