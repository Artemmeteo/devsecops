"""Инициализация AgenticSec"""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("agenticsec")
except PackageNotFoundError:
    __version__ = "0.0.0+local"

__all__ = ["__version__"]
