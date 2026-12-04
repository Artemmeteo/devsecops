from collections.abc import Generator
from contextlib import contextmanager
from importlib.resources import as_file, files
from pathlib import Path


@contextmanager
def open_default_bundle_root() -> Generator[Path]:
    """Provide the bundled rules as a directory for the lifetime of the context."""
    packaged = files("code_analyzer").joinpath("rules", "semgrep")
    if packaged.is_dir():
        with as_file(packaged) as root:
            yield root
        return

    # Editable installs expose src/ while the bundle lives at the project root.
    editable = Path(__file__).resolve().parents[2] / "rules" / "semgrep"
    if not editable.is_dir():
        raise ValueError("semgrep_bundle_unavailable")
    yield editable
