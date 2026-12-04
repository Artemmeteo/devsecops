from collections.abc import Iterable
from pathlib import PurePosixPath
from typing import Literal

from pydantic import TypeAdapter, ValidationError

from supply_chain_analyzer.models import RelativePath, _Model

type LockfileType = Literal["npm", "pnpm", "uv", "poetry", "cargo", "bundler"]

_PILOT: dict[str, LockfileType] = {
    "package-lock.json": "npm",
    "pnpm-lock.yaml": "pnpm",
    "uv.lock": "uv",
    "poetry.lock": "poetry",
    "Cargo.lock": "cargo",
    "Gemfile.lock": "bundler",
}
_UNSUPPORTED = frozenset(
    {
        "yarn.lock",
        "npm-shrinkwrap.json",
        "bun.lock",
        "bun.lockb",
        "Pipfile.lock",
        "pdm.lock",
        "pylock.toml",
        "pixi.lock",
        "conda-lock.yml",
        "conda-lock.yaml",
        "requirements.txt",
        "composer.lock",
        "go.sum",
        "packages.lock.json",
        "paket.lock",
        "gradle.lockfile",
        "mix.lock",
        "Podfile.lock",
        "Package.resolved",
        "Cartfile.resolved",
        "pubspec.lock",
        "conan.lock",
        "flake.lock",
        "renv.lock",
    }
)
_RELATIVE_PATH = TypeAdapter[str](RelativePath)


class LockfileInput(_Model):
    path: RelativePath
    package_type: LockfileType | None = None
    metadata_paths: tuple[RelativePath, ...] = ()
    reason_code: Literal["unsupported_format"] | None = None

    @property
    def materialization_paths(self) -> tuple[str, ...]:
        return (self.path, *self.metadata_paths) if self.package_type is not None else ()


def _relative_path(path: str) -> str:
    try:
        return _RELATIVE_PATH.validate_python(path, strict=True)
    except ValidationError:
        pass
    raise ValueError("invalid_lockfile_path")


def _unsupported(name: str) -> bool:
    return (
        name in _UNSUPPORTED
        or name.endswith((".gradle.lockfile", ".sbt.lock"))
        or (name.startswith("pylock.") and name.endswith(".toml"))
    )


def select_lockfiles(
    paths: Iterable[str], source_root: str | None = None
) -> tuple[LockfileInput, ...]:
    """Select scan inputs from an inventory of project-relative POSIX paths."""
    prefix = "" if source_root in (None, ".") else _relative_path(source_root) + "/"
    inventory = {_relative_path(path) for path in paths if path.startswith(prefix)}
    selected: list[LockfileInput] = []
    for path in sorted(inventory):
        relative = PurePosixPath(path)
        package_type = _PILOT.get(relative.name)
        if package_type is None:
            if _unsupported(relative.name):
                selected.append(LockfileInput(path=path, reason_code="unsupported_format"))
            continue
        manifest = relative.with_name("pyproject.toml").as_posix()
        metadata = (manifest,) if package_type == "poetry" and manifest in inventory else ()
        selected.append(
            LockfileInput(path=path, package_type=package_type, metadata_paths=metadata)
        )
    return tuple(selected)
