import hashlib
from pathlib import Path

from secret_scanner.domain.bundle import BundleManifest


def verify_files(directory: Path, manifest: BundleManifest) -> None:
    if directory.is_symlink() or (directory / "manifest.json").is_symlink():
        raise ValueError("bundle_symlink")
    declared = {c.path for c in manifest.components} | {"manifest.json"}
    actual = set()
    for path in directory.rglob("*"):
        if path.is_symlink() or not path.resolve().is_relative_to(directory.resolve()):
            raise ValueError("bundle_symlink")
        if path.is_file():
            actual.add(path.relative_to(directory).as_posix())
    if actual != declared:
        raise ValueError("bundle_file_set")
    if sum((directory / p).stat().st_size for p in declared) > 2_000_000_000:
        raise ValueError("bundle_size_limit")
    for component in manifest.components:
        with (directory / component.path).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != component.sha256:
                raise ValueError("bundle_checksum")
