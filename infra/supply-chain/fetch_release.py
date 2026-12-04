"""Fetch a pinned worker tool and copy only named regular archive members."""

import hashlib
import json
import os
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def install_member(bundle: tarfile.TarFile, member: tarfile.TarInfo, dest: Path) -> None:
    source = bundle.extractfile(member) if member.isfile() else None
    if source is None:
        raise SystemExit("invalid_release_member")
    with source, dest.open("xb") as output:
        shutil.copyfileobj(source, output)


def main(name: str) -> None:
    manifest = json.loads(Path("releases.json").read_bytes())
    artifact = manifest[name]["artifacts"][f"linux/{os.environ['TARGETARCH']}"]
    destination = Path("out")
    licenses = destination / "licenses"
    licenses.mkdir(parents=True, exist_ok=True)
    archive = destination / ("skopeo.apk" if name == "skopeo" else "release.tar.gz")
    url = artifact["url"]
    if not url.startswith("https://"):
        raise SystemExit("invalid_release_url")
    with (
        urllib.request.urlopen(url, timeout=120) as response,  # noqa: S310 - Pinned HTTPS origin.
        archive.open("xb") as out,
    ):
        shutil.copyfileobj(response, out)
    if sha256(archive) != artifact["archive_sha256"]:
        raise SystemExit("release_archive_digest_mismatch")

    binary = destination / name
    binary_member = "usr/bin/skopeo" if name == "skopeo" else name
    with tarfile.open(archive, ignore_zeros=True) as bundle:
        for member in bundle:
            path = member.name.removeprefix("./")
            if path == binary_member:
                install_member(bundle, member, binary)
            elif path in {"LICENSE", "NOTICE", "usr/share/licenses/skopeo/LICENSE"}:
                install_member(bundle, member, licenses / Path(path).name)
    if not binary.is_file() or sha256(binary) != artifact["binary_sha256"]:
        raise SystemExit("release_binary_digest_mismatch")
    if name != "skopeo":
        archive.unlink()


if __name__ == "__main__":
    main(sys.argv[1])
