# ruff: noqa: TRY301
"""Fetch pinned repository archives, select annotated files, run upstream obfuscation.

Run in a private, Git-ignored checkout. Never execute corpus source files.
Archive/member limits protect the 8 GB workstation; exclusions are recorded.
"""

import argparse
import binascii
import concurrent.futures
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any


def fetch(item: tuple[str, str], root: Path, cap: int) -> dict[str, Any]:
    key, url = item
    repo = f"{binascii.crc32(bytes.fromhex(key)):08x}"
    meta = root / "meta" / f"{repo}.csv"
    rows = list(csv.DictReader(meta.open()))
    wanted = {r["FileID"]: r["FilePath"] for r in rows}
    status = {"repo_id": repo, "commit": key[:40], "url": url, "files_expected": len(wanted)}
    receipt = root / "receipts" / f"{repo}.json"
    if receipt.exists():
        return json.loads(receipt.read_text())
    try:
        if not re.fullmatch(r"https://github.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", url):
            raise ValueError("unsupported_origin")
        address = (
            "https://codeload.github.com/"
            + url.removeprefix("https://github.com/").removesuffix(".git")
            + "/zip/"
            + key[:40]
        )
        with tempfile.TemporaryFile() as archive:
            with urllib.request.urlopen(address, timeout=60) as response:  # noqa: S310 - fixed HTTPS origin
                total = 0
                while chunk := response.read(1024 * 1024):
                    total += len(chunk)
                    if total > cap:
                        raise OverflowError
                    archive.write(chunk)
            archive.seek(0)
            files = {}
            licenses = {}
            with zipfile.ZipFile(archive) as zipped:
                for member in zipped.infolist():
                    if member.is_dir() or "/" not in member.filename:
                        continue
                    name = member.filename.split("/", 1)[1]
                    fid = hashlib.sha256(name.encode()).hexdigest()[:8]
                    is_license = "/" not in name and (
                        "licen" in name.lower() or "copying" in name.lower()
                    )
                    if fid not in wanted and not is_license:
                        continue
                    if (
                        member.file_size > 32 * 1024 * 1024
                        or (member.external_attr >> 16) & 0o170000 == 0o120000
                    ):
                        raise OverflowError
                    payload = zipped.read(member)
                    if fid in wanted:
                        if fid in files:
                            raise ValueError
                        files[fid] = payload
                    elif is_license:
                        licenses[name] = payload
            if set(files) != set(wanted):
                raise FileNotFoundError
            for fid, payload in files.items():
                dest = root / wanted[fid]
                if not dest.resolve().is_relative_to((root / "data").resolve()):
                    raise ValueError
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(payload)
            for name, payload in licenses.items():
                dest = root / "data" / repo / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(payload)
            # Isolate upstream obfuscation and suppress every upstream diagnostic.
            code = (
                "import logging; logging.disable(logging.CRITICAL); "
                "from obfuscate_creds import obfuscate_creds; obfuscate_creds("
                + repr(str(meta))
                + ',"data",0)'
            )
            subprocess.run(  # noqa: S603 - reviewed obfuscator in pinned checkout
                [sys.executable, "-c", code], cwd=root, check=True, capture_output=True, timeout=120
            )
            status.update(status="available", files=len(files), archive_bytes=total)
    except Exception as exc:  # noqa: BLE001 - sanitized acquisition status only
        # Exception type is safe; exception text/tracebacks may contain raw source values.
        status.update(status="excluded", reason=type(exc).__name__)
        import shutil

        shutil.rmtree(root / "data" / repo, ignore_errors=True)
    receipt.write_text(json.dumps(status, sort_keys=True))
    return status


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--archive-cap-mib", type=int, default=64)
    args = parser.parse_args()
    os.umask(0o077)
    root = args.checkout.resolve()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()  # noqa: S607
    if revision != "218aa1708441b2edbd006b98f143c267a16850f0":
        raise ValueError("unsupported_creddata_revision")
    (root / "receipts").mkdir(exist_ok=True)
    snapshot = json.loads((root / "snapshot.json").read_text())
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        for n, result in enumerate(
            pool.map(
                lambda item: fetch(item, root, args.archive_cap_mib * 1024 * 1024),
                sorted(snapshot.items()),
            ),
            1,
        ):
            results.append(result)
            if n % 20 == 0:
                print(
                    json.dumps(
                        {
                            "processed": n,
                            "available": sum(r["status"] == "available" for r in results),
                        }
                    ),
                    flush=True,
                )
    (root / "acquisition.json").write_text(json.dumps(results, indent=2, sort_keys=True))
    print(
        json.dumps(
            {
                "processed": len(results),
                "available": sum(r["status"] == "available" for r in results),
            }
        )
    )


if __name__ == "__main__":
    main()
