import json
from pathlib import Path

import pytest

from supply_chain_analyzer.models import ScannerFailure
from supply_chain_analyzer.sbom import CYCLONEDX, SPDX, SbomInventory, inspect_sbom

FIXTURES = Path(__file__).parent / "fixtures" / "sbom"


@pytest.mark.parametrize(
    ("filename", "media"), [("spdx.json", SPDX), ("cyclonedx.json", CYCLONEDX)]
)
def test_formats_include_all_package_identities(filename: str, media: str) -> None:
    result = inspect_sbom((FIXTURES / filename).read_bytes(), media)
    assert isinstance(result, SbomInventory)
    assert [(item.purl, item.version, item.eligible) for item in result.components] == [
        ("pkg:npm/lodash@4.17.20", "4.17.20", True),
        ("pkg:pypi/example@1.0", "1.0", True),
    ]


def test_cyclonedx_15_version_from_purl_and_unknown_version() -> None:
    raw = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {"type": "library", "name": "example", "purl": "pkg:pypi/example@1.0"},
                {
                    "type": "library",
                    "name": "widget",
                    "version": "1.*",
                    "externalReferences": [
                        {"type": "website", "url": "https://example.invalid/private-source"}
                    ],
                },
            ],
        }
    ).encode()
    report = inspect_sbom(raw, CYCLONEDX)
    assert isinstance(report, SbomInventory)
    assert report.components[0].version == "1.0"
    assert not report.components[1].eligible
    assert "private-source" not in repr(report)


@pytest.mark.parametrize(
    ("raw", "media", "code"),
    [
        (b'{"bomFormat":"CycloneDX","specVersion":"1.7"}', CYCLONEDX, "unsupported_format"),
        (b'{"spdxVersion":"SPDX-2.2"}', SPDX, "unsupported_format"),
        (b'{"spdxVersion":"SPDX-2.3"}', CYCLONEDX, "invalid_input"),
        (b'{"bomFormat":"CycloneDX","specVersion":"1.5"}', SPDX, "invalid_input"),
        (b'{"spdxVersion":"SPDX-2.3"}', SPDX, "invalid_input"),
        (
            b'{"bomFormat":"CycloneDX","specVersion":"1.5","components":null}',
            CYCLONEDX,
            "invalid_input",
        ),
        (b"private-source", SPDX, "invalid_input"),
        (b"private-source", "text/xml", "unsupported_format"),
    ],
)
def test_invalid_and_unsupported_documents_are_distinct(raw: bytes, media: str, code: str) -> None:
    failure = inspect_sbom(raw, media)
    assert isinstance(failure, ScannerFailure)
    assert failure.code == code
    assert "private-source" not in repr(failure)


def test_declared_cyclonedx_version_must_match_document() -> None:
    raw = (FIXTURES / "cyclonedx.json").read_bytes()
    assert isinstance(inspect_sbom(raw, CYCLONEDX + '; version="1.6"'), SbomInventory)
    assert inspect_sbom(raw, CYCLONEDX + "; version=1.5") == ScannerFailure(
        category="permanent", code="invalid_input"
    )
