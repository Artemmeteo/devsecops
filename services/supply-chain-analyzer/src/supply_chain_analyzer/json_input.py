import json


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate_field")
    return fields


def _invalid_constant(_: str) -> None:
    raise ValueError("invalid_constant")


def decode_json(raw: bytes) -> object:
    return json.loads(
        raw.decode("utf-8"), object_pairs_hook=_unique_fields, parse_constant=_invalid_constant
    )
