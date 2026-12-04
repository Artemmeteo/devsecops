import json
import pickle


def decode_pickle(data: bytes) -> object:
    return pickle.loads(data)  # noqa: S301 -- static Semgrep fixture


def decode_json(data: bytes) -> object:
    return json.loads(data)
