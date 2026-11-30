"""Deliberately narrow v1 fixture contracts; no remote input is supported."""
import hashlib
import math
import json
from datetime import datetime
from pathlib import Path

MAX_INPUT_BYTES = 64 * 1024 * 1024


class ContractError(ValueError):
    pass


MAX_DEPTH = 32
MAX_INT_DIGITS = 64


def canonical(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ContractError(f"value cannot be serialized canonically: {exc}") from exc


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ContractError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _bad_constant(value):
    raise ContractError(f"invalid JSON constant: {value}")


def _finite_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ContractError("non-finite JSON number")
    return value


def _bounded_int(text):
    if len(text.lstrip("-")) > MAX_INT_DIGITS:
        raise ContractError("JSON integer literal too long")
    return int(text)


def _check_depth(value):
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, (dict, list)):
            if depth > MAX_DEPTH:
                raise ContractError("input nesting too deep")
            children = item.values() if isinstance(item, dict) else item
            stack.extend((child, depth + 1) for child in children)


def loads(raw, limit=MAX_INPUT_BYTES):
    """Strict bounded UTF-8 JSON (protocol v2, review R-03).

    Rejected as ContractError: oversize input, non-UTF-8 or BOM-prefixed bytes,
    duplicate keys, NaN/Infinity literals, overflowing floats, integer literals
    over MAX_INT_DIGITS digits and nesting deeper than MAX_DEPTH.
    """
    if len(raw) > limit:
        raise ContractError("input exceeds size limit")
    if isinstance(raw, (bytes, bytearray)):
        if raw.startswith(b"\xef\xbb\xbf"):
            raise ContractError("byte order mark not allowed")
        try:
            raw = bytes(raw).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ContractError(f"input is not valid UTF-8: {exc}") from exc
    try:
        value = json.loads(raw, object_pairs_hook=_unique, parse_constant=_bad_constant,
                           parse_float=_finite_float, parse_int=_bounded_int)
    except ContractError:
        raise
    except RecursionError as exc:
        raise ContractError("input nesting too deep") from exc
    except (ValueError, UnicodeError) as exc:  # includes JSONDecodeError
        raise ContractError(f"invalid JSON: {exc}") from exc
    _check_depth(value)
    return value


def load(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_INPUT_BYTES + 1)
    return loads(raw)


def fields(obj, required, optional=()):
    if not isinstance(obj, dict):
        raise ContractError("expected object")
    missing = set(required) - obj.keys()
    extra = obj.keys() - set(required) - set(optional)
    if missing or extra:
        raise ContractError(f"missing fields {sorted(missing)}; unknown fields {sorted(extra)}")


def string(value, name):
    if not isinstance(value, str) or not value.strip() or len(value) > 512 or "\x00" in value:
        raise ContractError(f"invalid {name}")


def number(value, name):
    if type(value) is not int or not 1 <= value <= 2**63 - 1:
        raise ContractError(f"{name} must be a positive SQLite integer")


def boolean(value, name, nullable=False):
    if type(value) is not bool and not (nullable and value is None):
        raise ContractError(f"invalid {name}")


def timestamp(value):
    string(value, "timestamp")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ContractError("invalid observation timestamp") from exc
    if parsed.utcoffset() is None:
        raise ContractError("timestamp must contain a timezone")


def envelope(obj, keys):
    fields(obj, ("schema_version", *keys))
    if type(obj["schema_version"]) is not int or obj["schema_version"] != 1:
        raise ContractError("unsupported schema version")
