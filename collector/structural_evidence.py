"""Synthetic-only structural projection. No raw field names or values are emitted."""
import hashlib
import hmac
import json
import math

MAX_BYTES = 16384
MAX_DEPTH = 12
MAX_NODES = 512
KNOWN_FIELDS = frozenset(("password", "token", "authorization", "email", "secret",
                          "api_key", "cookie", "session", "name", "phone"))


def project_structure(raw: bytes, key: bytes):
    if len(raw) > MAX_BYTES or len(key) < 32:
        raise ValueError("invalid evidence size or key")

    def unique(pairs):
        obj = {}
        for name, value in pairs:
            if name in obj:
                raise ValueError("duplicate field")
            obj[name] = value
        return obj

    def reject_constant(_):
        raise ValueError("non-finite number")

    try:
        root = json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)
    except (ValueError, RecursionError):
        raise ValueError("invalid JSON") from None

    nodes = []
    def ref(name):
        return hmac.new(key, b"field:v1:" + name.encode("utf-8"), hashlib.sha256).hexdigest()

    def walk(value, path, depth):
        if depth > MAX_DEPTH or len(nodes) >= MAX_NODES:
            raise ValueError("structure exceeds limits")
        node = {"path": path}
        nodes.append(node)
        if isinstance(value, dict):
            node.update(type="object", count=len(value))
            for name, child in sorted(value.items()):
                if name.casefold() in KNOWN_FIELDS:
                    continue
                walk(child, path + [ref(name)], depth + 1)
        elif isinstance(value, list):
            node.update(type="array", count=len(value))
            for index, child in enumerate(value):
                walk(child, path + [index], depth + 1)
        elif isinstance(value, str):
            node.update(type="string", length_bucket=min(16, len(value).bit_length()))
        elif value is None:
            node["type"] = "null"
        elif type(value) is bool:
            node["type"] = "boolean"
        elif type(value) in (int, float):
            if isinstance(value, float) and not math.isfinite(value):
                raise ValueError("non-finite number")
            node["type"] = "number"
        else:
            raise ValueError("unsupported value")
    try:
        walk(root, [], 0)
    except UnicodeError:
        raise ValueError("invalid field encoding") from None
    return {"schema_version": 1, "nodes": nodes}
