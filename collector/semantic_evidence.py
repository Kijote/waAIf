"""Synthetic-only, schema-driven evidence projection. Not a general redactor."""
import hashlib
import hmac
import json

MAX_BYTES = 16384
ROLES = frozenset(("viewer", "editor", "administrator"))


def project(raw: bytes, key: bytes):
    if len(raw) > MAX_BYTES or len(key) < 32:
        raise ValueError("invalid evidence size or key")
    def unique(pairs):
        result = {}
        for name, value in pairs:
            if name in result:
                raise ValueError("duplicate field")
            result[name] = value
        return result
    try:
        row = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise ValueError("invalid JSON evidence") from None
    if not isinstance(row, dict):
        raise ValueError("expected JSON object")
    def identity(name):
        value = row.get(name)
        if type(value) is not int or not 0 <= value < 2**63:
            raise ValueError("invalid synthetic identity")
        return hmac.new(key, b"principal:v1:" + str(value).encode(), hashlib.sha256).hexdigest()
    actor, target = identity("actor_id"), identity("target_id")
    role = row.get("requested_role")
    if not isinstance(role, str) or role not in ROLES:
        role = "unknown"
    return {
        "schema_version": 1,
        "actor_ref": actor,
        "target_ref": target,
        "same_principal": actor == target,
        "requested_role": role,
        "unknown_field_count": len(set(row) - {"actor_id", "target_id", "requested_role"}),
    }
