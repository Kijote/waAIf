"""Untrusted source-derived parameters, separate from wire evidence."""
import hashlib
import re
from structural_evidence import project_structure

def parameter_projection(value, key):
    if not isinstance(value, str):
        return "unavailable", None
    try:
        raw = value.encode("utf-8")
        projection = project_structure(raw, key)
        return "parsed", projection
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return "invalid", None

def digest_status(value, expected):
    if not isinstance(value, str) or not isinstance(expected, str):
        return "unavailable"
    if not re.fullmatch(r"[0-9a-fA-F]{40}", expected):
        return "invalid_digest"
    try:
        raw = value.encode("utf-8")
    except UnicodeError:
        return "invalid_text"
    if len(raw)>65536:
        return "oversized"
    return "representation_match" if hashlib.sha1(raw).hexdigest()==expected.lower() else "representation_mismatch"
