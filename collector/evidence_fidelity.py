"""Bounded, privacy-preserving fidelity assessment for external body representations."""
from http_normalization import normalize

MAX_BODY = 16384

def assess(body, *, key, method, headers):
    """Return only fidelity and structural evidence; never retain source text."""
    result = {"fidelity": "F0", "reason": "unavailable"}
    if not isinstance(body, str) or not body:
        return result
    if len(body) > MAX_BODY:
        return {"fidelity": "F0", "reason": "oversized"}
    try:
        raw = body.encode("utf-8", errors="strict")
    except UnicodeError:
        return {"fidelity": "F0", "reason": "invalid_unicode"}
    if len(raw) > MAX_BODY or "\ufffd" in body or any(ord(c)<32 and c not in "\t\r\n" for c in body):
        return {"fidelity": "F0", "reason": "uncertain_text"}
    result = {"fidelity": "F1", "reason": "text_representation", "length_bucket": len(raw).bit_length()}
    try:
        envelope = normalize(key=key, method=method, headers=headers, body=raw)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return result
    if envelope.get("body_state") == "parsed":
        return {"fidelity": "F2", "reason": "parsed_representation", "evidence": envelope}
    return result
