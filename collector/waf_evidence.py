"""Extract minimal WAF evidence from synthetic ModSecurity JSON audit records."""
import json
import re


def extract(row):
    tx = row.get("transaction", {})
    headers = tx.get("request", {}).get("headers", {})
    ids = [v for k, v in headers.items() if k.lower() == "x-request-id"]
    if len(ids) != 1 or not isinstance(ids[0], str) or not re.fullmatch(r"[0-9a-f]{32}", ids[0]):
        return None
    rules = set()
    for message in tx.get("messages", []):
        rule = str(message.get("details", {}).get("ruleId", ""))
        if re.fullmatch(r"[0-9]{1,12}", rule):
            rules.add(rule)
    return {"request_id": ids[0], "rule_ids": sorted(rules)}


def join(access, audit):
    """Return only matched minimal records; reject ambiguous or missing matches."""
    index = {}
    for row in audit:
        evidence = extract(row)
        if evidence is None:
            continue
        key = evidence["request_id"]
        if key in index:
            raise ValueError("duplicate WAF correlation ID")
        index[key] = evidence
    seen = set()
    for row in access:
        key = row["request_id"]
        if key in seen or key not in index:
            raise ValueError("duplicate or missing HTTP correlation ID")
        seen.add(key)
        yield {"request_id": key, "status": row["status"], "rule_ids": index[key]["rule_ids"]}
