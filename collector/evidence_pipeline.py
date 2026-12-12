"""Synthetic-only evidence pipeline. No raw payload persistence or export."""
import json
import re
import sqlite3
from structural_evidence import project_structure
from semantic_evidence import project

MAX_RECORD_BYTES = 131072
MAX_RECORDS = 1000


def ingest(db, request_id, raw, key, policy="metadata"):
    if not re.fullmatch(r"[0-9a-f]{32}", request_id):
        raise ValueError("invalid request ID")
    if policy not in ("metadata", "structural", "semantic"):
        raise ValueError("unsupported evidence policy")
    if len(raw) > 16384:
        raise ValueError("payload exceeds limit")
    evidence = {"policy": policy, "schema_version": 1}
    if policy == "structural":
        evidence["projection"] = project_structure(raw, key)
    elif policy == "semantic":
        evidence["projection"] = project(raw, key)
    encoded = json.dumps(evidence, separators=(",", ":"))
    if len(encoded.encode()) > MAX_RECORD_BYTES:
        raise ValueError("evidence exceeds output limit")
    db.execute("CREATE TABLE IF NOT EXISTS evidence (request_id TEXT PRIMARY KEY, document TEXT NOT NULL)")
    with db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT count(*) FROM evidence").fetchone()[0] >= MAX_RECORDS:
            raise ValueError("evidence store full")
        db.execute("INSERT INTO evidence VALUES (?, ?)", (request_id, encoded))
    return evidence


def structural_signature(evidence):
    """Stable exact shape signature; excludes string lengths and container counts."""
    if evidence.get("policy") != "structural":
        raise ValueError("structural evidence required")
    return json.dumps([(node["path"], node["type"])
                       for node in evidence["projection"]["nodes"]], separators=(",", ":"))
