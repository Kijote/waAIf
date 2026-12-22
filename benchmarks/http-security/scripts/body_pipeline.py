"""Loopback-only synthetic integration; raw audit data never printed."""
import json
import secrets
import sqlite3
import subprocess
import sys
from pathlib import Path
from urllib.request import Request, build_opener, ProxyHandler
from waf_smoke import NoRedirect

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "collector"))
from waf_evidence import extract
from evidence_pipeline import ingest, structural_signature
from behavioral import BehavioralBaseline
from structural_evidence import project_structure

COMPOSE = ["docker", "compose", "-f", "compose.yaml", "-f", "compose.waf.yaml", "-f", "compose.body.yaml"]


def main():
    expected = {}
    opener = build_opener(ProxyHandler({}), NoRedirect())
    for value in (1, 2, []):
        raw = json.dumps({"item": value, "token": "synthetic-private"}).encode()
        request = Request("http://127.0.0.1:8090/api/items", data=raw,
                          headers={"Content-Type": "application/json"})
        with opener.open(request, timeout=5) as response:
            if response.status != 204:
                raise RuntimeError("unexpected synthetic response")
            expected[response.headers["X-Request-ID"]] = raw
    output = subprocess.check_output(COMPOSE + ["logs", "--no-log-prefix", "waf"],
                                     text=True, stderr=subprocess.DEVNULL)
    captured = {}
    for line in output.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        evidence = extract(row)
        if not evidence or evidence["request_id"] not in expected:
            continue
        rid = evidence["request_id"]
        body = row["transaction"]["request"].get("body")
        if rid in captured or not isinstance(body, str) or body.encode() != expected[rid]:
            raise RuntimeError("missing, duplicate or mismatched synthetic audit body")
        captured[rid] = body.encode()
    if set(captured) != set(expected) or len(expected) != 3:
        raise RuntimeError("incomplete synthetic capture")
    key = secrets.token_bytes(32)
    with sqlite3.connect(":memory:") as db:
        baseline = BehavioralBaseline()
        for value in range(20):
            training = {"policy": "structural", "projection": project_structure(
                json.dumps({"item": value, "token": "training-only"}).encode(), key)}
            baseline.train("/api/items", "POST", training, approved=True)
        baseline.freeze()
        projected = [ingest(db, rid, captured[rid], key, "structural") for rid in expected]
        signatures = [structural_signature(item) for item in projected]
        states = [baseline.evaluate("/api/items", "POST", item)["state"] for item in projected]
        if states != ["typical", "typical", "anomalous"]:
            raise RuntimeError("unexpected behavioral classification")
        if signatures[0] != signatures[1] or signatures[0] == signatures[2]:
            raise RuntimeError("unexpected structural comparison")
        stored = json.dumps(db.execute("SELECT document FROM evidence").fetchall())
        if "synthetic-private" in stored:
            raise RuntimeError("unexpected raw value in evidence")
    print(json.dumps({"captured": 3, "projected": 3, "shape_deviations": 1, "behavioral_alerts": 1}))


if __name__ == "__main__":
    main()
