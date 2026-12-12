"""Synthetic loopback benchmark, not a production accuracy estimate."""
import json
import secrets
import subprocess
import sys
from pathlib import Path
from urllib.request import Request, build_opener, ProxyHandler
from waf_smoke import NoRedirect

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "collector"))
from behavioral import BehavioralBaseline
from field_baseline import FieldBaseline
from structural_evidence import project_structure
from waf_evidence import extract

COMPOSE = ["docker", "compose", "-f", "compose.yaml", "-f", "compose.waf.yaml", "-f", "compose.body.yaml"]


def metrics(rows, detector):
    tp = sum(r["malicious"] and r[detector] for r in rows)
    fp = sum(not r["malicious"] and r[detector] for r in rows)
    fn = sum(r["malicious"] and not r[detector] for r in rows)
    tn = sum(not r["malicious"] and not r[detector] for r in rows)
    return dict(tp=tp, fp=fp, fn=fn, tn=tn,
                precision=tp/(tp+fp) if tp+fp else None,
                recall=tp/(tp+fn) if tp+fn else None,
                false_positive_rate=fp/(fp+tn) if fp+tn else None)


def main():
    key = secrets.token_bytes(32)
    def project(raw):
        return {"policy": "structural", "projection": project_structure(raw, key)}
    model = BehavioralBaseline()
    for i in range(40):
        model.train("/api/items", "POST", project(json.dumps({"item": i}).encode()), approved=True)
    model.freeze()
    field_model = FieldBaseline()
    shape_model = BehavioralBaseline()
    for i in range(40):
        payload = {"item": i}
        if i % 4 == 0:
            payload["note"] = "approved-training"
        sample = project(json.dumps(payload).encode())
        field_model.train("/api/items", "POST", sample, approved=True)
        shape_model.train("/api/items", "POST", sample, approved=True)
    field_model.freeze()
    shape_model.freeze()
    # Labels represent fixture intent under a hypothetical integer-only API contract.
    # The demo application does not enforce this contract or demonstrate exploitation.
    cases = [
        ("normal", False, {"item": i}) for i in range(100, 120)
    ] + [
        ("benign_optional_field", False, {"item": i, "note": "gift"}) for i in range(120, 125)
    ] + [
        ("contract_violation", True, {"item": [i]}) for i in range(5)
    ] + [
        ("same_shape_policy_violation", True, {"item": -i}) for i in range(1, 6)
    ]
    opener = build_opener(ProxyHandler({}), NoRedirect())
    expected = {}
    for category, malicious, payload in cases:
        raw = json.dumps(payload).encode()
        req = Request("http://127.0.0.1:8090/api/items", data=raw,
                      headers={"Content-Type": "application/json"})
        with opener.open(req, timeout=5) as response:
            rid = response.headers["X-Request-ID"]
            if response.status != 204 or rid in expected:
                raise RuntimeError("unexpected response or duplicate ID")
            expected[rid] = (category, malicious, raw)
    # Independent synthetic reconnaissance control, excluded from fixture metrics.
    from urllib.error import HTTPError
    try:
        with opener.open("http://127.0.0.1:8090/.git/config", timeout=5) as response:
            control_id = response.headers["X-Request-ID"]
    except HTTPError as response:
        control_id = response.headers["X-Request-ID"]
    if not control_id or control_id in expected:
        raise RuntimeError("invalid control ID")
    control_matches = []
    output = subprocess.check_output(COMPOSE + ["logs", "--no-log-prefix", "waf"],
                                     text=True, stderr=subprocess.DEVNULL)
    rows = []
    seen = set()
    for line in output.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        event = extract(row)
        if not event:
            continue
        if event["request_id"] == control_id:
            control_matches.append(949110 in {int(rule) for rule in event["rule_ids"]})
        if event["request_id"] not in expected:
            continue
        rid = event["request_id"]
        category, malicious, raw = expected[rid]
        body = row["transaction"]["request"].get("body")
        if rid in seen or not isinstance(body, str) or body.encode() != raw:
            raise RuntimeError("audit mismatch")
        seen.add(rid)
        state = model.evaluate("/api/items", "POST", project(body.encode()))["state"]
        if state == "insufficient_baseline":
            raise RuntimeError("unexpected abstention")
        # CRS 949110 is the inbound anomaly threshold evaluation rule.
        # DetectionOnly logs its match without actually blocking the request.
        crs = 949110 in {int(rule) for rule in event["rule_ids"]}
        waaif = state == "anomalous"
        projected = project(body.encode())
        field = field_model.evaluate("/api/items", "POST", projected)["state"] == "anomalous"
        shape = shape_model.evaluate("/api/items", "POST", projected)["state"] == "anomalous"
        rows.append(dict(category=category, malicious=malicious, crs=crs,
                         waaif=waaif, combined=crs or waaif, field=field,
                         shape_matched_training=shape, combined_field=crs or field))
    if control_matches != [True]:
        raise RuntimeError("CRS threshold positive control failed")
    if seen != set(expected):
        raise RuntimeError("incomplete audit coverage")
    result = {d: metrics(rows, d) for d in ("crs", "waaif", "combined", "field", "shape_matched_training", "combined_field")}
    result["categories"] = {c: {d: metrics([r for r in rows if r["category"] == c], d)
                                for d in ("crs", "waaif", "combined", "field", "shape_matched_training", "combined_field")}
                            for c in sorted({r["category"] for r in rows})}
    result["complementary_true_positives"] = sum(r["malicious"] and r["waaif"] and not r["crs"] for r in rows)
    result["additional_false_positives"] = sum(not r["malicious"] and r["waaif"] and not r["crs"] for r in rows)
    result["fixture_count"] = len(rows)
    result["training_note"] = "field and shape_matched_training share 40 samples including 10 optional-field examples; original waaif retains original training"
    result["crs_criterion"] = "inbound_threshold_rule_949110"
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
