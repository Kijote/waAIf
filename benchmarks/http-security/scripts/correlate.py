"""Join local benchmark ground truth to nginx logs without guessing missing IDs."""
import argparse
import json
import re
from collections import Counter


def read_rows(path):
    with open(path, encoding="utf-8") as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)


def correlate(truth, logs):
    counts = Counter()
    index = {}
    for row in logs:
        key = row.get("request_id")
        if isinstance(key, str) and re.fullmatch(r"[0-9a-f]{32}", key):
            counts[key] += 1
            index[key] = row
    seen = set()
    result = {"matched": 0, "missing": 0, "invalid": 0, "duplicate": 0, "mismatch": 0}
    for row in truth:
        key = row.get("request_id")
        if not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{32}", key):
            result["invalid"] += 1
        elif key in seen or counts[key] > 1:
            result["duplicate"] += 1
        elif key not in index:
            result["missing"] += 1
        elif (row.get("http_status") != index[key].get("status")
              or row.get("path") != index[key].get("uri")
              or index[key].get("request_method") != "GET"):
            result["mismatch"] += 1
        else:
            result["matched"] += 1
        if isinstance(key, str):
            seen.add(key)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("truth")
    parser.add_argument("logs")
    args = parser.parse_args()
    result = correlate(read_rows(args.truth), read_rows(args.logs))
    print(json.dumps(result, sort_keys=True))
    return int(not result["matched"] or any(v for k, v in result.items() if k != "matched"))


if __name__ == "__main__":
    raise SystemExit(main())
