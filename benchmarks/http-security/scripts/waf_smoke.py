"""Synthetic loopback-only WAF smoke test; never export raw audit records."""
import json
import subprocess
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'collector'))
from waf_evidence import join
from urllib.request import build_opener, ProxyHandler, HTTPRedirectHandler
from urllib.error import HTTPError


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def status(port, path):
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(f"http://127.0.0.1:{port}{path}", timeout=5) as response:
            return response.status
    except HTTPError as error:
        return error.code


def main():
    for path in ("/health", "/", "/api/items", "/.git/config"):
        baseline, waf = status(8088, path), status(8090, path)
        if baseline != waf:
            raise RuntimeError("WAF changed a synthetic response status")
    output = subprocess.check_output(
        ["docker", "compose", "-f", "compose.yaml", "-f", "compose.waf.yaml",
         "logs", "--no-log-prefix", "waf"], stderr=subprocess.DEVNULL, text=True)
    audit = []
    transactions = 0
    alerts = 0
    for line in output.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        tx = row.get("transaction") if isinstance(row, dict) else None
        if isinstance(tx, dict):
            audit.append(row)
            transactions += 1
            alerts += bool(tx.get("messages"))
    if transactions < 4 or not alerts:
        raise RuntimeError("Expected synthetic audit transactions and at least one CRS alert")
    raw = subprocess.check_output(
        ["docker", "compose", "-f", "compose.yaml", "-f", "compose.waf.yaml",
         "exec", "-T", "nginx", "cat", "/var/log/nginx/waf-access.jsonl"], text=True)
    matched = list(join((json.loads(line) for line in raw.splitlines()), audit))
    if len(matched) != 4 or not any(row["rule_ids"] for row in matched):
        raise RuntimeError("Expected four correlated requests and rule evidence")
    print(json.dumps({"audit_transactions": transactions, "transactions_with_messages": alerts,
                      "correlated_requests": len(matched)}))


if __name__ == "__main__":
    main()
