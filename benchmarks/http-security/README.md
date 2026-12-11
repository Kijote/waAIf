# HTTP Security Benchmark Lab

**Status:** Minimal lab scaffold, not a completed benchmark. See [BENCH-001](../../docs/research/BENCH-001.md).

## Requirements

Docker Compose and Python 3.10+ on the host.

## Start the local lab

```sh
cd benchmarks/http-security
docker compose up -d
curl http://127.0.0.1:8088/health
python3 scripts/replay.py --scenario legitimate --repeats 10 --output /tmp/waaif-legitimate.jsonl
python3 scripts/replay.py --scenario reconnaissance --repeats 10 --output /tmp/waaif-reconnaissance.jsonl
cat /tmp/waaif-legitimate.jsonl /tmp/waaif-reconnaissance.jsonl > /tmp/waaif-truth.jsonl
docker compose exec -T nginx cat /var/log/nginx/access.jsonl > /tmp/waaif-nginx.jsonl
python3 scripts/correlate.py /tmp/waaif-truth.jsonl /tmp/waaif-nginx.jsonl
docker compose down
```

nginx writes structured JSONL access logs into a Docker volume. The replay tool is restricted to literal loopback HTTP targets, with redirects and environment proxies disabled, and emits scenario-level ground-truth labels.

## Important limitations

- No CrowdSec or waAIf detector is connected yet.
- Ground truth records nginx-generated request IDs. The correlation check rejects missing, invalid, duplicate or mismatched IDs for replayed requests. This is a smoke test, not a detector precision/recall measurement.
- Traffic is sequential and does not represent realistic throughput or distributed source identities.
- This configuration is **not production hardened**; it exposes only loopback port 8088.
- The nginx container uses an explicitly pinned major/minor tag but not an immutable image digest; production-quality reproducibility requires digest pinning.
- Do not publish benchmarks or superiority claims before the full protocol is implemented and run.
