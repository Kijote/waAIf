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

## Optional WAF sensor experiment

Synthetic traffic only. Do not connect production traffic.

```sh
docker compose -f compose.yaml -f compose.waf.yaml up -d
python3 scripts/waf_smoke.py
docker compose -f compose.yaml -f compose.waf.yaml down -v
```

The baseline remains on loopback port 8088; the optional official CRS nginx image listens on 8089 and proxies to the same app. The image digest is taken from the upstream CRS test compose configuration. DetectionOnly is requested, request body inspection enabled and response body inspection disabled. The smoke test checks status parity and counts JSON audit transactions and rule messages. It does not establish detection accuracy or semantic preservation.

Audit parts AHZ reduce capture but do not guarantee redaction: transaction metadata, matched values and error logs can contain sensitive information. Container logs are bounded and not uploaded as artifacts. No production data, raw evidence export or external model calls are permitted.

The WAF is synchronous in its own request path. waAIf remains independent. Production-grade shared request IDs, body evidence extraction, sanitization, failure isolation, and latency/resource benchmarking are not yet implemented or validated.

### Synthetic correlation gateway

Port 8090 routes through a separate nginx listener to the WAF. The gateway overwrites the incoming X-Request-ID header and logs its own generated ID. Audit part B is enabled solely for synthetic correlation testing; it can expose full request headers including credentials. Never use this configuration for real traffic. Direct port 8089 is not a trusted correlation source.

The adapter retains only the correlation ID, HTTP status and numeric rule IDs. The smoke test joins four gateway requests to WAF audit events and rejects missing or duplicate matches. This is an in-memory test adapter, not a durable or streaming collector. Production integration must establish a trusted boundary, avoid raw header persistence and measure resource overhead.

### Synthetic body pipeline

The separate compose.body.yaml overlay enables raw request body audit part C for synthetic traffic only. Never enable it for production. Raw headers and bodies remain in bounded Docker logs until cleanup; no audit artifact is uploaded. Run from this directory:

```sh
docker compose -f compose.yaml -f compose.waf.yaml -f compose.body.yaml up -d
python3 scripts/body_pipeline.py
docker compose -f compose.yaml -f compose.waf.yaml -f compose.body.yaml down -v
```

The test submits three synthetic JSON POST requests through port 8090, checks exact captured body equality using gateway IDs, projects captured bodies into in-memory SQLite and compares two normal shapes against one changed shape. It prints counts only. This is a fixture-driven integration test, not a continuous collector or trained detector. No live traffic, external models, durable evidence database or production retention policy is enabled.

### Comparative detector fixture benchmark

Run python3 scripts/compare_detectors.py with the synthetic body overlay running. Forty generated training examples establish a frozen integer-item baseline. Thirty-five separate HTTP requests test common shapes (20), benign optional fields (5), hypothetical contract violations (5) and same-shape policy violations (5). Labels describe hypothetical API policy, not demonstrated exploits. The application accepts these requests. CRS alert means an extracted inbound anomaly threshold rule 949110 match in DetectionOnly mode, not an actual blocking decision. Earlier any-rule metrics are invalid as a blocking proxy. A positive control is required before interpreting absence of threshold matches as reliable. Combined means either detector alerts.

The script reports confusion matrices, precision, recall, false-positive rate, category breakdown, complementary true positives and additional false positives. Only aggregate counts are printed. The dataset is deliberately small and constructed to expose limitations, not estimate production accuracy. No latency, CPU, RAM, attack corpus or CrowdSec comparison is included yet. Raw audit logging remains synthetic-only.
