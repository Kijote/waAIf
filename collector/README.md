# HTTP collector prototype

Run with Python 3.10+ and a dedicated local database:

```sh
python3 collector/http_collector.py /path/to/access.jsonl events.db --source nginx-local --follow
python3 -m unittest discover -s collector -v
```

Use the structured nginx format in the benchmark lab. Run one collector per source with read-only log access and a private writable database directory.

Each transaction commits up to 256 complete lines, event deduplication, counters and the byte checkpoint together. Partial lines remain pending. Invalid complete lines are counted without retaining their content. Oversized lines, rotation, truncation and database errors stop ingestion rather than silently skipping data. Automatic rotation recovery is not implemented; copy-truncate can escape detection if the file regrows between polls.

Only request ID, timestamp, method, status, duration and response size are retained. Raw paths, addresses, user agents, headers and bodies are excluded. This intentionally limits behavioral detection; a privacy-reviewed endpoint and actor identity contract is still needed.

No network, mitigation, cloud or LLM dependency. Bounded batches limit working memory but do not bound disk growth. Retention, lag metrics, source reconciliation, concurrent-writer safety, throughput measurements and loss accounting remain outstanding. This is not production-ready.

## Synthetic semantic projection

The experimental semantic_evidence module accepts a bounded synthetic JSON object and a caller-supplied key of at least 32 bytes. It preserves equality between actor and target references using domain-separated HMAC-SHA256 and retains only an enumerated requested role. All other field values are discarded. Unknown roles become unknown. Duplicate JSON keys are rejected.

The comparison test uses four synthetic cases with identical HTTP metadata but different identity relations and requested roles. It tests information preservation, not malicious intent or authorization decisions.

The actor field is synthetic and untrusted. Real actor identity must come from authenticated application context, not client-controlled JSON. Keys require installation/tenant scoping, secure provisioning and rotation before deployment. Pseudonyms remain sensitive. This module is not a generic sanitizer and may discard attack-relevant content in unknown fields. No live body capture, WAF body persistence, raw evidence buffer, external model or production integration is enabled.
