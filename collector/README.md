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

## Unknown-schema structural projection

The synthetic structural_evidence module emits keyed field references, container counts, primitive types and string length buckets. It excludes values and skips subtrees with selected sensitive field names. The sensitive-name list is not a comprehensive classifier. The output can still disclose structure and approximate lengths and must be treated as sensitive.

Input is limited to 16 KiB, depth 12 and 512 emitted nodes. Duplicate keys and non-finite numbers are rejected. These are projection limits, not a complete resource-isolation boundary. Output size can exceed input size; production integration requires explicit output and storage quotas.

Stable field references allow schema drift comparisons within a key scope. They do not preserve field meaning or unknown string semantics. This is a structural signal, not a semantic sanitizer. Live capture and external export remain disabled.

## Integrated synthetic evidence pipeline

evidence_pipeline.ingest selects metadata (default), structural or semantic projection and stores a versioned document in SQLite keyed by request ID. Raw policy is rejected. The prototype rejects duplicate IDs, inputs above 16 KiB, projected documents above 128 KiB and writes beyond 1,000 records. It stops rather than evicting records. The caller owns the database connection and key; use a dedicated connection without an active transaction.

structural_signature compares exact projected paths and types. It is not a trained detector, and array length changes can change signatures. The test exercises projection, persistence and shape comparison with synthetic inputs only. No live WAF body capture, automatic policy selection, retention scheduler, encryption, tenant isolation or external export is implemented. The evidence table is not yet joined to the HTTP collector database.

## Behavioral baseline

behavioral.BehavioralBaseline counts exact structural signatures per caller-supplied endpoint and HTTP method. Training requires explicit approval and evaluation requires a frozen baseline. Defaults: 20 minimum samples and 5% minimum frequency; score is one minus empirical frequency, not attack probability. Unknown or undersampled profiles abstain. Capacity is bounded by 100 profiles, 10,000 samples and 256 signatures per profile. Use trusted route templates and a consistent projection key.

The synthetic Docker integration trains on generated approved fixtures and evaluates captured holdout requests. Approval is a caller assertion, not authenticated provenance or a complete poisoning defense. No automatic learning, persisted model, calibrated thresholds, field-level distribution model, CRS comparison or mitigation is implemented. Rare legitimate shapes may alert and attacks preserving a known shape may not.
