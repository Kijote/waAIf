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
