# CORPUS-001 — Independent HTTP evaluation corpus

Status: proposed protocol, not a completed corpus.

## Objectives

Measure complementary detection, false alarms, abstention and generalization without optimizing against the final holdout. Preserve the 35-request benchmark as a regression fixture only.

## Corpus tracks

- Synthetic API contracts: catalog, orders, accounts, search and uploads; optional fields, valid novel combinations, invalid cross-field combinations, arrays, nested objects, boundary values and schema evolution.
- Benign behavior: independently generated normal and rare legitimate requests, client versions, error responses, bursts and retries.
- Security evaluation: independently labeled public defensive benchmark datasets and isolated authorized lab traffic. Distinguish confirmed malicious behavior from hypothetical contract violations and unusual benign behavior.
- Operational evaluation: chronological sequences, endpoint drift, incomplete evidence and collector failure.

Candidate external sources: OWASP CRS regression tests, CSIC 2010 HTTP dataset, and HTTP portions of suitable public intrusion datasets. Verify provenance, license, redistribution rights, privacy, label quality and suitability before importing. Do not commit raw credentials, customer traffic or restricted datasets. Historical corpora are not representative of modern APIs by themselves.

## Proposed initial targets

10,000 benign requests, 1,000 independently labeled policy-violation fixtures and 1,000 security evaluation examples, across at least five application families. These are planning targets, not achieved counts. Keep security and policy-violation metrics separate.

## Splits and leakage controls

Use training, validation and final holdout partitions. Group by template, source, application and session; prevent near-duplicate variants crossing partitions. Include application-held-out and chronological evaluations. Freeze preprocessing, model and thresholds before final evaluation. Do not tune against the final holdout. Use a new versioned holdout if it is exposed during development.

## Manifest and labels

Each fixture needs stable ID, source, source version, license status, application family, route template, method, scenario group, split, label type, label rationale and expected evidence availability. Keep request content separate from labels. Labels must not be detector outputs. Record ambiguous cases separately.

## Metrics

Report confusion matrices, precision, recall, false-positive rate, abstention, coverage, complementary detections and additional false alarms by family and label type. Compare exact-shape and field models with identical training and CRS threshold matches with positive and negative controls. Report confidence intervals and sample counts. Measure performance separately. Zero false positives in 10,000 independent benign observations still implies an approximate 95% upper bound of 300 per million under binomial assumptions; much larger representative samples are needed for production claims.

## Acceptance

No claim of superiority from the regression fixture alone. Report failures and negative results. Do not enable automatic mitigation. Keep all replay targets isolated and explicitly authorized.

## Synthetic generator v1

Run from the benchmark directory: python3 scripts/generate_corpus.py --output /tmp/waaif-corpus.jsonl. The generator produces 11,000 records: 10,000 benign and 1,000 hypothetical contract violations, across five route families and four formats. Group-based splits are 60/20/20. Stable IDs, seed, source, label rationale and format are recorded. Only benign training rows may train the detector. The generator uses shared templates across splits, so group isolation is not independent template or application isolation. Five families are synthetic route names, not five independent applications. Negative values and missing required fields are the only violation classes; no security dataset is included. The manifest is generated on demand, not committed. No detector evaluation or HTTP replay of this corpus has been performed yet. Unit tests check counts, determinism and group isolation; CI pending. Next: independent templates, richer benign variation, contract validation, offline evaluation and licensed security sources.

## Remote streaming inspection

Install datasets==3.6.0 for Hugging Face streaming, or duckdb for remote Parquet inspection. Run python3 scripts/stream_corpus.py --source huggingface --repo OWNER/DATASET --revision COMMIT_SHA --split train --limit 1000. Parquet mode accepts a pinned huggingface.co HTTPS resolve URL via --url. Only aggregate record and value-type counts are emitted; no raw records are intentionally persisted by the script. Dependencies may cache metadata or data and network reads may exceed the record limit. DuckDB fetches batches of 64 and has a 256 MB engine memory setting, not a process-wide hard limit. Neither adapter has a strict transfer-byte limit. Use reviewed public datasets only; licenses and privacy must be checked before processing. The manual corpus-stream workflow is separate from PR tests and has a ten-minute timeout. It is available for dispatch once present on the default branch. No live source has been verified, no HTTP normalization or detector scoring is connected, and the Parquet dependency version is not yet pinned. Offline tests require neither optional dependency nor network access. CI pending.
