# HTTP Evidence and Behavioral Detection — Engineering Rationale

Status: experimental branch, not production-ready. Scope: feat/benchmark-lab-foundation, as of 2026-12-11.

## Problem and design objectives

Conventional WAF rules and application-specific behavioral models address different problems. waAIf aims to complement existing controls by learning local behavior asynchronously, without making request delivery depend on an AI service. Passive analysis cannot prevent the first request. The optional WAF itself is synchronous and has overhead; waAIf analysis is not intended to be synchronous.

## Architecture and data flow

1. NGINX generates a request ID, overwrites client-supplied IDs and returns the gateway ID.
2. The optional ModSecurity/OWASP CRS sensor inspects requests in DetectionOnly mode. Audit evidence is correlated with gateway IDs. The direct WAF port is not a trusted identity source.
3. The HTTP collector checkpoints bounded log batches in SQLite, storing selected metadata. Rotation/truncation currently stops ingestion rather than recovering automatically.
4. The synthetic body overlay enables audit part C. Raw headers and bodies are present in bounded Docker logs until cleanup. Never enable this overlay for customer traffic.
5. Evidence policy defaults to metadata. Structural and semantic projection require explicit selection. Raw policy is rejected by the evidence store.
6. Structural projection uses HMAC-SHA256 field references, types, paths, counts and coarse string-length buckets. Known sensitive field subtrees are excluded. Semantic projection is a narrow synthetic actor/target/role schema, preserving equality through keyed references.
7. Projected documents are stored by request ID in a bounded SQLite table. The integration uses an in-memory database; the HTTP collector and evidence store are not yet unified in a continuous service.
8. Offline models train on explicitly approved examples, freeze, and evaluate separate requests. Alerts do not trigger mitigation.

## Why these choices

- Existing WAF integration avoids rebuilding a signature engine and gives a useful comparison baseline.
- Gateway-generated request IDs enable correlation, not user identity. HMAC references preserve equality under the same key without exposing literal identifiers; pseudonymization is not anonymization.
- Selective projections preserve useful semantics while reducing exposure. Generic sanitization cannot guarantee privacy or retain every attack-relevant feature. Raw evidence requires separate authorization, isolation and retention controls, none of which is production-ready here.
- SQLite and standard-library Python minimize dependencies and cost for the experiment. They are not a demonstrated production scaling solution.
- Frozen, approved training reduces automatic feedback contamination. Approval is only a caller assertion, not authenticated provenance or a complete poisoning defense.
- Statistical models precede LLMs because they are cheap, reproducible and measurable. Future lab models should consume selected evidence asynchronously, treat it as untrusted data, and produce reviewable candidate improvements rather than direct blocking commands.

## Detector mechanics

The original model counts exact structural signatures per endpoint and HTTP method. With empirical frequency f, score = 1 - f. Default minimum training count is 20 and alert threshold is frequency below 5%. The score is rarity, not attack probability. Unknown profiles abstain.

The field model learns observed types and presence per pseudonymized path. A field seen in every training example is treated as expected; a field seen in only some examples may be absent. Unseen paths, unseen types and missing always-present paths alert. Array indices are literal paths, so variable arrays remain a limitation. It does not learn numeric ranges, string-length distributions or cross-field relationships yet. Both models require stable keys and trusted endpoint templates.

## Verified experimental evidence

GitHub Actions run 53 validated three captured synthetic JSON requests, three projections and one structural deviation. Run 59 validated the frozen frequency baseline in the same integration.

Run 64 used any CRS rule message as an alert and produced 25 false positives out of 25 benign fixtures for CRS. That criterion was invalid as a blocking proxy. Run 70 corrected it to inbound anomaly threshold rule 949110 in DetectionOnly mode and required an independent positive control. This is still a threshold-match proxy, not an actual blocking decision.

Run 70: 40 training fixtures, 35 evaluation fixtures (25 benign, 10 hypothetical policy violations).

| Detector | TP | FP | TN | FN | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| CRS | 0 | 0 | 25 | 10 | undefined | 0% | 0% |
| Exact shape | 5 | 5 | 20 | 5 | 50% | 50% | 20% |
| Either | 5 | 5 | 20 | 5 | 50% | 50% | 20% |

Source: https://github.com/Kijote/waAIf/actions/runs/48830108572

Five structural contract violations were detected only by waAIf, at the cost of five additional false alarms on benign optional fields. Five same-shape policy violations were missed by both. These labels represent a hypothetical API contract, not demonstrated exploits. The demo endpoint accepts them. The small constructed dataset cannot establish general security efficacy or superiority over CRS.

## Current experiment

The field model and an exact-shape control receive identical 40-example training sets including 10 approved optional-field examples. The original exact-shape model retains its original training. All evaluate the unchanged 35-request holdout. This separates the effect of better training coverage from the effect of changing algorithms. Run 75 completed successfully: https://github.com/Kijote/waAIf/actions/runs/48837726492

| Detector | TP | FP | TN | FN | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| Original exact shape | 5 | 5 | 20 | 5 | 50% | 50% | 20% |
| Exact shape, matched training | 5 | 0 | 25 | 5 | 100% | 50% | 0% |
| Field model | 5 | 0 | 25 | 5 | 100% | 50% | 0% |
| CRS or field model | 5 | 0 | 25 | 5 | 100% | 50% | 0% |

Improved training coverage is sufficient to explain the observed reduction in false positives. No incremental field-model advantage has been established. A separate holdout containing unseen combinations of individually learned optional fields is needed, including invalid cross-field combinations to expose the field model's limitations. Zero observed false positives among 25 benign fixtures does not establish a zero population false-positive rate. No independent external dataset has been evaluated.

## Remaining work and release gates

- Validate field model on independent holdout cases, including novel combinations, missing fields and variable arrays.
- Design policy-authorized numeric/length/cardinality features without retaining unnecessary raw values; measure privacy leakage and detection tradeoffs.
- Persist versioned profiles, establish authenticated training provenance, key lifecycle, retention, and bounded continuous ingestion.
- Compare against a representative CRS/CrowdSec configuration and independently labeled benign and malicious traffic.
- Measure latency percentiles, throughput, CPU, RAM, event loss and failure isolation against a baseline.
- Establish secure local evidence selection and lab routing; separate reasoning and specialized defensive research models if justified.
- Keep mitigation scoped, reversible, expiring, audited and independent of unvalidated model instructions.

No production readiness, performance claim, autonomous mitigation, cloud sharing, or attack prevention guarantee is established. The benchmark branch is not merged into main.
