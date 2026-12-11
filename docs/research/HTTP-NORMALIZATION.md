# HTTP Evidence Normalization

Status: experimental adapter, pending CI and live integration.

The previous structural detector only processes JSON. Expanding a JSON-only corpus cannot establish HTTP-wide coverage. This adapter introduces a versioned envelope with method, pseudonymized header names, cookie-header count, query evidence and a format-specific body projection.

JSON reuses the existing bounded projection. URL-encoded forms and query strings retain ordered pseudonymized field references, coarse length buckets and duplicate counts. Values are strings, not inferred numeric or boolean types. Header values are not emitted; content type selects the parser. Duplicate content-type headers produce an ambiguity state. Unsupported and invalid bodies are explicit states, not benign verdicts. Invalid queries and header inputs currently raise errors. Raw URLs, cookie values, response bodies and binary content are not collected by this adapter.

Input is limited to 16 KiB combined query/body, 16 KiB headers and 128 header or form/query fields. HMAC domains distinguish query, form and header names. The sensitive-name exclusion list is incomplete; structure and length may still disclose information. This is pseudonymization, not anonymization.

The envelope is not yet a common cross-format feature representation: JSON and form projections differ. Existing detectors are not connected to this adapter. No equivalence between application parsing and adapter parsing is claimed. Content-Type parameters, charset, content encoding, URI path handling, cookie parsing, header duplication beyond content type and parser discrepancies need further work. The adapter assumes already separated HTTP components and is not a wire-level HTTP parser.

Next: integrate synthetic HTTP capture, add path templates and explicit parsing diagnostics, normalize shared feature types, validate against application interpretation, add XML and multipart with strict resource limits, and expand CORPUS-001 by format. Keep raw evidence local and synthetic until privacy and retention controls are validated. Do not add synchronous waAIf dependencies to request delivery.
