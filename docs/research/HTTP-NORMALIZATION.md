# HTTP Evidence Normalization

Status: experimental adapter, pending CI and live integration.

The previous structural detector only processes JSON. Expanding a JSON-only corpus cannot establish HTTP-wide coverage. This adapter introduces a versioned envelope with method, pseudonymized header names, cookie-header count, query evidence and a format-specific body projection.

JSON reuses the existing bounded projection. URL-encoded forms and query strings retain ordered pseudonymized field references, coarse length buckets and duplicate counts. Values are strings, not inferred numeric or boolean types. Header values are not emitted; content type selects the parser. Duplicate content-type headers produce an ambiguity state. Unsupported and invalid bodies are explicit states, not benign verdicts. Invalid queries and header inputs currently raise errors. Raw URLs, cookie values, response bodies and binary content are not collected by this adapter.

Input is limited to 16 KiB combined query/body, 16 KiB headers and 128 header or form/query fields. HMAC domains distinguish query, form and header names. The sensitive-name exclusion list is incomplete; structure and length may still disclose information. This is pseudonymization, not anonymization.

The envelope is not yet a common cross-format feature representation: JSON and form projections differ. Existing detectors are not connected to this adapter. No equivalence between application parsing and adapter parsing is claimed. Content-Type parameters, charset, content encoding, URI path handling, cookie parsing, header duplication beyond content type and parser discrepancies need further work. The adapter assumes already separated HTTP components and is not a wire-level HTTP parser.

Next: integrate synthetic HTTP capture, add path templates and explicit parsing diagnostics, normalize shared feature types, validate against application interpretation, add XML and multipart with strict resource limits, and expand CORPUS-001 by format. Keep raw evidence local and synthetic until privacy and retention controls are validated. Do not add synchronous waAIf dependencies to request delivery.

## Shared feature layer

http_features.py maps the versioned envelope into bounded path/type nodes, with optional count and length attributes. Paths retain source and format boundaries; repeated query/form names have occurrence indices. Unsupported body states remain explicit. This is a shared feature vocabulary, not semantic equivalence across encodings. The layer is limited to 1024 nodes and assumes trusted output from the local normalizer. Existing detectors are not yet wired to it; live integration, XML, multipart, route templates and cookie semantics remain pending. Unit tests cover both supported body formats and duplicate query fields. CI validation is pending.

## XML and multipart extension

The experimental adapter now supports UTF-8 XML and multipart/form-data, with shared feature paths. XML rejects DTD/entity declarations, limits projected depth and nodes, and emits keyed element/attribute names and text-length buckets. Multipart uses the standard library MIME parser, rejects nested parts and transfer encodings, limits parts and emits keyed names, file presence and length buckets. Raw filenames and payloads are not emitted. The 16 KiB input limit applies before parsing. These are structural projections, not content inspection or production parser isolation. XML tail text and attribute values are not represented; multipart parser discrepancies and sensitive-name handling require additional review. Resource limits on projection do not guarantee parser-level resource isolation. Unit tests are pending CI. Route templates, live capture and detector integration remain pending.

## Offline detector integration

http_context.py adds route segment classes, length buckets, percent-encoding presence, header repetition counts and keyed cookie names. It does not infer trusted route templates or decode path segments. http_detection.py connects the shared feature representation to the frozen field baseline, with an application-supplied route template and explicit abstention for unsupported or invalid evidence. Unit tests exercise JSON, forms, XML and multipart, changed query names and numeric path identifiers. These are direct synthetic calls, not captured HTTP requests. The field baseline currently consumes only paths and types, not count or length attributes; header/cookie repetition and numeric length distributions are therefore collected but not evaluated. Cookie parsing is intentionally limited and not equivalent to application parsing. Training provenance and key lifecycle remain unresolved. CI results pending. Live capture and independent corpus remain next priorities.

## Multi-format Docker integration experiment

multiformat_pipeline.py sends eight loopback requests through the nginx gateway and ModSecurity DetectionOnly. It correlates audit records using gateway-generated request IDs and requires exact body and content-type agreement before evaluating the shared detector. Missing or transformed audit bodies fail the experiment; this is particularly relevant for multipart audit representations. Four separate baselines are trained using repeated synthetic normal bodies and captured normal headers. The normal evaluation sample is not independent of training, so this is a plumbing smoke test, not a detection-quality benchmark. Route and method are fixture constants; query and URL capture are not validated here. The synthetic application accepts non-JSON bodies without validating their contracts. Raw audit logs are synthetic only. CI validation is pending.
