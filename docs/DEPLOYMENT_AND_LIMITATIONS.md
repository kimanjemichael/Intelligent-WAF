# Deployment, operation and limitations

## Deployment boundary

The Compose deployment attaches one new service to the user's existing `waf-lab-access` network. It needs the existing CRS DetectionOnly proxy named `waf-crs`, which forwards to `waf-juice-shop`. The existing blocking proxy remains available for separate baseline comparisons. The supplied configuration does not modify any existing container.

New proxy 127.0.0.1:18082 → container 8080.
New management interface 127.0.0.1:19000 → container 9000.
An attacker accessing the protected public proxy cannot use its path to reach the management API: these are separate ASGI applications on separate sockets. Keep the management host binding loopback. The service uses one process and SQLite; horizontal multi-replica deployment is not supported by this release.

The supplied Dockerfile uses Python 3.12 and pinned direct Python dependencies. The base image and transitive dependencies are not fully digest/hash locked. Before a reproducible release, resolve an image digest, capture a complete tested dependency lock and scan the resulting image. These are outstanding release checks, not completed actions.

## Failure policy

- Demo model not installed: continue with deterministic rules; expose `not_loaded` status.
- Artifact hash mismatch or load failure: discard the model set; mark degraded and alert requests.
- Inference failure: alert and use the rules; no ML block.
- Audit database write failure before forwarding: HTTP 503, including shadow mode.
- Upstream connection error: HTTP 502. Upstream timeout: HTTP 504. No automatic retries of potentially state-changing requests.
- Graceful shutdown closes pooled upstream connections and the database.
- Bounded request body: 1 MiB. Compressed request bodies rejected with 415. TRACE/CONNECT/Upgrade unsupported.
- Early protocol/body-limit rejections occur before the normal decision audit insert; full rejected-request accounting is not implemented. Document them separately in operational tests.
- Stream failures after response headers cannot change an already-started HTTP status; clients may receive a truncated response. Full stream-error telemetry remains future work.

## Privacy and integrity

The normal event database retains a generated request ID, UTC time, method, hash of raw path, query/body byte counts, rule identifiers, generic explanations, policy/model status, scores and timings. It does not retain raw path/query values, header values, bodies, IP addresses or cookies. A raw-path SHA256 is a fingerprint, not guaranteed anonymization: common paths can be guessed. Review notes are user-supplied and should never contain secrets.

The normal view displays the most recent 100 events; API requests can retrieve up to 500. Retention defaults to the most recent 10,000 events. Reviews of pruned events are removed. SQLite files may still contain deleted bytes until vacuuming; this is logical retention, not secure erasure. Restrict and encrypt host storage where needed. Review rows are append-only through the API; they do not automatically modify models or rules.

The existing CRS audit log can retain raw traffic even though this application does not. Apply a separate access and retention policy to those Docker logs. The original HAR data may include credentials/session identifiers; preserve original restricted provenance separately from this derived demonstration dataset.

Inbound forwarding/correlation headers are stripped; request IDs are server-generated. Hop-by-hop and Connection-nominated headers are filtered. Cookies are forwarded only from the current visitor; the shared upstream client does not add previously received cookies. Duplicate response Set-Cookie fields are preserved. The destination is a fixed configured origin, never an inbound URL/Host parameter. No redirects are followed by the proxy itself.

## Known parser and model limits

Rule checks inspect one percent-decoded view of path/body and plus-aware percent-decoded query text. A further changed view triggers an ambiguity alert. This is not a full standards-compliant semantic parser for JSON escape sequences, multipart boundaries, HTML entities, XML or arbitrary Unicode normalization. Original request bytes are forwarded to the upstream, subject to normal HTTP framing by the client library. Application parsing may differ.

The older model feature contract is intentionally retained: numeric lengths/counts and text from method/path/query/body, not raw header-value features. Models were trained on a tiny derived dataset and scores are uncalibrated. Headers are transported but are not covered by the teaching attack rules. Do not infer comprehensive SQLi/XSS/command injection/file inclusion/authentication abuse coverage.

For application redirects, absolute Location values and cookie Domain/Path attributes are passed through; applications that assume a different public origin may need deliberate configuration. The proxy does not terminate HTTPS or rewrite application assets.

## Before Internet-facing deployment

Use a maintained edge proxy for TLS termination, header/request time limits, connection limits and rate limiting. Keep the protected origin unreachable through a direct public port. Put the control plane behind a private network and strong authentication with role separation and audited administrative changes. Establish monitoring/backup, dependency scanning, penetration testing, traffic sizing and incident rollback. The current single shared local admin token and SQLite design are appropriate to the research lab, not a multi-tenant hosted WAF service.

Keep claims tied to tested attack classes, independent evidence and measured capacity. A deployable lab application is a useful milestone; production security readiness is a separate acceptance decision.

## Technical references

- FastAPI container lifecycle and Docker guidance: https://fastapi.tiangolo.com/deployment/docker/
- HTTPX shared async client and raw response stream closing: https://www.python-httpx.org/async/
- Existing research package: WAF_Activities_1_to_5_Implementation.zip (separate prior deliverable).
