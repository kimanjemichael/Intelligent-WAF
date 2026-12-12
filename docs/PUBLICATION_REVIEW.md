# Publication review

Prepared 12 December 2026 from the supplied current source archive.

- Imported 51 exported source/configuration files; source byte hashes are recorded separately.
- Parsed 40 Python files for syntax errors.
- Reviewed credential-related source matches: environment lookups, local token-file reading, generated tokens and deterministic test fixtures. No common-format private keys, access tokens or long literal credentials were detected by the focused scan. This is not a complete security audit.
- No .env, HAR captures, request databases, training datasets or model binaries are included.
- Made both additional Compose configurations portable by replacing local image IDs and personal Windows bind paths.
- Retained loopback host bindings, read-only containers, dropped capabilities and existing enforcement policy.
- Added a conditional skip for the original artifact-loading test when excluded model artifacts are absent.
- Docker execution and full pytest suite remain unrun in the publication environment; pytest is not installed here.
- Research scripts require excluded original inputs and manifests. Recorded results are not a new benchmark of this source release.

Additional functional smoke checks passed using the available runtime: three deterministic policy decisions, missing-model handling and three gateway response checks against a local streaming mock backend. The first ad-hoc mock incorrectly returned a pre-consumed response; matching the streaming fixture used by the existing tests resolved the harness error without application changes. These checks do not replace the pinned-dependency pytest or Docker suites.
