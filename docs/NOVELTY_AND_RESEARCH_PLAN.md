# From an application to a defensible research contribution

## Recommended research title

**Design and Evaluation of a Context-Aware Hybrid Web Application Firewall with Uncertainty-Based Decisions and Controlled False Blocking**

Retain “real-time” only after measuring latency and throughput. Avoid claims of zero-day detection: unseen synthetic variants do not establish protection against unknown vulnerabilities.

## The practical problem, in ordinary language

Our lab's existing CRS gave a SQL injection attempt a score of 5 and an ordinary HTML tutorial search a score of 15. In enforcement mode both returned 403. A larger score therefore did not always mean a more harmful request. This is a controlled example, not a population estimate.

A shop assistant can distinguish a customer discussing a knife in a cooking book from someone threatening the cashier. A request detector should likewise consider what a field is used for, whether different detectors agree, and whether there is enough evidence to stop the customer.

**Proposed research question:** Can a route-aware decision policy that accounts for parser ambiguity and disagreement between detectors reduce legitimate blocking at a fixed attack-detection target, while preserving bounded processing overhead and an auditable fallback policy?

“Reduce false blocks” is insufficient alone: a system can trivially reduce blocks by forwarding all attacks as alerts. We must report both malicious requests detected and malicious requests actually stopped, along with the risk of alerts that are forwarded.

## What is already established

These sources were checked on 17 October 2026. Summaries below are based on primary-source abstracts; a full-text methods and limitations comparison is still required before asserting a literature gap.

| Prior work | Existing contribution | Consequence for our novelty claim |
|---|---|---|
| Scano et al., *ModSec-Learn: Boosting ModSecurity with Machine Learning*, arXiv:2406.13547, 2024; record revised in 2026 | Uses CRS rule matches as ML features and learns their contribution; studies detection/false-positive trade-off and sparse regularization | Simply weighting CRS rules with ML is already established |
| Riverol et al., *Capturing the security expert knowledge in feature selection for web application attack detection*, arXiv:2407.18445, 2024 | Mutual-information feature selection with a One-Class SVM; examines false positives against vanilla CRS | Better feature selection or an ML false-positive reduction claim alone is insufficient |
| Wu et al., *WAFBOOSTER: Automatic Boosting of WAF Security Against Mutated Malicious Payloads*, arXiv:2501.14008, 2025 | Learning-based discovery of mutated malicious payloads and signature generation | Mutation testing and learning new signatures are already studied; do not present them as new by themselves |

Primary links:
- https://arxiv.org/abs/2406.13547
- https://arxiv.org/abs/2407.18445
- https://arxiv.org/abs/2501.14008

This is a focused novelty check, not an exhaustive systematic review. Neither the software nor this plan establishes a world-first invention.

## Candidate contribution to investigate

A **joint decision mechanism**, evaluated as a whole, that combines:

1. **Route and field context.** A query intended to search for ordinary text differs from a file-name parameter or administrative command field. Explicit, versioned route contracts identify these roles. An endpoint name alone must never grant an allowlist bypass.
2. **Parser ambiguity evidence.** Compare the original text with limited decoded views and the protected application's parsing behavior. When interpretations diverge, flag uncertainty instead of silently selecting whichever interpretation produces a convenient result.
3. **Disagreement-based review.** Separate confident decisions from uncertain ones. Study disagreement among CRS, text and structured-feature models. The current simple 0.5 score comparison is only an engineering placeholder; scores are uncalibrated.
4. **False-blocking budget.** Select action thresholds on validation data subject to a legitimate-blocking constraint; estimate uncertainty and confirm on an untouched test set. The preference is ≥99% detection with ≤8% legitimate blocking, not an assumed result.
5. **Evidence-controlled promotion.** Reviewed labels, provenance, grouped splits, shadow comparisons and rollback records are prerequisites to promoting a model or route exception. Live traffic does not automatically become trusted training data.

The combination may support a contribution if a full literature review distinguishes it and ablation experiments show a useful effect. Engineering features such as a dashboard or Docker image support reproducibility but do not by themselves establish research novelty.

## Implementation status in v0.1

| Item | Status | What remains |
|---|---|---|
| Runnable proxy, separate dashboard, persistent decisions and review labels | Implemented and tested in Python | Execute container build and integration with the user's actual lab |
| Path/query/body rule checks and route-labelled explanations | Implemented, narrow scope | Versioned parameter schemas, application-specific parsing and safe route policies |
| Additional-decoding ambiguity signal | Implemented, heuristic | Differential parser experiments and application-grounded semantics |
| Three-model advisory scoring and model disagreement | Implemented; demo models only | Calibrated uncertainty and adequate independent data |
| CRS correlation | Generated request IDs can be found in existing CRS logs | Reliable audit ingestion; require one linked transaction per request; explicit missing-record behavior |
| Joint CRS + ML fusion | Not implemented | In-process/sidecar synchronous CRS feature interface; bounded timeout; documented conflict resolution |
| False-blocking budget calibration | Research trainer has a basic validation-threshold selector | Confidence-aware selection, policy-level action metrics, endpoint and drift analyses |
| Automated model promotion, rollback and drift monitor | Not implemented | Signed versioned artifacts, independent review, measured health gates and safe rollback |

Do not describe the current service as the finished proposed hybrid algorithm. In this release CRS is downstream and ML cannot override it.

## Experiments that would make the contribution convincing

Pre-register hypotheses before examining the final test results:

- H1: Adding route/field context reduces false blocking compared with default CRS at a comparable attack-detection operating point.
- H2: Parser-ambiguity handling improves consistency across equivalent encodings without silently increasing missed attacks.
- H3: Disagreement-based alerts improve the risk/coverage trade-off compared with a single fixed threshold, at a reported review workload.
- H4: The complete policy remains useful under a predeclared latency budget on the user's hardware and under controlled overload and component failure.

Use the same untouched requests for all comparisons:

| Comparison | Purpose |
|---|---|
| Default CRS, fixed version/PL/threshold | Mature security baseline |
| Tuned CRS with only training/validation-derived exclusions | Avoid comparing against an unnecessarily weak baseline |
| Logistic Regression, Random Forest, gradient boosting individually | Establish whether the ensemble is actually needed |
| Simple fixed rule + ML fusion | Test against a straightforward hybrid |
| Proposed complete policy | Main method |
| Remove context; remove ambiguity; remove disagreement separately | Identify which additions provide value |

Group captures, sessions, payload templates and equivalent encodings before splitting. Keep near duplicates and all transformations of one underlying request in the same partition. Include temporal and second-application testing. Keep the existing 53-request technical challenge as a development challenge: it has already influenced the design and is not an untouched final test.

Build paired examples, independently reviewed: a harmless tutorial phrase and a malicious attempt sharing the same suspicious token, both labelled using controlled intent and application context. Do not relabel an attack as benign because it returned 403, or a benign request as malicious because it returned 500. Include unseen benign workflows, JSON/forms, parameter repetition, Unicode, long requests and unsupported-content cases.

## Metrics and acceptance rules

Report at least:
- Attack **detection recall**: malicious requests that trigger ALERT or BLOCK / all malicious requests.
- Attack **blocking recall**: malicious requests actually stopped / all malicious requests.
- Legitimate **blocking rate**: benign requests actually stopped / all benign requests.
- Legitimate **alert rate**: benign requests that trigger review / all benign requests.
- Precision, per-class recall, confusion matrices and PR-AUC for continuous detectors.
- Fraction of uncertain requests, forwarded malicious alerts and review workload.
- Confidence intervals with capture/template clustering where appropriate; paired tests between methods.
- p50/p95/p99 added inspection and end-to-end latency, throughput, errors, CPU/RAM and saturation behavior.
- Model outage, CRS outage/audit delay, full disk, restart, corrupted artifact and backend timeout outcomes.

The 8% preference is a research ceiling, not a requirement to block exactly 8% of customers. Seek substantially lower false blocking where the detection constraint permits it. If no operating point meets both targets, report the achievable trade-off honestly.

With 5 attack examples, independent 99% recall cannot be established. As an illustration, with independent Bernoulli trials and zero misses, at least 299 attack trials are needed for a one-sided exact 95% lower bound to reach 99% (0.05^(1/n) ≥ 0.99). This is not a dataset-size prescription: correlated payloads, per-class coverage, realistic variation and multiple comparisons require a stronger design. Consult the supervisor before fixing sample sizes.

## Staged delivery

1. Deploy v0.1 locally and verify request IDs, mode, privacy and stored decisions.
2. Expand authorized data and independently review labels; freeze partition rules.
3. Read related work in full and refine the claim around a measurable difference.
4. Integrate CRS rule features and versioned context contracts; implement the proposed fusion algorithm with explicit fallbacks.
5. Calibrate on validation, freeze artifacts and compare on independent tests.
6. Test on a second application; complete robustness and performance testing.
7. Enable blocking only for the evidence-supported policy, with rollback; write the manuscript around demonstrated findings.
