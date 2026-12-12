# Intelligent Web Application Firewall

Research prototype for explainable HTTP request inspection using deterministic gateway rules, advisory machine-learning models, and downstream OWASP Core Rule Set (CRS) enforcement.

## Research status

This repository is intended for an authorized local Docker laboratory. It is not a production-certified firewall and does not establish general detection accuracy.

The evaluated design combines a custom Python gateway, three advisory detectors (Logistic Regression, Random Forest and Histogram Gradient Boosting), CRS, OWASP Juice Shop, event logging and human review. Machine-learning scores do not independently authorize blocking.

## Recorded study results

| Cohort | Benign inputs | Attack inputs | Confirmed attack blocks | Benign security blocks |
|---|---:|---:|---:|---:|
| Earlier known-case regression | 30 | 28 | 28 | 0 |
| Later reserved inputs | 70 | 32 | 32 | 7 |
| Combined | 100 | 60 | 60 | 7 |

The combined benign-block rate is 7%; the later cohort's rate is 10%. Related request templates, a deliberately vulnerable application and pending independent label review limit generalisation. These results do not establish a 99% operational detection guarantee.

All twenty traversal attempts in the combined evaluation were blocked by gateway rules; the forty SQL injection and XSS attempts were blocked by downstream CRS. Do not attribute all pipeline prevention to the ML models.

At a model threshold of 0.5, Logistic Regression detected 59/60 attack inputs, Random Forest 49/60 and boosting 40/60. Boosting missed all twenty evaluated XSS inputs. Scores are uncalibrated.

Repeated performance checks produced 37,200 valid measured responses under capped laboratory workloads. The final layered gateway had run-median latency of 54.66–56.95 ms versus 15.72–17.67 ms for CRS enforcement alone. These are not peak-throughput measurements.

## Source and reproducibility boundaries

The application and research scripts were imported from the author's current Windows source export on 12 December 2026 (51 source files). Local image IDs and absolute Windows model paths in the two additional Compose files have been replaced with a local build and a configurable model-bundle path. These portability edits do not reproduce or rerun the recorded experiments.

Model binaries, request datasets and raw captures are intentionally excluded. A missing manifest means the gateway operates with deterministic rules only and no ML scores; downstream CRS still applies. Research scripts retain recorded dataset paths and require those original inputs.

## Local startup

Prerequisites: Python 3.12, Docker Compose, and the existing authorised laboratory containers `waf-juice-shop`, `waf-crs` and `waf-crs-blocking` on Docker network `waf-lab-access`. This source release does not create those prerequisite containers. The recorded CRS image digest is `owasp/modsecurity-crs@sha256:133267aa811e1a57a23b52ef04b3c30e802bcbe5454588f6d6af1f69f4b2b667`.

```powershell
python .\scripts\setup.py
docker start waf-juice-shop waf-crs waf-crs-blocking
docker compose --env-file .\.env -p intelligent-waf-layered -f .\compose.layered.json up -d --build
```

The final layered route binds `127.0.0.1:18084`; the authenticated dashboard binds `127.0.0.1:19002`. Retrieve your locally generated token from `.env` privately. Ordinary proxy requests do not require the admin token.

```powershell
curl.exe --connect-timeout 5 --max-time 15 -sS -o NUL -w "HTTP: %{http_code}\n" "http://127.0.0.1:18084/rest/products/search?q=apple"
```

This forwards through **CRS enforcement**. An allowed gateway decision does not override a downstream CRS block. To add the reviewed serving models, set `WAF_MODEL_BUNDLE` to a local directory containing the trusted bundle, then recreate the container. The default `./models` directory is a documented empty bundle.

## Source checks

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The artifact-loading test is skipped if the excluded serving bundle is missing; forwarding and deterministic-policy tests remain applicable. No Docker or full pytest run has been performed as part of this publication preparation. See `docs/PUBLICATION_REVIEW.md` for the exact checks completed.

## Graphical demonstration

The separate graphical demonstration uses explicitly labelled simulation and recorded-score replay. Its browser counters and simulated actions are not additional experimental observations or live trained-model inference.

## Research report

See `docs/Intelligent_WAF_Project_Report_Cleaned.pdf` for the methodology, architecture, comparisons, failure analysis and limitations.

## Use and rights

Use only on systems you own or are authorised to test. Third-party components retain their own licences. No open-source licence has been selected for this source release; publication does not by itself grant a software licence. Add a licence only after the project owner selects it and confirms redistribution rights.
