import json
import hashlib
import math
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl
from collections import Counter

root = Path.cwd()
reports = list((root / "reports").glob("hybrid_comparison_*/hybrid_comparison.json"))
expected_hash = "19fbe73241ffe7bb50312941e0939a7015060a41d8af8fa01041cecf6a87f900"
matches = [
    p for p in reports
    if hashlib.sha256(p.read_bytes()).hexdigest() == expected_hash
]
assert len(matches) == 1, "Expected exactly one matching comparison report."
source = matches[0]
report = json.loads(source.read_text(encoding="utf-8-sig"))

validation_path = (
    root / "data/expansion_split_20261021T163219895393Z/validation.jsonl"
)
assert hashlib.sha256(validation_path.read_bytes()).hexdigest() == (
    report["validation_sha256"]
)
rows = {
    r["case_id"]: r
    for r in (
        json.loads(line)
        for line in validation_path.read_text(encoding="utf-8-sig").splitlines()
        if line.strip()
    )
}

required_models = {
    "logistic_text", "random_forest", "hist_gradient_boosting"
}

def proposed_action(row, evidence):
    original = evidence["decisions"]["current_hybrid_new_models"]
    if original != "ALERT":
        return original

    url = urlsplit(row["url"])
    parameters = parse_qsl(url.query, keep_blank_values=True)
    context_ok = (
        row["method"] == "GET"
        and url.path == "/rest/products/search"
        and len(parameters) == 1
        and parameters[0][0] == "q"
        and not (row.get("body") or "")
    )
    reasons = evidence["hybrid_reasons"]
    only_context_markers = bool(reasons) and all(
        reason["rule"] in {"SCRIPT_TAG", "PARENT_DIRECTORY"}
        and reason["component"] == "query"
        for reason in reasons
    )
    scores = evidence["scores"]
    all_models_low = (
        set(scores) == required_models
        and all(math.isfinite(s) and 0 <= s < 0.5 for s in scores.values())
    )
    return (
        "ALLOW"
        if context_ok and only_context_markers and all_models_low
        else original
    )

predictions = []
for evidence in report["predictions"]:
    row = rows[evidence["case_id"]]
    action = proposed_action(row, evidence)
    predictions.append({
        "case_id": row["case_id"],
        "label": evidence["label"],
        "original_action": evidence["decisions"]["current_hybrid_new_models"],
        "candidate_action": action,
        "original_reasons": evidence["hybrid_reasons"],
        "scores": evidence["scores"]
    })

def metrics(field):
    counts = Counter(TP=0, FP=0, TN=0, FN=0)
    for item in predictions:
        detected = item[field] in {"ALERT", "BLOCK"}
        malicious = item["label"] == "malicious"
        key = (
            ("TP" if detected else "FN")
            if malicious else ("FP" if detected else "TN")
        )
        counts[key] += 1
    return dict(counts)

print("POLICY DEVELOPMENT CHECK — NOT INDEPENDENT EVALUATION")
for name, field in (
    ("Current hybrid", "original_action"),
    ("Context candidate", "candidate_action")
):
    print(name, "|", metrics(field))

changed = [
    p for p in predictions
    if p["original_action"] != p["candidate_action"]
]
print("Changed decisions:", len(changed))
for item in changed:
    print(item["case_id"], "|", item["original_action"],
          "->", item["candidate_action"])

output = source.parent / "context_policy_candidate_v02.json"
assert not output.exists(), "Candidate report already exists."
output.write_text(json.dumps({
    "policy": "context-policy-0.2-experimental",
    "status": "offline_not_deployed",
    "designed_after_inspecting_validation_errors": True,
    "independent_evaluation": False,
    "source_report_sha256": expected_hash,
    "threshold": 0.5,
    "summary": {
        "current": metrics("original_action"),
        "candidate": metrics("candidate_action")
    },
    "predictions": predictions,
    "limitations": [
        "All-low model scores do not establish that a request is safe",
        "Requires fresh benign and malicious context challenges",
        "No traversal attack examples in this validation partition",
        "No live enforcement changes"
    ]
}, indent=2) + "\n", encoding="utf-8")

print("Saved:", output)
print("SHA256:", hashlib.sha256(output.read_bytes()).hexdigest())
print("Models and live gateway unchanged.")
