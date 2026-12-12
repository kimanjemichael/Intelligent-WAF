import json
import hashlib
import sys
from pathlib import Path
from collections import Counter

import joblib
import numpy as np

sys.path.insert(0, "/srv/waf")
from app.waf_core import matrix, FEATURE_NAMES

root = Path("/experiment")
folder = root / "reports/prospective_collection_20261021T150420637741Z"
candidate_dir = Path("/candidate")
output = Path("/results/prospective_comparison.json")

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

annotation_path = folder / "annotations_v1.json"
assert digest(annotation_path) == (
    "abb549398c2fe9c954c79d3796f9989388db5e06381bdfbb3775ab8f247e95e4"
), "Annotations changed."

annotation_document = json.loads(annotation_path.read_text(encoding="utf-8-sig"))
linked_path = folder / "linked_results.json"
assert digest(linked_path) == annotation_document["source_sha256"]

rows = json.loads(linked_path.read_text(encoding="utf-8-sig"))
plan = json.loads((folder / "plan.json").read_text(encoding="utf-8-sig"))
metadata = json.loads(
    (candidate_dir / "candidate_metadata.json").read_text(encoding="utf-8-sig")
)

baseline_path = root / "models/hist_gradient_boosting.joblib"
candidate_path = candidate_dir / "boosting_without_percent.joblib"

assert digest(baseline_path) == plan["baseline_sha256"], "Baseline changed."
assert digest(candidate_path) == plan["candidate_sha256"], "Candidate changed."
assert digest(candidate_path) == metadata["model_sha256"]
assert metadata["input_features_in_order"] == list(FEATURE_NAMES)
assert float(plan["threshold"]) == 0.5

annotations = {
    item["case_id"]: item
    for item in annotation_document["annotations"]
}
assert len(rows) == len(annotations) == 33
assert len({r["case_id"] for r in rows}) == 33
assert {r["case_id"] for r in rows} == set(annotations)

# Reconstruct the three default curl headers for feature extraction.
# The numerical model uses their count, not their values.
requests = [
    {
        "method": row["method"],
        "url": row["url"],
        "body": "",
        "body_text_available": True,
        "headers": [
            {"name": "Host", "value": "127.0.0.1:18082"},
            {"name": "User-Agent", "value": "curl"},
            {"name": "Accept", "value": "*/*"}
        ]
    }
    for row in rows
]
X = matrix(requests)

baseline = joblib.load(baseline_path)
candidate = joblib.load(candidate_path)

def scores(model):
    positive = list(model.classes_).index(1)
    return model.predict_proba(X)[:, positive]

baseline_scores = scores(baseline)
recorded_scores = np.array([
    row["gateway_evidence"]["scores_uncalibrated"]["hist_gradient_boosting"]
    for row in rows
])

if not np.allclose(
    baseline_scores, recorded_scores, rtol=0, atol=1e-8
):
    difference = float(np.max(np.abs(baseline_scores - recorded_scores)))
    raise SystemExit(
        f"Recorded scores not reproduced; maximum difference: {difference}. "
        "Stop and inspect request reconstruction."
    )

candidate_scores = scores(candidate)
labels = np.array([
    int(annotations[row["case_id"]]["label"] == "malicious")
    for row in rows
])
threshold = 0.5

def confusion(values):
    predicted = values >= threshold
    return {
        "TP": int(np.sum(predicted & (labels == 1))),
        "FP": int(np.sum(predicted & (labels == 0))),
        "TN": int(np.sum(~predicted & (labels == 0))),
        "FN": int(np.sum(~predicted & (labels == 1)))
    }

results = []
for row, old, new in zip(rows, baseline_scores, candidate_scores):
    annotation = annotations[row["case_id"]]
    results.append({
        "case_id": row["case_id"],
        "label": annotation["label"],
        "attack_class": annotation["attack_class"],
        "equivalence_group": annotation["equivalence_group"],
        "family_group": annotation["family_group"],
        "baseline_score": float(old),
        "candidate_score": float(new),
        "baseline_prediction": "malicious" if old >= threshold else "benign",
        "candidate_prediction": "malicious" if new >= threshold else "benign",
        "gateway_action": row["gateway_evidence"]["effective_action"],
        "http_status": row["http_status"]
    })

summary = {
    "baseline": confusion(baseline_scores),
    "without_percent_candidate": confusion(candidate_scores)
}
report = {
    "purpose": "Prospective development comparison; not independent final testing",
    "independent_review": "pending",
    "threshold": threshold,
    "scores_calibrated": False,
    "records": len(rows),
    "baseline_reproduced_recorded_scores": True,
    "annotation_sha256": digest(annotation_path),
    "baseline_sha256": digest(baseline_path),
    "candidate_sha256": digest(candidate_path),
    "summary": summary,
    "results": results
}
output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

print("Recorded baseline scores reproduced: 33 of 33")
print("\nDEVELOPMENT COMPARISON — threshold 0.5")
print("Model                         TP   FP   TN   FN")
for name, counts in summary.items():
    print(
        f"{name:29}"
        f"{counts['TP']:4}{counts['FP']:5}"
        f"{counts['TN']:5}{counts['FN']:5}"
    )

print("\nCASE RESULTS")
print("Case | Label | Baseline score | Candidate score")
for item in results:
    print(
        f"{item['case_id']} | {item['label']} | "
        f"{item['baseline_score']:.6f} | {item['candidate_score']:.6f}"
    )

print("\nSaved:", output)
print("Report SHA256:", digest(output))
print("No retraining. Deployed models unchanged.")
