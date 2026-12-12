import json
import hashlib
import sys
from pathlib import Path

import joblib
import numpy as np

sys.path.insert(0, "/srv/waf")
from app.waf_core import matrix, FEATURE_NAMES

root = Path("/experiment")
folder = root / "reports/prospective_collection_20261021T150420637741Z"
candidate_dir = Path("/candidate")

model_path = candidate_dir / "boosting_without_percent.joblib"
metadata = json.loads(
    (candidate_dir / "candidate_metadata.json").read_text(encoding="utf-8-sig")
)
model_hash = hashlib.sha256(model_path.read_bytes()).hexdigest()
assert model_hash == metadata["model_sha256"], "Candidate changed."
assert metadata["input_features_in_order"] == list(FEATURE_NAMES)

rows = json.loads(
    (folder / "linked_results.json").read_text(encoding="utf-8-sig")
)
requests = [
    {
        "method": r["method"],
        "url": r["url"],
        "body": "",
        "body_text_available": True,
        "headers": [
            {"name": "Host", "value": "127.0.0.1:18082"},
            {"name": "User-Agent", "value": "curl"},
            {"name": "Accept", "value": "*/*"}
        ]
    }
    for r in rows
]
X = np.asarray(matrix(requests), dtype=float)
indices = {r["case_id"]: i for i, r in enumerate(rows)}
model = joblib.load(model_path)
positive = list(model.classes_).index(1)

def score(values):
    return float(model.predict_proba(
        np.asarray(values, dtype=float).reshape(1, -1)
    )[0, positive])

reference = X[indices["benign_orange_minimal"]].copy()
cases = [
    "sqli_comment_pear_minimal",
    "xss_script_probe_minimal"
]
findings = []

print("FEATURE SUBSTITUTION DIAGNOSTIC")
print("Reference: benign_orange_minimal")
print("Artificial feature combinations; not real-request evaluation.")

for case_id in cases:
    original = X[indices[case_id]].copy()
    original_score = score(original)
    substitutions = []

    print(f"\n{case_id} | original score: {original_score:.6f}")
    for j, feature in enumerate(FEATURE_NAMES):
        if original[j] == reference[j]:
            continue

        modified = original.copy()
        modified[j] = reference[j]
        changed_score = score(modified)
        substitutions.append({
            "feature": feature,
            "original_value": float(original[j]),
            "replacement_value": float(reference[j]),
            "modified_score": changed_score,
            "score_change": changed_score - original_score
        })
        print(
            f"  {feature}: {original[j]:g} -> {reference[j]:g}"
            f" | score: {changed_score:.6f}"
        )

    findings.append({
        "case_id": case_id,
        "original_score": original_score,
        "substitutions": substitutions
    })

output = Path("/results/candidate_feature_diagnostic.json")
output.write_text(json.dumps({
    "purpose": "Single-feature substitution diagnostic",
    "real_request_evaluation": False,
    "causal_explanation": False,
    "candidate_sha256": model_hash,
    "reference_case": "benign_orange_minimal",
    "findings": findings
}, indent=2) + "\n", encoding="utf-8")

print("\nSaved:", output)
print("No requests sent. No retraining. Deployed models unchanged.")
