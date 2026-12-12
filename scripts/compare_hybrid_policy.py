import json
import hashlib
import sys
from pathlib import Path

import joblib

sys.path.insert(0, "/srv/waf")
from app.waf_core import text, matrix
from app.engine import decide

root = Path("/experiment")
candidate = Path("/candidate")
output = Path("/results")

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

split = root / "data/expansion_split_20261021T163219895393Z"
manifest_path = split / "split_manifest.json"
assert sha(manifest_path) == (
    "a37a0d995d75e1c1865e0d36589ecff1ba91dd6568989ea2c51145e6aa60e31c"
)
manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
validation_path = split / "validation.jsonl"
assert sha(validation_path) == manifest["partitions"]["validation"]["sha256"]
rows = [
    json.loads(line)
    for line in validation_path.read_text(encoding="utf-8-sig").splitlines()
    if line.strip()
]
assert len(rows) == 56

training_report = json.loads(
    (candidate / "training_report.json").read_text(encoding="utf-8-sig")
)
assert training_report["split_manifest_sha256"] == sha(manifest_path)

names = {
    "logistic_text": "logistic_text",
    "random_forest": "random_forest_without_percent",
    "hist_gradient_boosting": "boosting_without_percent"
}
models = {}
for policy_name, artifact_name in names.items():
    path = candidate / f"{artifact_name}.joblib"
    assert sha(path) == training_report["results"][artifact_name]["model_sha256"]
    models[policy_name] = joblib.load(path)

class FrozenModels:
    error = None

    def predict(self, row):
        scores = {}
        for name, model in models.items():
            inputs = [text(row)] if name == "logistic_text" else matrix([row])
            positive = list(model.classes_).index(1)
            scores[name] = float(model.predict_proba(inputs)[0, positive])
        return scores

adapter = FrozenModels()
predictions = []

for row in rows:
    rule_result = decide(row, models=None)
    hybrid_result = decide(row, models=adapter)
    scores = hybrid_result["scores_uncalibrated"]

    decisions = {
        "rules_only": rule_result["decision"],
        **{
            name: "ALERT" if score >= 0.5 else "ALLOW"
            for name, score in scores.items()
        },
        "majority_advisory": (
            "ALERT" if sum(s >= 0.5 for s in scores.values()) >= 2 else "ALLOW"
        ),
        "current_hybrid_new_models": hybrid_result["decision"]
    }

    predictions.append({
        "case_id": row["case_id"],
        "label": row["label"],
        "attack_class": row["attack_class"],
        "split_group": row["split_group"],
        "decisions": decisions,
        "scores": scores,
        "rule_reasons": rule_result["reasons"],
        "hybrid_reasons": hybrid_result["reasons"]
    })

summary = {}
approaches = list(predictions[0]["decisions"])
print("DEVELOPMENT VALIDATION — ALERT OR BLOCK COUNTS AS DETECTION")
print("Approach                         TP   FP   TN   FN  Attack blocks  Benign blocks")

for approach in approaches:
    counts = dict(TP=0, FP=0, TN=0, FN=0)
    attack_blocks = benign_blocks = 0
    for item in predictions:
        malicious = item["label"] == "malicious"
        action = item["decisions"][approach]
        detected = action in {"ALERT", "BLOCK"}
        key = (
            "TP" if detected else "FN"
        ) if malicious else (
            "FP" if detected else "TN"
        )
        counts[key] += 1
        attack_blocks += int(malicious and action == "BLOCK")
        benign_blocks += int(not malicious and action == "BLOCK")

    summary[approach] = {
        **counts,
        "attack_blocks": attack_blocks,
        "benign_blocks": benign_blocks
    }
    print(
        f"{approach:32}{counts['TP']:4}{counts['FP']:5}"
        f"{counts['TN']:5}{counts['FN']:5}"
        f"{attack_blocks:15}{benign_blocks:15}"
    )

report_path = output / "hybrid_comparison.json"
assert not report_path.exists(), "Report already exists."
report_path.write_text(json.dumps({
    "purpose": "Offline grouped development policy comparison",
    "independent_final_test": False,
    "threshold": 0.5,
    "detection_definition": "ALERT or BLOCK",
    "prevention_definition": "BLOCK",
    "models_promoted": False,
    "validation_sha256": sha(validation_path),
    "engine_sha256": sha(Path("/srv/waf/app/engine.py")),
    "model_sha256": {
        name: training_report["results"][artifact]["model_sha256"]
        for name, artifact in names.items()
    },
    "summary": summary,
    "predictions": predictions,
    "limitations": [
        "No traversal attacks in validation",
        "Development examples already influenced design",
        "Rules-only means custom application rules, not OWASP CRS",
        "Offline decisions do not measure real gateway enforcement or latency"
    ]
}, indent=2) + "\n", encoding="utf-8")

print("\nSaved:", report_path)
print("SHA256:", sha(report_path))
print("No traffic sent. Deployed application unchanged.")
