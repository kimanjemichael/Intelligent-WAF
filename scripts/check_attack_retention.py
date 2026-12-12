import sys
import json
import hashlib
import shutil
from pathlib import Path

sys.path.insert(0, "/srv/waf")

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.utils.class_weight import compute_sample_weight
from app.engine import Models
from app.waf_core import matrix, FEATURE_NAMES

source = Path("/experiment/data/development.jsonl")
rows = [
    json.loads(line)
    for line in source.read_text(encoding="utf-8-sig").splitlines()
    if line.strip()
]
if len(rows) != 460:
    raise ValueError("Expected original 460 development records")

x = matrix(rows)
y = np.array([r["label"] == "malicious" for r in rows])
columns = [
    i for i, name in enumerate(FEATURE_NAMES)
    if name != "raw_percent_count"
]

deployed = Models("models")
if deployed.error:
    raise RuntimeError(deployed.error)

baseline = deployed.items["hist_gradient_boosting"]
candidate = HistGradientBoostingClassifier(
    max_iter=100,
    max_leaf_nodes=15,
    min_samples_leaf=2,
    learning_rate=0.08,
    l2_regularization=1,
    early_stopping=False,
    random_state=42,
)
candidate.fit(
    x[:, columns], y,
    sample_weight=compute_sample_weight("balanced", y),
)

before = baseline.predict_proba(x)[:, 1]
after = candidate.predict_proba(x[:, columns])[:, 1]

report = {
    "evaluation_role": "in_sample_regression_check_only",
    "independent_evaluation": False,
    "training_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
    "threshold": 0.5,
    "excluded_feature": "raw_percent_count",
    "counts": {},
    "original_attacks": [],
}

print("TRAINING DATA CHECK ONLY")
print("Model                 TP   FP   TN   FN")
for name, scores in (("baseline", before), ("without_percent", after)):
    predicted = scores >= 0.5
    counts = {
        "TP": int(np.sum(predicted & y)),
        "FP": int(np.sum(predicted & ~y)),
        "TN": int(np.sum(~predicted & ~y)),
        "FN": int(np.sum(~predicted & y)),
    }
    report["counts"][name] = counts
    print(
        f"{name:20}"
        + "".join(f"{counts[k]:5}" for k in ("TP", "FP", "TN", "FN"))
    )

print("\nORIGINAL ATTACK EXAMPLES")
for index, row in enumerate(rows):
    if row["label"] != "malicious":
        continue
    item = {
        "request_id": row["request_id"],
        "attack_class": row["attack_class"],
        "baseline_score": float(before[index]),
        "candidate_score": float(after[index]),
    }
    report["original_attacks"].append(item)
    print(
        item["request_id"], "|", item["attack_class"],
        "| baseline:", f"{before[index]:.6f}",
        "| without percent:", f"{after[index]:.6f}"
    )

output = Path("/results")
with (output / "retention_check.json").open(
    "x", encoding="utf-8"
) as destination:
    json.dump(report, destination, indent=2)

shutil.copyfile(__file__, output / "check_attack_retention.py")
print("\nReport and script saved. Deployed models unchanged.")
