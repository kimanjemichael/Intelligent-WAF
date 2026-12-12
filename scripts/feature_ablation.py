import sys
import json
import hashlib
from pathlib import Path

sys.path.insert(0, "/srv/waf")

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.utils.class_weight import compute_sample_weight
from app.engine import Models
from app.waf_core import matrix, FEATURE_NAMES

def load(path):
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8-sig").splitlines()
        if line.strip()
    ]

training_path = Path("/experiment/data/development.jsonl")
comparison_path = Path(
    "/experiment/data/encoding_comparison_20261021T124721503991Z.jsonl"
)
expected_hash = "95ae4251be2ee7a9c97316ceae045248d9a2b3b1ed41eaa21dfbdcdb989eee55"

if hashlib.sha256(comparison_path.read_bytes()).hexdigest() != expected_hash:
    raise ValueError("Comparison file fingerprint mismatch")

training = load(training_path)
comparison = load(comparison_path)
if len(training) != 460 or len(comparison) != 24:
    raise ValueError("Unexpected dataset size")

reconstructed = [{
    "method": row["method"],
    "url": row["url"],
    "body": row["body"],
    "body_text_available": row["body_text_available"],
    "headers": [
        ("host", "local"),
        ("user-agent", "curl"),
        ("accept", "*/*"),
    ],
} for row in comparison]

x_train = matrix(training)
x_check = matrix(reconstructed)
y_train = np.array([r["label"] == "malicious" for r in training])
y_check = np.array([r["label"] == "malicious" for r in comparison])

deployed = Models("models")
if deployed.error:
    raise RuntimeError(deployed.error)

recorded = np.array([
    r["recorded_gateway_evidence"]["scores_uncalibrated"]
     ["hist_gradient_boosting"]
    for r in comparison
])
replayed = deployed.items["hist_gradient_boosting"].predict_proba(
    x_check
)[:, 1]

if not np.allclose(replayed, recorded, atol=0.000001, rtol=0):
    raise ValueError("Reconstructed scores differ; stop and investigate")

print("Recorded boosting scores reproduced: 24 of 24")

parameters = dict(
    max_iter=100,
    max_leaf_nodes=15,
    min_samples_leaf=2,
    learning_rate=0.08,
    l2_regularization=1,
    early_stopping=False,
    random_state=42,
)
variants = {
    "baseline": set(),
    "without_percent": {"raw_percent_count"},
    "without_percent_and_raw_length": {
        "raw_percent_count", "query_length"
    },
}

report = {
    "purpose": "Exploratory development comparison",
    "independent_evaluation": False,
    "headers_basis": "Reconstructed three headers; scores checked",
    "training_sha256": hashlib.sha256(
        training_path.read_bytes()
    ).hexdigest(),
    "comparison_sha256": expected_hash,
    "parameters": parameters,
    "threshold": 0.5,
    "variants": {},
}

print("\nVersion                           TP   FP   TN   FN")
for name, excluded in variants.items():
    columns = [
        i for i, feature in enumerate(FEATURE_NAMES)
        if feature not in excluded
    ]
    model = HistGradientBoostingClassifier(**parameters)
    model.fit(
        x_train[:, columns],
        y_train,
        sample_weight=compute_sample_weight("balanced", y_train),
    )
    scores = model.predict_proba(x_check[:, columns])[:, 1]

    if name == "baseline" and not np.allclose(
        scores, recorded, atol=0.000001, rtol=0
    ):
        raise ValueError("Retrained baseline differs from deployed model")

    predicted = scores >= 0.5
    counts = {
        "TP": int(np.sum(predicted & y_check)),
        "FP": int(np.sum(predicted & ~y_check)),
        "TN": int(np.sum(~predicted & ~y_check)),
        "FN": int(np.sum(~predicted & y_check)),
    }
    report["variants"][name] = {
        "features": [FEATURE_NAMES[i] for i in columns],
        "counts": counts,
        "predictions": [
            {"request_id": row["request_id"], "score": float(score)}
            for row, score in zip(comparison, scores)
        ],
    }
    print(
        f"{name:33}"
        + "".join(f"{counts[k]:5}" for k in ("TP", "FP", "TN", "FN"))
    )

with Path("/results/feature_ablation.json").open(
    "x", encoding="utf-8"
) as output:
    json.dump(report, output, indent=2)

print("\nReport saved. Deployed models unchanged.")
