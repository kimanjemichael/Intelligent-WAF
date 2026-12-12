import sys
import json
import hashlib
from pathlib import Path

sys.path.insert(0, "/srv/waf")

import joblib
import numpy as np
from app.waf_core import matrix, FEATURE_NAMES

candidate_dir = Path("/candidate")
artifact = candidate_dir / "boosting_without_percent.joblib"
metadata = json.loads(
    (candidate_dir / "candidate_metadata.json").read_text()
)
artifact_hash = hashlib.sha256(artifact.read_bytes()).hexdigest()
if artifact_hash != metadata["model_sha256"]:
    raise ValueError("Candidate fingerprint mismatch")
if metadata["input_features_in_order"] != FEATURE_NAMES:
    raise ValueError("Input feature order mismatch")

source = Path(
    "/experiment/data/encoding_comparison_20261021T124721503991Z.jsonl"
)
source_hash = hashlib.sha256(source.read_bytes()).hexdigest()
expected = "95ae4251be2ee7a9c97316ceae045248d9a2b3b1ed41eaa21dfbdcdb989eee55"
if source_hash != expected:
    raise ValueError("Comparison dataset fingerprint mismatch")

rows = [
    json.loads(line)
    for line in source.read_text(encoding="utf-8").splitlines()
    if line.strip()
]
requests = [{
    "method": r["method"],
    "url": r["url"],
    "body": r["body"],
    "body_text_available": r["body_text_available"],
    "headers": [
        ("host", "local"),
        ("user-agent", "curl"),
        ("accept", "*/*"),
    ],
} for r in rows]

candidate = joblib.load(artifact)
scores = candidate.predict_proba(matrix(requests))[:, 1]
labels = np.array([r["label"] == "malicious" for r in rows])
predicted = scores >= 0.5

counts = {
    "TP": int(np.sum(predicted & labels)),
    "FP": int(np.sum(predicted & ~labels)),
    "TN": int(np.sum(~predicted & ~labels)),
    "FN": int(np.sum(~predicted & labels)),
}

report = {
    "role": "development_artifact_check_only",
    "independent_evaluation": False,
    "headers_basis": "Reconstructed three curl headers",
    "candidate_sha256": artifact_hash,
    "comparison_sha256": source_hash,
    "threshold": 0.5,
    "counts": counts,
    "predictions": [
        {
            "case_id": r["case_id"],
            "label": r["label"],
            "score": float(score),
        }
        for r, score in zip(rows, scores)
    ],
}

with Path("/results/candidate_check.json").open(
    "x", encoding="utf-8"
) as output:
    json.dump(report, output, indent=2)

print("Candidate fingerprint: verified")
print("Feature order: verified")
print("Challenge records:", len(rows))
print("Saved candidate results:", counts)
print("No retraining performed. Deployed models unchanged.")
