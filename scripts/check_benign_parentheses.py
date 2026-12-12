import json
import hashlib
import sys
from pathlib import Path
from urllib.parse import quote

import joblib
import numpy as np

sys.path.insert(0, "/srv/waf")
from app.waf_core import matrix, FEATURE_NAMES

candidate_dir = Path("/candidate")
model_path = candidate_dir / "boosting_without_percent.joblib"
metadata = json.loads(
    (candidate_dir / "candidate_metadata.json").read_text(encoding="utf-8-sig")
)
fingerprint = hashlib.sha256(model_path.read_bytes()).hexdigest()
assert fingerprint == metadata["model_sha256"]
assert metadata["input_features_in_order"] == list(FEATURE_NAMES)

# Declare intended legitimate searches before computing predictions.
cases = [
    ("plain_product", "orange juice"),
    ("product_size", "orange juice (1000ml)"),
    ("two_product_sizes", "juice (500ml) or (1000ml)"),
    ("empty_parentheses", "meaning of () in programming"),
    ("function_documentation", "how does print() work"),
    ("mathematical_expression", "calculate (2 + 3)"),
    ("single_open_parenthesis", "orange ("),
    ("single_close_parenthesis", "orange )"),
    ("apostrophe_only", "D'Angelo"),
    ("html_documentation", "HTML <b> formatting guide")
]

requests = [{
    "method": "GET",
    "url": "http://127.0.0.1:18082/rest/products/search?q=" + quote(text, safe=""),
    "body": "",
    "body_text_available": True,
    "headers": [
        {"name": "Host", "value": "127.0.0.1:18082"},
        {"name": "User-Agent", "value": "curl"},
        {"name": "Accept", "value": "*/*"}
    ]
} for _, text in cases]

model = joblib.load(model_path)
X = np.asarray(matrix(requests), dtype=float)
positive = list(model.classes_).index(1)
scores = model.predict_proba(X)[:, positive]
parenthesis_column = list(FEATURE_NAMES).index("decoded_parenthesis_count")

results = []
print("TARGETED BENIGN CHALLENGE — OFFLINE ONLY")
print("Case | Parentheses | Score | Model prediction")
for (case_id, text), values, score in zip(cases, X, scores):
    prediction = "malicious" if score >= 0.5 else "benign"
    print(
        f"{case_id} | {int(values[parenthesis_column])} | "
        f"{score:.6f} | {prediction}"
    )
    results.append({
        "case_id": case_id,
        "search_text": text,
        "expected_label": "benign",
        "review_status": "independent_review_pending",
        "parenthesis_count": int(values[parenthesis_column]),
        "candidate_score": float(score),
        "prediction": prediction
    })

output = Path("/results/benign_parentheses_challenge.json")
output.write_text(json.dumps({
    "purpose": "Targeted development challenge prompted by feature diagnostics",
    "independent_final_test": False,
    "live_gateway_test": False,
    "candidate_sha256": fingerprint,
    "threshold": 0.5,
    "results": results
}, indent=2) + "\n", encoding="utf-8")

print("\nBenign examples flagged:", int(np.sum(scores >= 0.5)), "of", len(cases))
print("Saved:", output)
print("No requests sent. Training data and deployed models unchanged.")
