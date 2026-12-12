import json
import hashlib
import sys
from pathlib import Path
from urllib.parse import parse_qsl

import joblib

sys.path.insert(0, "/srv/waf")
from app.waf_core import matrix, text
from app.engine import decide

root = Path("/experiment")
candidate = Path("/candidate")
output = Path("/results")

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

proposal_path = root / (
    "evaluation/final_test_preparation_20261021T170659713607Z/"
    "benign_proposals_corrected_20261021T171108531240Z.json"
)
assert sha(proposal_path) == (
    "7f98728ca9e21b160d3e09c1179004a0fa776b0bbe8283374d019f2a8f243b20"
), "Proposals changed."
proposal = json.loads(proposal_path.read_text(encoding="utf-8-sig"))

protocol_path = root / "provenance/final_evaluation_protocol_20261021T170530374223Z.json"
assert sha(protocol_path) == (
    "4470b4642039631bda26d6cce02a82ac8d57f1ed82781ac1be44233b53f277a7"
)
protocol = json.loads(protocol_path.read_text(encoding="utf-8-sig"))
frozen_models = {item["name"]: item for item in protocol["models"]}

# Verify that the container uses the same engine as the earlier comparison.
reference_path = root / (
    "reports/hybrid_comparison_20261021_194900/hybrid_comparison.json"
)
assert sha(reference_path) == (
    "19fbe73241ffe7bb50312941e0939a7015060a41d8af8fa01041cecf6a87f900"
)
reference = json.loads(reference_path.read_text(encoding="utf-8-sig"))
assert sha(Path("/srv/waf/app/engine.py")) == reference["engine_sha256"]

names = {
    "logistic_text": "logistic_text",
    "random_forest": "random_forest_without_percent",
    "hist_gradient_boosting": "boosting_without_percent"
}
models = {}
for name, artifact in names.items():
    path = candidate / f"{artifact}.joblib"
    assert sha(path) == frozen_models[artifact]["sha256"]
    models[name] = joblib.load(path)

class Adapter:
    error = None

    def predict(self, row):
        scores = {}
        for name, model in models.items():
            inputs = [text(row)] if name == "logistic_text" else matrix([row])
            positive = list(model.classes_).index(1)
            scores[name] = float(model.predict_proba(inputs)[0, positive])
        return scores

adapter = Adapter()
results = []

for case in proposal["cases"]:
    assert case["label"] == "benign"
    parameters = parse_qsl(case["raw_query"], keep_blank_values=True)
    assert parameters == [("q", case["decoded_input"])]

    # Explicit request-only input; review and provenance fields excluded.
    row = {
        "method": case["method"],
        "url": (
            "http://127.0.0.1:18082" + case["path"]
            + "?" + case["raw_query"]
        ),
        "body": case["body"],
        "body_text_available": True,
        "headers": [
            {"name": "Host", "value": "127.0.0.1:18082"},
            {"name": "User-Agent", "value": "curl/8.13.0"},
            {"name": "Accept", "value": "*/*"}
        ]
    }
    rules = decide(row, models=None)
    hybrid = decide(row, models=adapter)
    scores = hybrid["scores_uncalibrated"]
    action = hybrid["decision"]
    priority = (
        "urgent" if action == "BLOCK"
        else "routine" if action == "ALLOW"
        else "elevated" if any(s >= 0.5 for s in scores.values())
        else "standard"
    )
    results.append({
        "case_id": case["case_id"],
        "decoded_input": case["decoded_input"],
        "expected_label": "benign",
        "scores": scores,
        "rules_action": rules["decision"],
        "hybrid_action": action,
        "review_priority": priority,
        "reasons": hybrid["reasons"]
    })

assert len(results) == 30
summary = {}
print("PARTIAL HELD-OUT BENIGN CHECK — INDEPENDENT REVIEW PENDING")
for name in models:
    flagged = sum(r["scores"][name] >= 0.5 for r in results)
    summary[name] = {"benign_flagged": flagged, "total": len(results)}
    print(name, "| benign flagged:", flagged, "/ 30")

for name, field in (
    ("custom_rules", "rules_action"),
    ("current_hybrid", "hybrid_action")
):
    counts = {
        action: sum(r[field] == action for r in results)
        for action in ("ALLOW", "ALERT", "BLOCK")
    }
    summary[name] = counts
    print(name, "|", counts)

print("\nHYBRID ALERTS OR BLOCKS")
for row in results:
    if row["hybrid_action"] != "ALLOW":
        print(
            row["case_id"], "|", ascii(row["decoded_input"]),
            "|", row["hybrid_action"], "|", row["review_priority"],
            "|", [reason["rule"] for reason in row["reasons"]]
        )

path = output / "benign_batch01_results.json"
assert not path.exists()
path.write_text(json.dumps({
    "purpose": "Partial held-out-input evaluation within familiar patterns",
    "independent_review": "pending",
    "complete_final_evaluation": False,
    "live_requests_sent": False,
    "proposal_sha256": sha(proposal_path),
    "protocol_sha256": sha(protocol_path),
    "engine_sha256": sha(Path("/srv/waf/app/engine.py")),
    "constructed_header_count": 3,
    "threshold": 0.5,
    "summary": summary,
    "results": results
}, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")

print("\nSaved:", path)
print("SHA256:", sha(path))
print("No retraining, policy adjustments or deployment changes.")
