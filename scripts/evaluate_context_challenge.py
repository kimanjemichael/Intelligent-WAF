import json
import hashlib
import math
import sys
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl
from collections import Counter

import joblib

sys.path.insert(0, "/srv/waf")
from app.waf_core import text, matrix
from app.engine import decide

root = Path("/experiment")
candidate = Path("/candidate")
output = Path("/results")

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

plan_path = root / "provenance/context_challenge_plan_20261021T165556412043Z.json"
assert sha(plan_path) == (
    "ac237562290f8400e7ef06e7b6e3f9078cda23aa80b589bc13dcd373a7e5ae90"
), "Challenge plan changed."
plan = json.loads(plan_path.read_text(encoding="utf-8-sig"))

checkpoint_path = root / plan["checkpoint_file"]
assert sha(checkpoint_path) == plan["checkpoint_sha256"]
checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8-sig"))
for artifact in checkpoint["artifacts"]:
    assert sha(root / artifact["file"]) == artifact["sha256"], (
        "Frozen artifact changed: " + artifact["file"]
    )

# Reuse the exact frozen downgrade function, rather than reimplementing it.
policy_script = root / "scripts/evaluate_context_candidate.py"
import ast
tree = ast.parse(policy_script.read_text(encoding="utf-8-sig"))
functions = [
    node for node in tree.body
    if isinstance(node, ast.FunctionDef) and node.name == "proposed_action"
]
assert len(functions) == 1
namespace = {
    "urlsplit": urlsplit,
    "parse_qsl": parse_qsl,
    "math": math,
    "required_models": {
        "logistic_text", "random_forest", "hist_gradient_boosting"
    }
}
module = ast.Module(body=functions, type_ignores=[])
exec(compile(module, str(policy_script), "exec"), namespace)
proposed_action = namespace["proposed_action"]

training = json.loads(
    (candidate / "training_report.json").read_text(encoding="utf-8-sig")
)
names = {
    "logistic_text": "logistic_text",
    "random_forest": "random_forest_without_percent",
    "hist_gradient_boosting": "boosting_without_percent"
}
models = {}
for name, artifact in names.items():
    path = candidate / f"{artifact}.joblib"
    assert sha(path) == training["results"][artifact]["model_sha256"]
    # Also verify mounted models match the checkpoint's model files.
    frozen_entry = [
        a for a in checkpoint["artifacts"]
        if a["file"].endswith("/" + artifact + ".joblib")
    ]
    assert len(frozen_entry) == 1
    assert sha(path) == frozen_entry[0]["sha256"]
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
for row in plan["cases"]:
    original = decide(row, models=adapter)
    evidence = {
        "decisions": {
            "current_hybrid_new_models": original["decision"]
        },
        "hybrid_reasons": original["reasons"],
        "scores": original["scores_uncalibrated"]
    }
    action = proposed_action(row, evidence)
    results.append({
        "case_id": row["case_id"],
        "equivalence_group": row["equivalence_group"],
        "expected_label": row["expected_label"],
        "review_status": row["review_status"],
        "current_action": original["decision"],
        "candidate_action": action,
        "scores": evidence["scores"],
        "original_reasons": original["reasons"]
    })

def metrics(field):
    counts = Counter(TP=0, FP=0, TN=0, FN=0)
    for row in results:
        detected = row[field] in {"ALERT", "BLOCK"}
        malicious = row["expected_label"] == "malicious"
        key = (
            ("TP" if detected else "FN")
            if malicious else ("FP" if detected else "TN")
        )
        counts[key] += 1
    return dict(counts)

print("FRESH TARGETED DEVELOPMENT CHALLENGE — LABEL REVIEW PENDING")
print("Current hybrid:", metrics("current_action"))
print("Context candidate:", metrics("candidate_action"))

downgraded_attacks = [
    r for r in results
    if r["expected_label"] == "malicious"
    and r["current_action"] == "ALERT"
    and r["candidate_action"] == "ALLOW"
]
print("Malicious-attempt alerts downgraded:", len(downgraded_attacks))

print("\nCASE RESULTS")
for row in results:
    print(
        row["case_id"], "|", row["expected_label"],
        "|", row["current_action"], "->", row["candidate_action"],
        "| scores:", {
            k: round(v, 6) for k, v in row["scores"].items()
        }
    )

path = output / "context_challenge_results.json"
assert not path.exists(), "Results already exist."
path.write_text(json.dumps({
    "purpose": "Frozen-context-policy targeted development challenge",
    "independent_final_test": False,
    "label_review": "pending",
    "plan_sha256": sha(plan_path),
    "engine_sha256": sha(Path("/srv/waf/app/engine.py")),
    "summary": {
        "current": metrics("current_action"),
        "candidate": metrics("candidate_action"),
        "malicious_alerts_downgraded": len(downgraded_attacks)
    },
    "results": results
}, indent=2) + "\n", encoding="utf-8")
print("\nSaved:", path)
print("SHA256:", sha(path))
print("No requests sent, retraining or deployment changes.")
