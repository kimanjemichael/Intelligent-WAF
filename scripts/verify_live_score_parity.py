import json
import hashlib
from pathlib import Path
from app.waf_core import text, matrix
import joblib

root = Path("/experiment")
report_path = root / (
    "reports/experimental_integration_20261021T171859317550Z/integration.json"
)
report = json.loads(report_path.read_text(encoding="utf-8-sig"))

protocol_path = root / (
    "provenance/final_evaluation_protocol_20261021T170530374223Z.json"
)
assert hashlib.sha256(protocol_path.read_bytes()).hexdigest() == (
    "4470b4642039631bda26d6cce02a82ac8d57f1ed82781ac1be44233b53f277a7"
)
protocol = json.loads(protocol_path.read_text(encoding="utf-8-sig"))
frozen = {item["name"]: item["sha256"] for item in protocol["models"]}

mapping = {
    "logistic_text": "logistic_text",
    "random_forest": "random_forest_without_percent",
    "hist_gradient_boosting": "boosting_without_percent"
}

row = report["request"]
checks = []
for name, artifact in mapping.items():
    path = Path("/candidate") / f"{artifact}.joblib"
    assert hashlib.sha256(path.read_bytes()).hexdigest() == frozen[artifact]
    model = joblib.load(path)
    inputs = [text(row)] if name == "logistic_text" else matrix([row])
    positive = list(model.classes_).index(1)
    offline = float(model.predict_proba(inputs)[0, positive])
    live = report["event"]["scores_uncalibrated"][name]
    match = abs(offline - live) <= 1e-10
    checks.append({
        "model": name,
        "offline_score": offline,
        "live_score": live,
        "match": match
    })
    print(f"{name} | offline: {offline:.12f} | live: {live:.12f} | match: {match}")

assert all(check["match"] for check in checks), "Score mismatch; investigate before benchmarking."

output = Path("/results/score_parity.json")
assert not output.exists(), "Parity report already exists."
output.write_text(json.dumps({
    "integration_report_sha256": hashlib.sha256(report_path.read_bytes()).hexdigest(),
    "checks": checks,
    "scope": "One benign request; confirms numerical parity only"
}, indent=2) + "\n", encoding="utf-8")
print("All three live scores reproduced. Report saved.")
