import json
import hashlib
import sys
from pathlib import Path
from urllib.parse import quote

import joblib

sys.path.insert(0, "/srv/waf")
from app.waf_core import matrix, text

folder = Path("/candidate")
report = json.loads(
    (folder / "training_report.json").read_text(encoding="utf-8-sig")
)
searches = [
    "orange juice",
    "orange juice (1000ml)",
    "juice (500ml) or (1000ml)",
    "meaning of () in programming",
    "how does print() work",
    "calculate (2 + 3)",
    "orange (",
    "orange )",
    "D'Angelo",
    "HTML <b> formatting guide"
]
requests = [{
    "method": "GET",
    "url": "http://127.0.0.1:18082/rest/products/search?q=" + quote(s, safe=""),
    "body": "",
    "body_text_available": True,
    "headers": [
        {"name": "Host", "value": "127.0.0.1:18082"},
        {"name": "User-Agent", "value": "curl/8.13.0"},
        {"name": "Accept", "value": "*/*"}
    ]
} for s in searches]

results = []
print("KNOWN BENIGN REGRESSION CHECK — threshold 0.5")
for name, evidence in report["results"].items():
    path = folder / f"{name}.joblib"
    assert hashlib.sha256(path.read_bytes()).hexdigest() == evidence["model_sha256"]
    model = joblib.load(path)
    inputs = [text(r) for r in requests] if name == "logistic_text" else matrix(requests)
    positive = list(model.classes_).index(1)
    scores = model.predict_proba(inputs)[:, positive]
    print(f"\n{name} | benign falsely flagged: {sum(scores >= 0.5)}/10")
    for search, score in zip(searches, scores):
        print(f"  {search} | {score:.6f}")
        results.append({
            "model": name,
            "search": search,
            "expected_label": "benign",
            "score": float(score),
            "flagged": bool(score >= 0.5)
        })

output = Path("/results/parentheses_regression.json")
assert not output.exists(), "Report already exists; not overwriting."
output.write_text(json.dumps({
    "purpose": "Known development regression check",
    "independent_final_test": False,
    "live_requests_sent": False,
    "results": results
}, indent=2) + "\n", encoding="utf-8")
print("\nReport saved. No retraining or deployment changes.")
