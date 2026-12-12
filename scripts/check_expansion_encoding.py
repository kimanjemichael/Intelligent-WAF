import json
import hashlib
import sys
from pathlib import Path
from urllib.parse import quote, quote_plus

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

cases = []
requests = []
for number, search in enumerate(searches, 1):
    variants = {
        "minimal": quote_plus(search, safe="'()=-"),
        "standard": quote(search, safe=""),
        "fully_encoded": "".join(
            f"%{b:02X}" for b in search.encode("utf-8")
        )
    }
    for variant, encoded in variants.items():
        cases.append({
            "group": number,
            "search": search,
            "variant": variant,
            "expected_label": "benign"
        })
        requests.append({
            "method": "GET",
            "url": "http://127.0.0.1:18082/rest/products/search?q=" + encoded,
            "body": "",
            "body_text_available": True,
            "headers": [
                {"name": "Host", "value": "127.0.0.1:18082"},
                {"name": "User-Agent", "value": "curl/8.13.0"},
                {"name": "Accept", "value": "*/*"}
            ]
        })

results = []
print("KNOWN BENIGN ENCODING REGRESSION — threshold 0.5")

for name, evidence in report["results"].items():
    path = folder / f"{name}.joblib"
    assert hashlib.sha256(path.read_bytes()).hexdigest() == evidence["model_sha256"]
    model = joblib.load(path)
    inputs = (
        [text(r) for r in requests]
        if name == "logistic_text" else matrix(requests)
    )
    positive = list(model.classes_).index(1)
    scores = model.predict_proba(inputs)[:, positive]

    inconsistent = 0
    for start in range(0, len(cases), 3):
        group_scores = scores[start:start + 3]
        predictions = [bool(s >= 0.5) for s in group_scores]
        inconsistent += len(set(predictions)) > 1

    print(
        f"{name} | benign flagged: {sum(scores >= 0.5)}/30"
        f" | groups with differing predictions: {inconsistent}/10"
        f" | largest within-group score range: "
        f"{max(float(max(scores[i:i+3]) - min(scores[i:i+3])) for i in range(0, 30, 3)):.6f}"
    )

    for case, score in zip(cases, scores):
        results.append({
            **case,
            "model": name,
            "score": float(score),
            "flagged": bool(score >= 0.5)
        })
        if score >= 0.5:
            print(
                f"  FLAGGED: {case['search']} | "
                f"{case['variant']} | {score:.6f}"
            )

output = Path("/results/encoding_regression.json")
assert not output.exists(), "Report already exists; not overwriting."
output.write_text(json.dumps({
    "purpose": "Known benign encoding development regression",
    "independent_final_test": False,
    "live_requests_sent": False,
    "threshold": 0.5,
    "results": results
}, indent=2) + "\n", encoding="utf-8")

print("Saved:", output)
print("No retraining or deployment changes.")
