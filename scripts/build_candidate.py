import sys
import json
import hashlib
import platform
from pathlib import Path

sys.path.insert(0, "/srv/waf")

import joblib
import numpy as np
import sklearn
from sklearn.pipeline import make_pipeline
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.utils.class_weight import compute_sample_weight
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

selected = [
    i for i, name in enumerate(FEATURE_NAMES)
    if name != "raw_percent_count"
]

parameters = dict(
    max_iter=100,
    max_leaf_nodes=15,
    min_samples_leaf=2,
    learning_rate=0.08,
    l2_regularization=1,
    early_stopping=False,
    random_state=42,
)

candidate = make_pipeline(
    ColumnTransformer(
        [("selected", "passthrough", selected)],
        remainder="drop",
    ),
    HistGradientBoostingClassifier(**parameters),
)
candidate.fit(
    x, y,
    histgradientboostingclassifier__sample_weight=
        compute_sample_weight("balanced", y),
)

output = Path("/results")
artifact = output / "boosting_without_percent.joblib"
if artifact.exists():
    raise FileExistsError("Candidate already exists; use a new folder")

joblib.dump(candidate, artifact)
reloaded = joblib.load(artifact)

before = candidate.predict_proba(x)[:, 1]
after = reloaded.predict_proba(x)[:, 1]
if not np.allclose(before, after, atol=0.000000000001, rtol=0):
    raise ValueError("Saved model predictions did not reproduce")

predicted = after >= 0.5
counts = {
    "TP": int(np.sum(predicted & y)),
    "FP": int(np.sum(predicted & ~y)),
    "TN": int(np.sum(~predicted & ~y)),
    "FN": int(np.sum(~predicted & y)),
}

metadata = {
    "candidate_name": "boosting_without_percent_v1",
    "status": "experimental_not_promoted",
    "ml_blocking_authorized": False,
    "independent_evaluation": False,
    "training_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
    "training_records": len(rows),
    "input_features_in_order": FEATURE_NAMES,
    "selected_features": [FEATURE_NAMES[i] for i in selected],
    "excluded_features": ["raw_percent_count"],
    "parameters": parameters,
    "development_threshold": 0.5,
    "probabilities_calibrated": False,
    "in_sample_check": counts,
    "save_reload_check": True,
    "model_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
    "versions": {
        "python": platform.python_version(),
        "numpy": np.__version__,
        "scikit_learn": sklearn.__version__,
        "joblib": joblib.__version__,
    },
}

with (output / "candidate_metadata.json").open(
    "x", encoding="utf-8"
) as destination:
    json.dump(metadata, destination, indent=2)

(output / "build_candidate.py").write_bytes(
    Path(__file__).read_bytes()
)

print("Candidate saved:", artifact.name)
print("Input measurements:", len(FEATURE_NAMES))
print("Measurements used:", len(selected))
print("Save/reload check: passed")
print("Training-data check:", counts)
print("Status: experimental, not promoted")
print("Deployed models unchanged.")
