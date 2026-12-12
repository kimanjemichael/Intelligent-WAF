import json
import hashlib
import sys
import platform
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.pipeline import make_pipeline
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.utils.class_weight import compute_sample_weight
from sklearn.metrics import confusion_matrix, average_precision_score, roc_auc_score

sys.path.insert(0, "/srv/waf")
from app.waf_core import matrix, text, FEATURE_NAMES

root = Path("/experiment")
folder = root / "data/expansion_split_20261021T163219895393Z"
output = Path("/results")

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

manifest_path = folder / "split_manifest.json"
assert sha(manifest_path) == (
    "a37a0d995d75e1c1865e0d36589ecff1ba91dd6568989ea2c51145e6aa60e31c"
), "Split manifest changed."
manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))

def load(partition):
    path = folder / f"{partition}.jsonl"
    assert sha(path) == manifest["partitions"][partition]["sha256"]
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8-sig").splitlines()
        if line.strip()
    ]

train = load("train")
validation = load("validation")
assert {r["split_group"] for r in train}.isdisjoint(
    {r["split_group"] for r in validation}
)

y_train = np.array([int(r["label"] == "malicious") for r in train])
y_validation = np.array([int(r["label"] == "malicious") for r in validation])
X_train = matrix(train)
X_validation = matrix(validation)

selected_columns = [
    i for i, name in enumerate(FEATURE_NAMES)
    if name != "raw_percent_count"
]

def select_features():
    return ColumnTransformer(
        [("selected", "passthrough", selected_columns)],
        remainder="drop"
    )

models = {
    "logistic_text": make_pipeline(
        TfidfVectorizer(
            analyzer="char", ngram_range=(3, 5),
            max_features=20000, lowercase=False
        ),
        LogisticRegression(
            C=1.0, class_weight="balanced",
            max_iter=1000, random_state=42
        )
    ),
    "random_forest_without_percent": make_pipeline(
        select_features(),
        RandomForestClassifier(
            n_estimators=150, max_depth=8, min_samples_leaf=2,
            class_weight="balanced", random_state=42, n_jobs=1
        )
    ),
    "boosting_without_percent": make_pipeline(
        select_features(),
        HistGradientBoostingClassifier(
            max_iter=100, max_leaf_nodes=15, min_samples_leaf=2,
            learning_rate=0.08, l2_regularization=1.0,
            early_stopping=False, random_state=42
        )
    )
}

results = {}
predictions = []

print("GROUPED DEVELOPMENT VALIDATION — threshold 0.5")
print("Model                              TP   FP   TN   FN")

for name, model in models.items():
    if name == "logistic_text":
        training_input = [text(r) for r in train]
        validation_input = [text(r) for r in validation]
        model.fit(training_input, y_train)
    else:
        training_input = X_train
        validation_input = X_validation
        if name == "boosting_without_percent":
            model.fit(
                training_input, y_train,
                histgradientboostingclassifier__sample_weight=
                    compute_sample_weight("balanced", y_train)
            )
        else:
            model.fit(training_input, y_train)

    positive = list(model.classes_).index(1)
    scores = model.predict_proba(validation_input)[:, positive]
    predicted = (scores >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(
        y_validation, predicted, labels=[0, 1]
    ).ravel()

    model_path = output / f"{name}.joblib"
    joblib.dump(model, model_path)
    restored = joblib.load(model_path)
    assert np.allclose(
        restored.predict_proba(validation_input)[:, positive],
        scores, rtol=0, atol=1e-12
    ), "Save/reload verification failed."

    per_class = {}
    for attack_class in sorted({
        r["attack_class"] for r in validation
        if r["label"] == "malicious"
    }):
        indices = [
            i for i, r in enumerate(validation)
            if r["label"] == "malicious"
            and r["attack_class"] == attack_class
        ]
        per_class[attack_class] = {
            "detected": int(np.sum(predicted[indices])),
            "total": len(indices)
        }

    results[name] = {
        "TP": int(tp), "FP": int(fp),
        "TN": int(tn), "FN": int(fn),
        "recall": float(tp / (tp + fn)),
        "false_positive_rate": float(fp / (fp + tn)),
        "precision": float(tp / (tp + fp)) if tp + fp else None,
        "average_precision": float(
            average_precision_score(y_validation, scores)
        ),
        "roc_auc": float(roc_auc_score(y_validation, scores)),
        "per_attack_class": per_class,
        "parameters": str(model),
        "model_sha256": sha(model_path),
        "save_reload_verified": True
    }

    for row, score, prediction in zip(validation, scores, predicted):
        predictions.append({
            "model": name,
            "case_id": row["case_id"],
            "split_group": row["split_group"],
            "label": row["label"],
            "attack_class": row["attack_class"],
            "score": float(score),
            "prediction": "malicious" if prediction else "benign"
        })

    print(f"{name:34}{tp:4}{fp:5}{tn:5}{fn:5}", flush=True)
    print("  Per-class detection:", per_class, flush=True)

report = {
    "experiment": "expansion_only_grouped_development_v1",
    "status": "experimental_not_promoted",
    "independent_final_test": False,
    "independent_review": "pending",
    "ml_blocking_authorized": False,
    "threshold": 0.5,
    "scores_calibrated": False,
    "split_manifest_sha256": sha(manifest_path),
    "training_records": len(train),
    "validation_records": len(validation),
    "tabular_input_features": list(FEATURE_NAMES),
    "tabular_selected_features": [
        FEATURE_NAMES[i] for i in selected_columns
    ],
    "versions": {
        "python": platform.python_version(),
        "numpy": np.__version__,
        "scikit_learn": sklearn.__version__,
        "joblib": joblib.__version__
    },
    "results": results,
    "limitations": [
        "Development cases already informed design",
        "Related variants are not independent observations",
        "Validation contains no traversal attacks",
        "Small synthetic dataset; no production performance claim"
    ]
}
(output / "training_report.json").write_text(
    json.dumps(report, indent=2) + "\n", encoding="utf-8"
)
(output / "validation_predictions.jsonl").write_text(
    "".join(json.dumps(r) + "\n" for r in predictions),
    encoding="utf-8"
)

print("\nSaved three experimental models, report and validation predictions.")
print("Deployed models unchanged.")
